#include "ps_test_assert.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include "ipc_server.h"

static void test_encode_frame(void)
{
    uint8_t buf[256];
    const char *channel = "traceroute.hop";
    const char *payload = "{\"hop_number\":3}";

    int len = ps_ipc_encode_frame(buf, sizeof(buf), channel, payload, (uint32_t)strlen(payload));
    assert(len > 0);

    uint32_t ch_len;
    memcpy(&ch_len, buf, 4);
    assert(ch_len == strlen(channel));

    char decoded_ch[64];
    memcpy(decoded_ch, buf + 4, ch_len);
    decoded_ch[ch_len] = '\0';
    assert(strcmp(decoded_ch, channel) == 0);

    uint32_t pl_len;
    memcpy(&pl_len, buf + 4 + ch_len, 4);
    assert(pl_len == strlen(payload));

    char decoded_pl[256];
    memcpy(decoded_pl, buf + 4 + ch_len + 4, pl_len);
    decoded_pl[pl_len] = '\0';
    assert(strcmp(decoded_pl, payload) == 0);

    printf("  PASS: encode/decode frame\n");
}

static void test_frame_reader(void)
{
    struct ps_frame_reader reader;
    ps_frame_reader_init(&reader);

    const char *channel = "test.ch";
    const char *payload = "{\"x\":1}";

    uint8_t wire[256];
    int wire_len = ps_ipc_encode_frame(wire, sizeof(wire), channel, payload, (uint32_t)strlen(payload));
    assert(wire_len > 0);

    int got_frame = 0;
    for (int i = 0; i < wire_len; i++) {
        int rc = ps_frame_reader_feed(&reader, wire[i]);
        if (rc == 1) {
            got_frame = 1;
            assert(strcmp(reader.channel, "test.ch") == 0);
            assert(reader.payload_len == strlen(payload));
            assert(memcmp(reader.payload, payload, reader.payload_len) == 0);
        }
    }
    assert(got_frame);

    ps_frame_reader_free(&reader);
    printf("  PASS: incremental frame reader\n");
}

/* Regression (review C1): the FIRST frame on a fresh reader with an empty
 * payload used to hand the callback payload == NULL, and handlers that call
 * strstr(payload, ...) crashed. The reader must always expose a valid
 * NUL-terminated (empty) string. */
static void test_frame_reader_empty_first_payload(void)
{
    struct ps_frame_reader reader;
    ps_frame_reader_init(&reader);

    uint8_t wire[64];
    int wire_len = ps_ipc_encode_frame(wire, sizeof(wire), "traceroute.request", "", 0);
    assert(wire_len == 4 + 18 + 4);

    int got = 0;
    for (int i = 0; i < wire_len; i++) {
        int rc = ps_frame_reader_feed(&reader, wire[i]);
        assert(rc >= 0);
        if (rc == 1) {
            got = 1;
            assert(strcmp(reader.channel, "traceroute.request") == 0);
            assert(reader.payload_len == 0);
            assert(reader.payload != NULL);
            assert(reader.payload[0] == '\0');
            assert(strstr(reader.payload, "\"job_id\"") == NULL); /* must not crash */
        }
    }
    assert(got);

    /* A following non-empty frame still decodes correctly on the same reader. */
    const char *pl = "{\"job_id\":\"a\"}";
    wire_len = ps_ipc_encode_frame(wire, sizeof(wire), "x", pl, (uint32_t)strlen(pl));
    got = 0;
    for (int i = 0; i < wire_len; i++) {
        if (ps_frame_reader_feed(&reader, wire[i]) == 1) {
            got = 1;
            assert(strcmp(reader.payload, pl) == 0);
        }
    }
    assert(got);

    ps_frame_reader_free(&reader);
    printf("  PASS: empty first payload is a valid empty string\n");
}

/* ---- Review C2: Unix socket owner-only mode + peer uid check ---- */

static int g_frames_seen;
static void count_frame(int fd, const char *ch, const char *pl, uint32_t n, void *ud)
{
    (void)fd; (void)ch; (void)pl; (void)n; (void)ud;
    g_frames_seen++;
}

static void make_sock_path(char *dir, size_t dsz, char *path, size_t psz)
{
    snprintf(dir, dsz, "/tmp/psipcXXXXXX");
    assert(mkdtemp(dir) != NULL);
    snprintf(path, psz, "%s/a.sock", dir);
}

static int connect_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
    assert(connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    return fd;
}

static void test_peer_uid_socketpair(void)
{
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint32_t uid = 0xFFFFFFFFu;
    assert(ps_ipc_peer_uid(sv[0], &uid) == 0);
    assert(uid == (uint32_t)geteuid());
    close(sv[0]); close(sv[1]);
    printf("  PASS: peer uid of socketpair == euid\n");
}

static void test_owner_only_socket(void)
{
    char dir[64], path[128];
    make_sock_path(dir, sizeof(dir), path, sizeof(path));

    struct ps_ipc_server srv;
    assert(ps_ipc_server_init(&srv, path, count_frame, NULL) == 0);
    struct stat st;
    assert(stat(path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    assert(srv.peer_check == 1);
    assert(ps_ipc_server_uid_allowed(&srv, 0));
    assert(ps_ipc_server_uid_allowed(&srv, (uint32_t)geteuid()));
    assert(!ps_ipc_server_uid_allowed(&srv, 54321));

    /* Same-uid client: accepted, frames are delivered. */
    g_frames_seen = 0;
    int c = connect_unix(path);
    uint8_t wire[64];
    int wl = ps_ipc_encode_frame(wire, sizeof(wire), "query.stats", "", 0);
    assert(write(c, wire, (size_t)wl) == wl);
    for (int i = 0; i < 20 && g_frames_seen == 0; i++)
        ps_ipc_server_poll(&srv, 50);
    assert(g_frames_seen == 1);
    assert(srv.client_count == 1);
    close(c);
    for (int i = 0; i < 5; i++) ps_ipc_server_poll(&srv, 20);

    /* Simulate a different local user: we cannot change uid unprivileged, so
     * remove our own uid from the policy instead. The connection must be
     * closed at accept and no frame delivered. */
    srv.allowed_uid_count = 0;
    srv.allowed_uids[srv.allowed_uid_count++] = 54321;
    g_frames_seen = 0;
    c = connect_unix(path);
    (void)!write(c, wire, (size_t)wl);
    for (int i = 0; i < 10; i++) ps_ipc_server_poll(&srv, 20);
    assert(g_frames_seen == 0);
    assert(srv.client_count == 0);
    char b;
    struct pollfd p = { .fd = c, .events = POLLIN };
    assert(poll(&p, 1, 500) == 1);
    assert(read(c, &b, 1) <= 0);       /* EOF / reset: server closed us */
    close(c);

    ps_ipc_server_shutdown(&srv);
    unlink(path); rmdir(dir);
    printf("  PASS: owner-only socket (0600) and peer-uid rejection\n");
}

static void test_world_access_legacy(void)
{
    char dir[64], path[128];
    make_sock_path(dir, sizeof(dir), path, sizeof(path));
    struct ps_ipc_unix_opts o = { .world_access = 1, .client_uid = -1 };
    struct ps_ipc_server srv;
    assert(ps_ipc_server_init_ex(&srv, path, count_frame, NULL, &o) == 0);
    struct stat st;
    assert(stat(path, &st) == 0);
    assert((st.st_mode & 0777) == 0666);
    assert(srv.peer_check == 0);
    assert(ps_ipc_server_uid_allowed(&srv, 54321));
    ps_ipc_server_shutdown(&srv);
    unlink(path); rmdir(dir);
    printf("  PASS: socket_access=world keeps legacy 0666/no check\n");
}

static void test_client_uid_non_root(void)
{
    if (geteuid() == 0) { printf("  SKIP: client_uid non-root path (running as root)\n"); return; }
    char dir[64], path[128];
    make_sock_path(dir, sizeof(dir), path, sizeof(path));
    struct ps_ipc_unix_opts o = { .world_access = 0, .client_uid = 54321 };
    struct ps_ipc_server srv;
    assert(ps_ipc_server_init_ex(&srv, path, count_frame, NULL, &o) == 0);
    assert(srv.peer_check == 1);
    assert(ps_ipc_server_uid_allowed(&srv, 54321));
    assert(!ps_ipc_server_uid_allowed(&srv, 54322));
    ps_ipc_server_shutdown(&srv);
    unlink(path); rmdir(dir);
    printf("  PASS: configured client uid is allowed, others are not\n");
}


/* ---- Review H1: a client dropped by a failed write inside a handler must
 * not have its payload freed while the handler is still using it. ---- */
static struct ps_ipc_server *g_h1_srv;
static int g_h1_ok, g_h1_calls;
static void h1_frame(int fd, const char *ch, const char *pl, uint32_t n, void *ud)
{
    (void)fd; (void)ch; (void)ud;
    g_h1_calls++;
    char before[64];
    snprintf(before, sizeof(before), "%.*s", (int)n, pl);
    /* The client never reads, so a large broadcast cannot drain and the
     * bounded write wait gives up and drops it -- like probe.result being
     * published mid-loop in main.c's probe.request handler. */
    static char big[1024 * 1024];
    memset(big, 'x', sizeof(big));
    ps_ipc_server_broadcast(g_h1_srv, "probe.result", big, (uint32_t)sizeof(big));
    /* The handler keeps parsing its payload afterwards. */
    g_h1_ok = (strcmp(pl, before) == 0 && strcmp(pl, "{\"ports\":[1,2,3]}") == 0);
}

static void test_drop_during_callback_keeps_payload(void)
{
    signal(SIGPIPE, SIG_IGN);
    char dir[64], path[128];
    make_sock_path(dir, sizeof(dir), path, sizeof(path));
    struct ps_ipc_server srv;
    assert(ps_ipc_server_init(&srv, path, h1_frame, NULL) == 0);
    g_h1_srv = &srv;

    int c = connect_unix(path);
    for (int i = 0; i < 5 && srv.client_count == 0; i++) ps_ipc_server_poll(&srv, 20);
    assert(srv.client_count == 1);

    /* Two frames in one write; the client then stops reading. */
    const char *pl = "{\"ports\":[1,2,3]}";
    uint8_t wire[256];
    int a = ps_ipc_encode_frame(wire, sizeof(wire), "probe.request", pl, (uint32_t)strlen(pl));
    int b = ps_ipc_encode_frame(wire + a, sizeof(wire) - (size_t)a, "probe.request", pl, (uint32_t)strlen(pl));
    assert(write(c, wire, (size_t)(a + b)) == a + b);

    g_h1_calls = 0; g_h1_ok = 0;
    ps_ipc_server_poll(&srv, 100);
    assert(g_h1_calls == 1);        /* stopped feeding the dead client's 2nd frame */
    assert(g_h1_ok);                /* payload intact after the failed broadcast */
    assert(srv.clients[0].dead == 1 || srv.client_count == 0);
    ps_ipc_server_poll(&srv, 10);   /* reaped on the next poll */
    assert(srv.client_count == 0);
    close(c);

    ps_ipc_server_shutdown(&srv);
    unlink(path); rmdir(dir);
    printf("  PASS: client dropped mid-callback keeps payload; reaped next poll\n");
}


/* Review H13: unparseable TCP bind address must not become 0.0.0.0. */
static void test_tcp_bind_addr_validation(void)
{
    struct ps_ipc_server srv;
    assert(ps_ipc_server_init(&srv, NULL, count_frame, NULL) == 0);
    assert(ps_ipc_server_add_tcp(&srv, "tailscale0", 0) == -1);
    assert(ps_ipc_server_add_tcp(&srv, "fd7a::1", 0) == -1);
    assert(srv.tcp_listen_fd == -1);
    assert(ps_ipc_server_add_tcp(&srv, "127.0.0.1", 0) == 0);   /* ephemeral port */
    assert(srv.tcp_listen_fd >= 0);
    ps_ipc_server_shutdown(&srv);
    printf("  PASS: non-IPv4 TCP bind address refused (no 0.0.0.0 fallback)\n");
}

int main(void)
{
    printf("test_ipc_framing:\n");
    test_encode_frame();
    test_frame_reader();
    test_frame_reader_empty_first_payload();
    test_peer_uid_socketpair();
    test_owner_only_socket();
    test_world_access_legacy();
    test_client_uid_non_root();
    test_drop_during_callback_keeps_payload();
    test_tcp_bind_addr_validation();
    printf("All tests passed.\n");
    return 0;
}
