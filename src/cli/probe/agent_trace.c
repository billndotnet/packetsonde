/*
 * agent_trace.c -- see agent_trace.h.
 */

#include "agent_trace.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ipc.h"
#include "json.h"
#include "json_scan.h"

#define AT_CHAN_SZ   256
#define AT_PAYL_SZ   (256 * 1024)
#define AT_MAX_ENTRIES (PS_AT_MAX_HOPS * PS_AT_MAX_FLOWS)

/* ---- request ---------------------------------------------------------- */

static int dest_ok(const char *d)
{
    if (!d || !*d || strlen(d) > 255) return 0;
    for (; *d; d++) {
        const char c = *d;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_' || c == ':' || c == '%')) return 0;
    }
    return 1;
}

static int method_ok(const char *m)
{
    static const char *const k[] = { "icmp", "icmp4", "icmp6", "paris", "paris4", "paris6", "udp", "tcp", "dublin" };
    if (!m) return 0;
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) if (strcmp(m, k[i]) == 0) return 1;
    return 0;
}

int ps_at_request_json(const struct ps_at_request *req, const char *job_id, char *buf, size_t cap)
{
    if (!req || !job_id || !buf || !dest_ok(req->destination) || !method_ok(req->method)) return -1;
    int af = req->af;
    if (af != 4 && af != 6) af = strchr(req->destination, ':') ? 6 : 0;

    struct ps_json j;
    ps_json_init(&j, buf, cap);
    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",      job_id);
    ps_json_key_string(&j, "destination", req->destination);
    ps_json_key_string(&j, "method",      req->method);
    ps_json_key_int   (&j, "max_hops",    req->max_hops > 0 ? req->max_hops : 30);
    if (req->tcp_port > 0)    ps_json_key_int (&j, "tcp_port",    req->tcp_port);
    if (req->hop_wait_ms > 0) ps_json_key_int (&j, "hop_wait_ms", req->hop_wait_ms);
    if (af)                   ps_json_key_int (&j, "af",          af);
    if (!req->hop_ping)       ps_json_key_bool(&j, "hop_ping",    0);
    ps_json_object_end(&j);
    const int n = ps_json_finish(&j);
    return n > 0 ? n : -1;
}

/* ---- collector -------------------------------------------------------- */

struct ps_at_collector {
    char   job_id[64];
    int    is_dublin;
    int    complete, finished, frames;
    struct ps_at_hop *hops;
    int    n_hops, cap_hops;
    char  *complete_json, *analysis_json, *paths_json;
};

struct ps_at_collector *ps_at_collector_new(const char *job_id, int is_dublin)
{
    struct ps_at_collector *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    snprintf(c->job_id, sizeof(c->job_id), "%s", job_id ? job_id : "");
    c->is_dublin = is_dublin;
    return c;
}

int ps_at_collector_complete_seen(const struct ps_at_collector *c) { return c ? c->complete : 0; }
int ps_at_collector_frames(const struct ps_at_collector *c) { return c ? c->frames : 0; }

static void keep(char **slot, const char *payload)
{
    char *d = strdup(payload);
    if (!d) return;
    free(*slot);
    *slot = d;
}

static void on_hop(struct ps_at_collector *c, const char *payload)
{
    long ttl = 0, flow = 0;
    if (ps_jscan_key_long(payload, "hop_number", &ttl) != 0 || ttl < 1 || ttl > PS_AT_MAX_HOPS) return;
    if (ps_jscan_key(payload, "flow_id") &&
        (ps_jscan_key_long(payload, "flow_id", &flow) != 0 || flow < 0 || flow >= PS_AT_MAX_FLOWS)) return;

    for (int i = 0; i < c->n_hops; i++) {
        if (c->hops[i].ttl == (int)ttl && c->hops[i].flow_id == (int)flow) { keep(&c->hops[i].json, payload); return; }
    }
    if (c->n_hops >= AT_MAX_ENTRIES) return;
    if (c->n_hops == c->cap_hops) {
        const int ncap = c->cap_hops ? c->cap_hops * 2 : 32;
        struct ps_at_hop *nh = realloc(c->hops, (size_t)ncap * sizeof(*nh));
        if (!nh) return;
        c->hops = nh;
        c->cap_hops = ncap;
    }
    char *d = strdup(payload);
    if (!d) return;
    c->hops[c->n_hops].ttl     = (int)ttl;
    c->hops[c->n_hops].flow_id = (int)flow;
    c->hops[c->n_hops].json    = d;
    c->n_hops++;
}

int ps_at_collector_feed(struct ps_at_collector *c, const char *channel, const char *payload)
{
    if (!c || !channel || !payload) return 0;
    const int is_hop      = strcmp(channel, "traceroute.hop") == 0;
    const int is_complete = strcmp(channel, "traceroute.complete") == 0;
    const int is_analysis = strcmp(channel, "traceroute.analysis") == 0;
    const int is_paths    = strcmp(channel, "dublin.complete") == 0;
    if (!is_hop && !is_complete && !is_analysis && !is_paths) return c->finished;

    char id[sizeof(c->job_id)];
    if (ps_jscan_key_str(payload, "job_id", id, sizeof(id)) < 0 || strcmp(id, c->job_id) != 0) return c->finished;

    c->frames++;
    if (is_hop) {
        on_hop(c, payload);
    } else if (is_paths) {
        keep(&c->paths_json, payload);
    } else if (is_complete) {
        keep(&c->complete_json, payload);
        c->complete = 1;
        if (c->is_dublin) c->finished = 1;       /* Dublin traces publish no analysis */
    } else {
        keep(&c->analysis_json, payload);
        if (c->complete) c->finished = 1;
    }
    return c->finished;
}

static int hop_cmp(const void *a, const void *b)
{
    const struct ps_at_hop *x = a, *y = b;
    if (x->flow_id != y->flow_id) return x->flow_id - y->flow_id;
    return x->ttl - y->ttl;
}

void ps_at_collector_take(struct ps_at_collector *c, struct ps_at_result *out)
{
    if (!c) { if (out) memset(out, 0, sizeof(*out)); return; }
    if (c->n_hops > 1) qsort(c->hops, (size_t)c->n_hops, sizeof(c->hops[0]), hop_cmp);
    if (out) {
        out->hops          = c->hops;
        out->n_hops        = c->n_hops;
        out->complete_json = c->complete_json;
        out->analysis_json = c->analysis_json;
        out->paths_json    = c->paths_json;
    } else {
        struct ps_at_result r = { c->hops, c->n_hops, c->complete_json, c->analysis_json, c->paths_json };
        ps_agent_trace_free(&r);
    }
    free(c);
}

void ps_agent_trace_free(struct ps_at_result *r)
{
    if (!r) return;
    for (int i = 0; i < r->n_hops; i++) free(r->hops[i].json);
    free(r->hops);
    free(r->complete_json);
    free(r->analysis_json);
    free(r->paths_json);
    memset(r, 0, sizeof(*r));
}

/* ---- socket ----------------------------------------------------------- */

/* "none" / "-" / empty: this host has no agent socket to use. */
static int no_socket(const char *path)
{
    return !path || !*path || strcmp(path, "none") == 0 || strcmp(path, "-") == 0;
}

/* Is fd an open AF_UNIX stream socket? */
static int unix_stream_fd(int fd)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    int type = 0;
    socklen_t tl = sizeof(type);
    if (fd < 0) return 0;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 || type != SOCK_STREAM) return 0;
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0 || ss.ss_family != AF_UNIX) return 0;
    return 1;
}

/* "fd:N" names an inherited, already connected socket: N, or -1 if the path
 * is not of that form or N is not such a socket. */
static int path_fd(const char *path)
{
    if (!path || strncmp(path, "fd:", 3) != 0) return -1;
    const char *p = path + 3;
    if (!*p) return -1;
    long n = 0;
    for (; *p; p++) {
        if (*p < '0' || *p > '9' || n > 100000) return -1;
        n = n * 10 + (*p - '0');
    }
    return unix_stream_fd((int)n) ? (int)n : -1;
}

const char *ps_agent_trace_socket(const char *explicit_path)
{
    /* An agent that starts this program may hand it a connected socket. */
    const char *efd = getenv("PS_AGENT_SOCKET_FD");
    if (efd && *efd && strlen(efd) < 8) {
        static char fdpath[16];
        snprintf(fdpath, sizeof(fdpath), "fd:%s", efd);
        if (path_fd(fdpath) >= 0) return fdpath;
    }
    const char *env = getenv("PS_AGENT_SOCKET");
    /* An agent that starts this program for a --via request names its own
     * socket and locks the choice: nothing on the command line (which the
     * remote client wrote) may point it anywhere else. */
    const char *locked = getenv("PS_AGENT_SOCKET_LOCKED");
    if (locked && *locked && strcmp(locked, "0") != 0) return (env && *env) ? env : "none";
    if (explicit_path && *explicit_path) return explicit_path;
    if (env && *env) return env;
#ifdef __APPLE__
    return "/tmp/packetsonde-agent.sock";
#else
    return "/run/packetsonde/agent.sock";
#endif
}

/* A bare connect: unlike ps_ipc_connect it prints nothing when there is no agent. */
static int quiet_connect(const char *path)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) return -1;
    memcpy(sa.sun_path, path, strlen(path) + 1);
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    return fd;
}

int ps_agent_trace_available(const char *socket_path)
{
    if (no_socket(socket_path)) return -1;
    if (strncmp(socket_path, "fd:", 3) == 0) return path_fd(socket_path) >= 0 ? 0 : -1;   /* not ours to close yet */
    const int fd = quiet_connect(socket_path);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int ps_agent_trace_run(const char *socket_path, const struct ps_at_request *req,
                       struct ps_at_result *out)
{
    static unsigned counter;
    if (out) memset(out, 0, sizeof(*out));
    if (!req || !out) return -2;
    if (no_socket(socket_path)) return -1;

    char job_id[64], request[1024];
    snprintf(job_id, sizeof(job_id), "cli-%ld-%u", (long)getpid(), ++counter);
    if (ps_at_request_json(req, job_id, request, sizeof(request)) < 0) return -2;

    struct ps_ipc_conn conn;
    conn.fd = strncmp(socket_path, "fd:", 3) == 0 ? path_fd(socket_path) : quiet_connect(socket_path);
    if (conn.fd < 0) return -1;

    struct ps_at_collector *c = ps_at_collector_new(job_id, strcmp(req->method, "dublin") == 0);
    char *payload = malloc(AT_PAYL_SZ);
    if (!c || !payload || ps_ipc_send(&conn, "traceroute.request", request) < 0) {
        free(payload);
        ps_at_collector_take(c, NULL);
        ps_ipc_disconnect(&conn);
        return -2;
    }

    char channel[AT_CHAN_SZ];
    long deadline = now_ms() + (req->timeout_ms > 0 ? req->timeout_ms : 120000);
    /* An agent that takes the request and cannot run it says nothing at all. */
    const long first_by = now_ms() + (req->first_frame_ms > 0 ? req->first_frame_ms : 20000);
    int finished = 0, grace_set = 0;
    while (!finished) {
        long left = deadline - now_ms();
        if (ps_at_collector_frames(c) == 0 && first_by - now_ms() < left) left = first_by - now_ms();
        if (left <= 0) break;
        struct pollfd pfd = { .fd = conn.fd, .events = POLLIN };
        const int pr = poll(&pfd, 1, left < 250 ? (int)left : 250);
        if (pr == 0) continue;                                   /* quiet: keep waiting */
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (!(pfd.revents & POLLIN)) break;                      /* the agent hung up */
        if (ps_ipc_recv(&conn, channel, sizeof(channel), payload, AT_PAYL_SZ, 1000) != 0) break;
        finished = ps_at_collector_feed(c, channel, payload);
        if (!grace_set && ps_at_collector_complete_seen(c)) {
            /* The path is known; the analysis follows shortly or not at all. */
            const long g = now_ms() + PS_AT_ANALYSIS_GRACE_MS;
            if (g < deadline) deadline = g;
            grace_set = 1;
        }
    }
    const int complete = ps_at_collector_complete_seen(c);
    free(payload);
    ps_ipc_disconnect(&conn);
    ps_at_collector_take(c, out);
    return complete ? 0 : -3;
}
