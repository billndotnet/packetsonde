/*
 * test_ipc_adopt.c -- in-process clients of the IPC server: a socket pair
 * made by another thread and taken up by the server's poll loop. This is how
 * a subprocess of the agent (a --via traceroute) reaches the agent's engine
 * when it cannot open the agent's socket node.
 */

#include "ps_test_assert.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ipc_server.h"
#include "ipc.h"

static int run, passed;
#define CHECK(c, m) do { run++; if (c) passed++; else printf("  FAIL: %s (line %d)\n", m, __LINE__); } while (0)

static int  g_frames;
static char g_last_channel[64], g_last_payload[256];
static void on_frame(int fd, const char *ch, const char *pl, uint32_t n, void *u)
{
    (void)fd; (void)n; (void)u;
    g_frames++;
    snprintf(g_last_channel, sizeof(g_last_channel), "%s", ch);
    snprintf(g_last_payload, sizeof(g_last_payload), "%s", pl);
}

static struct ps_ipc_server g_srv;
static void *pair_thread2(void *arg) { *(int *)arg = ps_ipc_server_client_pair(&g_srv); return NULL; }
static void pump(int n) { for (int i = 0; i < n; i++) ps_ipc_server_poll(&g_srv, 10); }

int main(void)
{
    /* No Unix socket node at all: the pair still works. */
    CHECK(ps_ipc_server_init_ex(&g_srv, "none", on_frame, NULL, NULL) == 0, "server without a socket node");

    int fd = -1;
    pthread_t th;
    pthread_create(&th, NULL, pair_thread2, &fd);
    pthread_join(th, NULL);
    CHECK(fd >= 0, "another thread gets its end of a pair");
    CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC), "the end is close-on-exec until the caller passes it on");
    CHECK(g_srv.client_count == 0, "not a client until the server polls");
    pump(2);
    CHECK(g_srv.client_count == 1, "the server took its end as a client");

    struct ps_ipc_conn c = { .fd = fd };
    CHECK(ps_ipc_send(&c, "traceroute.request", "{\"job_id\":\"x\"}") == 0, "client sends a frame");
    pump(3);
    CHECK(g_frames == 1 && strcmp(g_last_channel, "traceroute.request") == 0 && strcmp(g_last_payload, "{\"job_id\":\"x\"}") == 0,
          "the server dispatches it like any client's");

    ps_ipc_server_broadcast(&g_srv, "traceroute.hop", "{\"hop_number\":1}", 16);
    char ch[64], pl[256];
    CHECK(ps_ipc_recv(&c, ch, sizeof(ch), pl, sizeof(pl), 1000) == 0 && strcmp(ch, "traceroute.hop") == 0 &&
          strcmp(pl, "{\"hop_number\":1}") == 0, "the client receives broadcasts");

    close(fd);
    pump(3);
    CHECK(g_srv.client_count == 0, "closing the end frees the slot");

    /* Full table: the extra pair is closed by the server, the caller sees end of stream. */
    int fds[PS_IPC_MAX_CLIENTS + 1];
    for (int i = 0; i < PS_IPC_MAX_CLIENTS; i++) fds[i] = ps_ipc_server_client_pair(&g_srv);
    pump(3);
    fds[PS_IPC_MAX_CLIENTS] = ps_ipc_server_client_pair(&g_srv);
    CHECK(fds[PS_IPC_MAX_CLIENTS] >= 0, "a pair is still handed out when the table is full");
    pump(3);
    CHECK(g_srv.client_count == PS_IPC_MAX_CLIENTS, "the table takes its maximum");
    char b;
    int eofs = 0;
    for (int i = 0; i <= PS_IPC_MAX_CLIENTS; i++) {
        fcntl(fds[i], F_SETFL, O_NONBLOCK);
        if (read(fds[i], &b, 1) == 0) eofs++;
    }
    CHECK(eofs == 1, "exactly the pair that did not fit is closed");
    for (int i = 0; i <= PS_IPC_MAX_CLIENTS; i++) close(fds[i]);
    pump(3);
    CHECK(g_srv.client_count == 0, "all slots free again");

    ps_ipc_server_shutdown(&g_srv);
    CHECK(ps_ipc_server_client_pair(&g_srv) == -1, "after shutdown: no pair");

    printf("%d/%d checks passed\n", passed, run);
    return passed == run ? 0 : 1;
}
