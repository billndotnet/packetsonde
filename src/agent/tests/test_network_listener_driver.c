/*
 * test_network_listener_driver -- hosts the network_listener module in a
 * tiny standalone process so the bash e2e test can drive a real
 * `packetsonde --via` against it.
 *
 * Uses the module's init/shutdown directly. SIGTERM triggers shutdown.
 */
#include "packetsonde/module_api.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void ps_info(const char *fmt, ...)  { (void)fmt; }
void ps_warn(const char *fmt, ...)  { (void)fmt; }
void ps_error(const char *fmt, ...) { (void)fmt; }
void ps_debug(const char *fmt, ...) { (void)fmt; }

int ps_module_register(const ps_module_t *mod) { (void)mod; return 0; }

/* Pull in the module source directly. */
#include "modules/network_listener.c"

/* Stand-in for the agent's ps_ipc_server_client_pair(): a fresh connection
 * to the Unix socket named by PS_TEST_AGENT_CONNECT (a stand-in agent). */
#include <sys/un.h>
static int test_agent_client(void *ud) {
    const char *path = ud;
    struct sockaddr_un sa; memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) return -1;
    strcpy(sa.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static volatile sig_atomic_t g_stop = 0;
static void on_term(int sig) { (void)sig; g_stop = 1; }

int main(void) {
    signal(SIGTERM, on_term);
    signal(SIGINT,  on_term);
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    if (getenv("PS_TEST_AGENT_CONNECT"))
        ps_nl_set_agent_client_hook(test_agent_client, getenv("PS_TEST_AGENT_CONNECT"));
    if (nl_init(&ctx) != 0) {
        fprintf(stderr, "test_network_listener_driver: init failed\n");
        return 1;
    }
    while (!g_stop) sleep(1);
    nl_shutdown(&ctx);
    return 0;
}
