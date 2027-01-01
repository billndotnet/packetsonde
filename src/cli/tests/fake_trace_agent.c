/*
 * fake_trace_agent.c -- test stand-in for the agent's traceroute service.
 *
 *   fake_trace_agent <socket> <fixture.jsonl>
 *
 * Listens on a Unix socket with the agent's IPC framing. On a
 * traceroute.request it writes the request payload to <socket>.request and
 * replays the fixture: one {"channel":"…","payload":{…}} per line, with
 * JOBID replaced by the request's job id; a {"sleep_ms":N} line pauses.
 * Runs until killed. Connections that send nothing (a reachability check)
 * are dropped.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "ipc.h"
#include "json_scan.h"

static char g_pl[65536], g_line[65536], g_out[65536];

static void replay(struct ps_ipc_conn *c, const char *fixture, const char *job_id)
{
    FILE *f = fopen(fixture, "r");
    if (!f) return;
    while (fgets(g_line, sizeof(g_line), f)) {
        long ms = 0;
        if (ps_jscan_key_long(g_line, "sleep_ms", &ms) == 0) { usleep((useconds_t)ms * 1000); continue; }
        char channel[128];
        const char *pv = ps_jscan_key(g_line, "payload");
        const char *pe = ps_jscan_skip(pv);
        if (ps_jscan_key_str(g_line, "channel", channel, sizeof(channel)) <= 0 || !pv || !pe) continue;
        size_t o = 0;
        for (const char *p = pv; p < pe && o + 64 < sizeof(g_out); ) {
            if (strncmp(p, "JOBID", 5) == 0) { o += (size_t)snprintf(g_out + o, 64, "%s", job_id); p += 5; }
            else g_out[o++] = *p++;
        }
        g_out[o] = '\0';
        if (ps_ipc_send(c, channel, g_out) < 0) break;
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc != 3) { fprintf(stderr, "usage: fake_trace_agent <socket> <fixture>\n"); return 2; }
    signal(SIGPIPE, SIG_IGN);
    unlink(argv[1]);
    const int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", argv[1]);
    if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 8) != 0) { perror("fake_trace_agent"); return 1; }

    for (;;) {
        struct ps_ipc_conn c;
        c.fd = accept(ls, NULL, NULL);
        if (c.fd < 0) continue;
        char ch[128], id[64];
        if (ps_ipc_recv(&c, ch, sizeof(ch), g_pl, sizeof(g_pl), 2000) == 0 &&
            strcmp(ch, "traceroute.request") == 0 && ps_jscan_key_str(g_pl, "job_id", id, sizeof(id)) > 0) {
            char path[256];
            snprintf(path, sizeof(path), "%s.request", argv[1]);
            FILE *rf = fopen(path, "w");
            if (rf) { fputs(g_pl, rf); fputc('\n', rf); fclose(rf); }
            replay(&c, argv[2], id);
            char b;
            while (read(c.fd, &b, 1) > 0) { }        /* until the client hangs up */
        }
        close(c.fd);
    }
}
