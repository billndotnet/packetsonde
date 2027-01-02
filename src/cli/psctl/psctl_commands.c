#include "psctl_commands.h"
#include "psctl_trace_view.h"

#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>

/* -------------------------------------------------------------------------- */
/* SIGINT handling for listen command                                          */
/* -------------------------------------------------------------------------- */

static volatile sig_atomic_t g_listen_stop = 0;

static void listen_sigint(int sig)
{
    (void)sig;
    g_listen_stop = 1;
}

/* -------------------------------------------------------------------------- */
/* Buffer sizes                                                                */
/* -------------------------------------------------------------------------- */

#define CHAN_SZ  256
#define PAYL_SZ  (256 * 1024)

/* -------------------------------------------------------------------------- */
/* psctl_cmd_modules                                                           */
/* -------------------------------------------------------------------------- */

int psctl_cmd_modules(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    (void)argc; (void)argv;
    if (psctl_send(conn, "query.modules", "{}") < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    char ch[CHAN_SZ], pl[PAYL_SZ];
    if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 5000) < 0) {
        fprintf(stderr, "psctl: no response from agent\n");
        return -1;
    }
    psctl_print_modules(pl, fmt);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_hosts                                                             */
/* -------------------------------------------------------------------------- */

int psctl_cmd_hosts(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    (void)argc; (void)argv;
    if (psctl_send(conn, "query.hosts", "{}") < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    char ch[CHAN_SZ], pl[PAYL_SZ];
    if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 5000) < 0) {
        fprintf(stderr, "psctl: no response from agent\n");
        return -1;
    }
    psctl_print_hosts(pl, fmt);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_host                                                              */
/* -------------------------------------------------------------------------- */

int psctl_cmd_host(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        fprintf(stderr, "psctl: host requires an IP address argument\n");
        return -1;
    }
    char payload[256];
    snprintf(payload, sizeof(payload), "{\"ip\":\"%s\"}", argv[0]);

    if (psctl_send(conn, "query.host", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    char ch[CHAN_SZ], pl[PAYL_SZ];
    if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 5000) < 0) {
        fprintf(stderr, "psctl: no response from agent\n");
        return -1;
    }
    psctl_print_host(pl, fmt);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_stats                                                             */
/* -------------------------------------------------------------------------- */

int psctl_cmd_stats(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    (void)argc; (void)argv;
    if (psctl_send(conn, "query.stats", "{}") < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    char ch[CHAN_SZ], pl[PAYL_SZ];
    if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 5000) < 0) {
        fprintf(stderr, "psctl: no response from agent\n");
        return -1;
    }
    psctl_print_stats(pl, fmt);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* listen helpers                                                              */
/* -------------------------------------------------------------------------- */

struct listen_ctx {
    const char   *filter;
    enum psctl_fmt fmt;
    int            count;
};

static void listen_frame_cb(const char *channel, const char *payload, void *ud)
{
    struct listen_ctx *ctx = ud;
    if (ctx->filter && ctx->filter[0]) {
        if (strstr(channel, ctx->filter) == NULL) return;
    }
    psctl_print_event(channel, payload, ctx->fmt);
    ctx->count++;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_listen                                                            */
/* -------------------------------------------------------------------------- */

int psctl_cmd_listen(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    const char *filter = (argc > 0 && argv[0]) ? argv[0] : "";

    /* Subscribe to broadcast channel by sending a listen request */
    if (psctl_send(conn, "subscribe", "{}") < 0) {
        /* Non-fatal — agent may not need an explicit subscribe */
    }

    g_listen_stop = 0;
    struct sigaction sa_new, sa_old;
    memset(&sa_new, 0, sizeof(sa_new));
    sa_new.sa_handler = listen_sigint;
    sigaction(SIGINT, &sa_new, &sa_old);

    if (fmt == PSCTL_FMT_TEXT) {
        fprintf(stderr, "Listening for events%s%s... (Ctrl+C to stop)\n",
                filter[0] ? " matching " : "", filter);
    }

    struct listen_ctx ctx = { filter, fmt, 0 };

    char ch[CHAN_SZ], pl[PAYL_SZ];
    while (!g_listen_stop) {
        if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 500) == 0) {
            listen_frame_cb(ch, pl, &ctx);
        }
    }

    sigaction(SIGINT, &sa_old, NULL);

    if (fmt == PSCTL_FMT_TEXT) {
        fprintf(stderr, "\nCaptured %d event(s).\n", ctx.count);
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_enable / disable                                                  */
/* -------------------------------------------------------------------------- */

int psctl_cmd_enable(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        fprintf(stderr, "psctl: enable requires a module name\n");
        return -1;
    }
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"action\":\"enable\",\"module\":\"%s\"}", argv[0]);
    if (psctl_send(conn, "discovery.control", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    if (fmt == PSCTL_FMT_TEXT) {
        printf("Sent enable request for module '%s'\n", argv[0]);
    } else if (fmt == PSCTL_FMT_QUIET) {
        printf("enable\t%s\tok\n", argv[0]);
    } else {
        printf("{\"action\":\"enable\",\"module\":\"%s\",\"sent\":true}\n", argv[0]);
    }
    return 0;
}

int psctl_cmd_disable(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        fprintf(stderr, "psctl: disable requires a module name\n");
        return -1;
    }
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"action\":\"disable\",\"module\":\"%s\"}", argv[0]);
    if (psctl_send(conn, "discovery.control", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    if (fmt == PSCTL_FMT_TEXT) {
        printf("Sent disable request for module '%s'\n", argv[0]);
    } else if (fmt == PSCTL_FMT_QUIET) {
        printf("disable\t%s\tok\n", argv[0]);
    } else {
        printf("{\"action\":\"disable\",\"module\":\"%s\",\"sent\":true}\n", argv[0]);
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* trace/ping helpers                                                          */
/* -------------------------------------------------------------------------- */

/* Receive frames for one trace job until it finishes or `timeout_ms` passes.
 * After traceroute.complete the wait for traceroute.analysis is bounded by
 * PSCTL_TV_ANALYSIS_GRACE_MS. Returns 1 if traceroute.complete was seen. */
static long trace_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* The waits are deadlines on the clock: the agent sends every client every
 * frame, so frames of other jobs must not use up this trace's time. */
static int trace_wait(struct psctl_conn *conn, struct psctl_trace_view *view, int timeout_ms)
{
    char ch[CHAN_SZ], pl[PAYL_SZ];
    long deadline = trace_now_ms() + timeout_ms;
    int finished = 0;
    while (!finished) {
        const long left = deadline - trace_now_ms();
        if (left <= 0) break;
        const int slice = left < 500 ? (int)left : 500;
        if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), slice) == 0) {
            const int was_complete = psctl_tv_complete_seen(view);
            finished = psctl_tv_feed(view, ch, pl);
            if (!was_complete && psctl_tv_complete_seen(view)) {
                const long grace = trace_now_ms() + PSCTL_TV_ANALYSIS_GRACE_MS;
                if (grace < deadline) deadline = grace;
            }
        }
    }
    psctl_tv_finish(view);
    return psctl_tv_complete_seen(view);
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_trace                                                             */
/* -------------------------------------------------------------------------- */

int psctl_cmd_trace(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        fprintf(stderr, "psctl: trace requires a destination\n");
        return -1;
    }

    char job_id[32];
    snprintf(job_id, sizeof(job_id), "psctl-%d", getpid());

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"job_id\":\"%s\",\"destination\":\"%s\","
             "\"method\":\"icmp\",\"max_hops\":30}",
             job_id, argv[0]);

    if (fmt == PSCTL_FMT_TEXT) {
        printf("Tracing route to %s (job %s)...\n", argv[0], job_id);
        printf(" HOP  %-40s %-40s RTT\n", "HOSTNAME", "IP");
    }

    if (psctl_send(conn, "traceroute.request", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }

    struct psctl_trace_view view;
    psctl_tv_init(&view, job_id, fmt, 1, stdout);
    if (!trace_wait(conn, &view, 30000) && fmt == PSCTL_FMT_TEXT) {
        printf("Trace timed out\n");
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_ping                                                              */
/* -------------------------------------------------------------------------- */

int psctl_cmd_ping(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 1 || !argv[0] || !argv[0][0]) {
        fprintf(stderr, "psctl: ping requires a destination\n");
        return -1;
    }

    char job_id[32];
    snprintf(job_id, sizeof(job_id), "psctl-%d", getpid());

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"job_id\":\"%s\",\"destination\":\"%s\","
             "\"method\":\"icmp\",\"max_hops\":1,\"hop_ping\":false}",
             job_id, argv[0]);

    if (fmt == PSCTL_FMT_TEXT) {
        printf("Pinging %s (job %s)...\n", argv[0], job_id);
    }

    if (psctl_send(conn, "traceroute.request", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }

    struct psctl_trace_view view;
    psctl_tv_init(&view, job_id, fmt, 0, stdout);
    if (!trace_wait(conn, &view, 5000) && fmt == PSCTL_FMT_TEXT) {
        printf("Ping timed out\n");
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_probe                                                             */
/* -------------------------------------------------------------------------- */

int psctl_cmd_probe(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    if (argc < 2 || !argv[0] || !argv[1]) {
        fprintf(stderr, "psctl: probe requires <ip> <port>\n");
        return -1;
    }

    char job_id[32];
    snprintf(job_id, sizeof(job_id), "psctl-%d", getpid());

    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"job_id\":\"%s\",\"address\":\"%s\","
             "\"ports\":[%s],\"proto\":\"tcp\"}",
             job_id, argv[0], argv[1]);

    if (psctl_send(conn, "probe.request", payload) < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }

    if (fmt == PSCTL_FMT_TEXT) {
        printf("Probe %s:%s (job %s)...\n", argv[0], argv[1], job_id);
    }

    char ch[CHAN_SZ], pl[PAYL_SZ];
    int deadline_ms = 10000;
    while (deadline_ms > 0) {
        if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 500) == 0) {
            if (strstr(pl, job_id)) {
                psctl_print_event(ch, pl, fmt);
                /* Look for a "complete" or "result" channel */
                if (strstr(ch, "complete") || strstr(ch, "result")) break;
            }
        }
        deadline_ms -= 500;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_flows                                                             */
/* -------------------------------------------------------------------------- */

int psctl_cmd_flows(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    (void)argc; (void)argv;
    if (psctl_send(conn, "query.flows", "{}") < 0) {
        fprintf(stderr, "psctl: send failed\n");
        return -1;
    }
    char ch[CHAN_SZ];
    char *pl = malloc(512 * 1024);
    if (!pl) {
        fprintf(stderr, "psctl: out of memory\n");
        return -1;
    }
    int rc = psctl_recv(conn, ch, sizeof(ch), pl, 512 * 1024, 5000);
    if (rc < 0) {
        fprintf(stderr, "psctl: no response from agent\n");
        free(pl);
        return -1;
    }
    psctl_print_flows(pl, fmt);
    free(pl);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_cmd_version                                                           */
/* -------------------------------------------------------------------------- */

#ifndef PSCTL_VERSION
#define PSCTL_VERSION "0.9.0"
#endif

int psctl_cmd_version(struct psctl_conn *conn, int argc, char **argv, enum psctl_fmt fmt)
{
    (void)argc; (void)argv;

    char agent_version[64] = "(unknown)";

    /* Try to get agent version via stats query */
    if (conn && conn->fd >= 0) {
        if (psctl_send(conn, "query.stats", "{}") == 0) {
            char ch[CHAN_SZ], pl[PAYL_SZ];
            if (psctl_recv(conn, ch, sizeof(ch), pl, sizeof(pl), 3000) == 0) {
                char *p = strstr(pl, "\"agent_version\"");
                if (p) {
                    p += 15;
                    while (*p == ':' || *p == ' ') p++;
                    if (*p == '"') {
                        p++;
                        int i = 0;
                        while (*p && *p != '"' && i < 62) agent_version[i++] = *p++;
                        agent_version[i] = '\0';
                    }
                }
            }
        }
    }

    if (fmt == PSCTL_FMT_JSON) {
        printf("{\"psctl\":\"%s\",\"agent\":\"%s\"}\n",
               PSCTL_VERSION, agent_version);
    } else if (fmt == PSCTL_FMT_QUIET) {
        printf("psctl\t%s\nagent\t%s\n", PSCTL_VERSION, agent_version);
    } else {
        printf("psctl   %s\nagent   %s\n", PSCTL_VERSION, agent_version);
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* psctl_dispatch                                                              */
/* -------------------------------------------------------------------------- */

typedef int (*cmd_fn)(struct psctl_conn *, int, char **, enum psctl_fmt);

struct cmd_entry {
    const char *name;
    cmd_fn      fn;
};

static const struct cmd_entry cmd_table[] = {
    { "modules",  psctl_cmd_modules  },
    { "hosts",    psctl_cmd_hosts    },
    { "host",     psctl_cmd_host     },
    { "stats",    psctl_cmd_stats    },
    { "listen",   psctl_cmd_listen   },
    { "enable",   psctl_cmd_enable   },
    { "disable",  psctl_cmd_disable  },
    { "trace",    psctl_cmd_trace    },
    { "ping",     psctl_cmd_ping     },
    { "probe",    psctl_cmd_probe    },
    { "flows",    psctl_cmd_flows    },
    { "version",  psctl_cmd_version  },
    { NULL, NULL }
};

int psctl_dispatch(struct psctl_conn *conn, const char *cmd,
                   int argc, char **argv, enum psctl_fmt fmt)
{
    for (int i = 0; cmd_table[i].name; i++) {
        if (strcmp(cmd, cmd_table[i].name) == 0) {
            return cmd_table[i].fn(conn, argc, argv, fmt);
        }
    }
    fprintf(stderr, "psctl: unknown command '%s' (try 'help')\n", cmd);
    return -1;
}
