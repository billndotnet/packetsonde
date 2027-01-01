#include "../probe/agent_trace.h"

#include "ps_test_assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "ipc.h"
#include "json_scan.h"

static int run, passed;
#define CHECK(c, m) do { run++; if (c) passed++; else printf("  FAIL: %s (line %d)\n", m, __LINE__); } while (0)

#define J "\"job_id\":\"cli-1-1\",\"destination\":\"example.net\","
static char g_b[8][512];
static const char *hopj(int slot, int ttl, const char *rest)
{
    snprintf(g_b[slot], sizeof(g_b[slot]), "{" J "\"hop_number\":%d,\"address\":\"192.0.2.%d\"%s}", ttl, ttl, rest);
    return g_b[slot];
}

/* A one-shot stand-in for the agent: accepts one client, reads its request,
 * then (mode 1) answers with a short trace, or (mode 0) hangs up. */
static char g_sock[108];
static pid_t fake_agent(int mode)
{
    snprintf(g_sock, sizeof(g_sock), "/tmp/ps_at_test_%ld_%d.sock", (long)getpid(), mode);
    unlink(g_sock);
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa; memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX; snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", g_sock);
    assert(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 1) == 0);
    pid_t pid = fork();
    if (pid != 0) { close(ls); return pid; }
    struct ps_ipc_conn c; c.fd = accept(ls, NULL, NULL);
    static char ch[256], pl[4096], id[64], f[1024];
    if (c.fd >= 0 && ps_ipc_recv(&c, ch, sizeof(ch), pl, sizeof(pl), 3000) == 0 && mode == 1 &&
        strcmp(ch, "traceroute.request") == 0 && ps_jscan_key_str(pl, "job_id", id, sizeof(id)) > 0) {
        snprintf(f, sizeof(f), "{\"job_id\":\"someone-else\",\"hop_number\":1,\"address\":\"203.0.113.1\"}");
        ps_ipc_send(&c, "traceroute.hop", f);
        snprintf(f, sizeof(f), "{\"job_id\":\"%s\",\"hop_number\":2,\"address\":\"192.0.2.2\"}", id);
        ps_ipc_send(&c, "traceroute.hop", f);
        snprintf(f, sizeof(f), "{\"job_id\":\"%s\",\"hop_number\":1,\"address\":\"192.0.2.1\"}", id);
        ps_ipc_send(&c, "traceroute.hop", f);
        snprintf(f, sizeof(f), "{\"job_id\":\"%s\",\"reached_destination\":true,\"hop_count\":2}", id);
        ps_ipc_send(&c, "traceroute.complete", f);
        usleep(100 * 1000);
        snprintf(f, sizeof(f), "{\"job_id\":\"%s\",\"pings\":[],\"mpls_segments\":[]}", id);
        ps_ipc_send(&c, "traceroute.analysis", f);
        usleep(200 * 1000);
    }
    if (mode == 2) usleep(3000 * 1000);          /* took the request, says nothing */
    if (c.fd >= 0) close(c.fd);
    _exit(0);
}
static long ms_now(void)
{ struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L; }

int main(void)
{
    struct ps_at_result r;
    struct ps_at_collector *c;
    const char *COMPLETE = "{" J "\"reached_destination\":true,\"hop_count\":3}";
    const char *ANALYSIS = "{" J "\"pings\":[],\"mpls_segments\":[]}";

    /* test_collect_order */
    c = ps_at_collector_new("cli-1-1", 0);
    CHECK(ps_at_collector_feed(c, "traceroute.hop", hopj(0, 3, "")) == 0, "hop: not finished");
    ps_at_collector_feed(c, "traceroute.hop", hopj(1, 1, ""));
    ps_at_collector_feed(c, "traceroute.hop", hopj(2, 2, ""));
    CHECK(ps_at_collector_feed(c, "traceroute.complete", COMPLETE) == 0, "complete: not finished, analysis expected");
    CHECK(ps_at_collector_complete_seen(c) == 1, "complete seen");
    CHECK(ps_at_collector_feed(c, "traceroute.analysis", ANALYSIS) == 1, "analysis: finished");
    ps_at_collector_take(c, &r);
    CHECK(r.n_hops == 3 && r.hops[0].ttl == 1 && r.hops[1].ttl == 2 && r.hops[2].ttl == 3, "hops sorted by ttl");
    CHECK(r.n_hops == 3 && strcmp(r.hops[0].json, g_b[1]) == 0 && strcmp(r.hops[2].json, g_b[0]) == 0, "hop json byte-identical");
    CHECK(r.complete_json && strcmp(r.complete_json, COMPLETE) == 0 && r.analysis_json && strcmp(r.analysis_json, ANALYSIS) == 0,
          "complete and analysis kept verbatim");
    CHECK(r.paths_json == NULL, "no paths frame");
    ps_agent_trace_free(&r);
    CHECK(r.hops == NULL && r.n_hops == 0 && r.complete_json == NULL, "free clears the result");

    /* test_replace */
    c = ps_at_collector_new("cli-1-1", 0);
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_number\":4,\"address\":\"\",\"is_filtered\":true}");
    ps_at_collector_feed(c, "traceroute.hop", hopj(0, 4, ",\"correction\":true"));
    ps_at_collector_take(c, &r);
    CHECK(r.n_hops == 1 && strcmp(r.hops[0].json, g_b[0]) == 0, "a later frame for the same ttl replaces the earlier one");
    ps_agent_trace_free(&r);

    /* test_other_job */
    c = ps_at_collector_new("cli-1-1", 0);
    ps_at_collector_feed(c, "traceroute.hop", "{\"job_id\":\"cli-1-10\",\"destination\":\"cli-1-1\",\"hop_number\":1,\"address\":\"192.0.2.1\"}");
    CHECK(ps_at_collector_feed(c, "traceroute.complete", "{\"job_id\":\"cli-1-10\"}") == 0 && !ps_at_collector_complete_seen(c), "another job's complete is ignored");
    ps_at_collector_take(c, &r);
    CHECK(r.n_hops == 0 && r.complete_json == NULL, "another job's frames are ignored");
    ps_agent_trace_free(&r);

    /* test_no_analysis */
    c = ps_at_collector_new("cli-1-1", 0);
    ps_at_collector_feed(c, "traceroute.hop", hopj(0, 1, ""));
    CHECK(ps_at_collector_feed(c, "traceroute.complete", COMPLETE) == 0 && ps_at_collector_complete_seen(c), "complete only: feed returns 0");
    ps_at_collector_take(c, &r);
    CHECK(r.complete_json != NULL && r.analysis_json == NULL && r.n_hops == 1, "no analysis: NULL");
    ps_agent_trace_free(&r);

    /* test_dublin */
    c = ps_at_collector_new("cli-1-1", 1);
    ps_at_collector_feed(c, "traceroute.hop", hopj(0, 2, ",\"flow_id\":1"));
    ps_at_collector_feed(c, "traceroute.hop", hopj(1, 2, ",\"flow_id\":0"));
    ps_at_collector_feed(c, "traceroute.hop", hopj(2, 1, ",\"flow_id\":1"));
    const char *PATHS = "{" J "\"flow_count\":2,\"unique_paths\":1,\"paths\":[]}";
    CHECK(ps_at_collector_feed(c, "dublin.complete", PATHS) == 0, "dublin summary: not finished yet");
    CHECK(ps_at_collector_feed(c, "traceroute.complete", COMPLETE) == 1, "dublin: finished on traceroute.complete");
    ps_at_collector_take(c, &r);
    CHECK(r.n_hops == 3 && r.hops[0].flow_id == 0 && r.hops[0].ttl == 2 && r.hops[1].flow_id == 1 && r.hops[1].ttl == 1 &&
          r.hops[2].flow_id == 1 && r.hops[2].ttl == 2, "dublin: both flows kept at the same ttl, sorted by (flow, ttl)");
    CHECK(r.paths_json && strcmp(r.paths_json, PATHS) == 0, "dublin: paths frame kept");
    ps_agent_trace_free(&r);

    /* test_bad_frames */
    c = ps_at_collector_new("cli-1-1", 0);
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"address\":\"192.0.2.1\"}");
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_number\":0}");
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_number\":999}");
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_number\":2,\"flow_id\":99}");
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_number\":2,\"flow_id\":-1}");
    ps_at_collector_feed(c, "traceroute.hop", "{" J "\"hop_num");
    ps_at_collector_feed(c, "traceroute.hop", "");
    ps_at_collector_feed(c, "traceroute.hop", NULL);
    ps_at_collector_feed(c, NULL, "{}");
    ps_at_collector_feed(c, "other", hopj(0, 1, ""));
    ps_at_collector_take(c, &r);
    CHECK(r.n_hops == 0, "bad frames are ignored");
    ps_agent_trace_free(&r);

    /* test_request_json */
    char b[512];
    struct ps_at_request q = { .destination = "192.0.2.1", .method = "tcp", .tcp_port = 443, .hop_wait_ms = 2000, .hop_ping = 0, .max_hops = 20 };
    CHECK(ps_at_request_json(&q, "cli-1-1", b, sizeof(b)) > 0, "request built");
    CHECK(strstr(b, "{\"job_id\":\"cli-1-1\",\"destination\":\"192.0.2.1\",\"method\":\"tcp\"") == b, "request: id, destination, method first");
    CHECK(strstr(b, "\"max_hops\":20") && strstr(b, "\"tcp_port\":443") && strstr(b, "\"hop_wait_ms\":2000") && strstr(b, "\"hop_ping\":false"),
          "request: max_hops, tcp_port, hop_wait_ms, hop_ping false");
    struct ps_at_request d = { .destination = "example.net", .method = "icmp", .hop_ping = 1 };
    CHECK(ps_at_request_json(&d, "cli-1-2", b, sizeof(b)) > 0 && !strstr(b, "tcp_port") && !strstr(b, "hop_wait_ms") &&
          !strstr(b, "hop_ping") && !strstr(b, "\"af\"") && strstr(b, "\"max_hops\":30"), "request defaults: optional keys omitted, 30 hops");
    struct ps_at_request v6 = { .destination = "2001:db8::1", .method = "icmp", .hop_ping = 1 };
    CHECK(ps_at_request_json(&v6, "cli-1-3", b, sizeof(b)) > 0 && strstr(b, "\"af\":6"), "request: IPv6 literal sets af 6");
    struct ps_at_request bad = { .destination = "x\",\"method\":\"dublin", .method = "icmp", .hop_ping = 1 };
    CHECK(ps_at_request_json(&bad, "cli-1-4", b, sizeof(b)) == -1, "request: a destination with quotes is refused");
    bad.destination = "";
    CHECK(ps_at_request_json(&bad, "cli-1-4", b, sizeof(b)) == -1, "request: empty destination refused");
    bad.destination = "example.net"; bad.method = "nope";
    CHECK(ps_at_request_json(&bad, "cli-1-4", b, sizeof(b)) == -1, "request: unknown method refused");
    CHECK(ps_at_request_json(&d, "cli-1-2", b, 10) == -1, "request: too small a buffer");

    /* socket path and availability */
    setenv("PS_AGENT_SOCKET", "/tmp/from-env.sock", 1);
    CHECK(strcmp(ps_agent_trace_socket("/tmp/explicit.sock"), "/tmp/explicit.sock") == 0, "socket: explicit wins");
    CHECK(strcmp(ps_agent_trace_socket(NULL), "/tmp/from-env.sock") == 0, "socket: then the environment");
    unsetenv("PS_AGENT_SOCKET");
    CHECK(strstr(ps_agent_trace_socket(NULL), "agent.sock") != NULL, "socket: then the default");
    CHECK(ps_agent_trace_available("/nonexistent/dir/agent.sock") != 0, "no agent at a missing path");
    CHECK(ps_agent_trace_available("none") != 0 && ps_agent_trace_available("-") != 0 && ps_agent_trace_available("") != 0,
          "socket none / - / empty: no agent");
    setenv("PS_AGENT_SOCKET", "/tmp/from-env.sock", 1);
    setenv("PS_AGENT_SOCKET_LOCKED", "1", 1);
    CHECK(strcmp(ps_agent_trace_socket("/tmp/explicit.sock"), "/tmp/from-env.sock") == 0, "locked: an explicit path is ignored");
    unsetenv("PS_AGENT_SOCKET");
    CHECK(strcmp(ps_agent_trace_socket("/tmp/explicit.sock"), "none") == 0, "locked without a socket: none, never the explicit path or the default");
    unsetenv("PS_AGENT_SOCKET_LOCKED");

    /* A socket handed down by a parent agent (PS_AGENT_SOCKET_FD) wins over everything. */
    {
        int sv[2], pp[2];
        char num[16], want[24];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(pp) == 0, "socket pair");
        snprintf(num, sizeof(num), "%d", sv[1]);
        snprintf(want, sizeof(want), "fd:%d", sv[1]);
        setenv("PS_AGENT_SOCKET_FD", num, 1);
        setenv("PS_AGENT_SOCKET", "/tmp/from-env.sock", 1);
        CHECK(strcmp(ps_agent_trace_socket("/tmp/explicit.sock"), want) == 0, "inherited socket: chosen over explicit and env paths");
        CHECK(ps_agent_trace_available(want) == 0, "inherited socket: available");
        CHECK(ps_agent_trace_available(want) == 0 && write(sv[1], "", 0) == 0, "inherited socket: still open after the check");
        snprintf(num, sizeof(num), "%d", pp[0]);
        setenv("PS_AGENT_SOCKET_FD", num, 1);
        CHECK(strcmp(ps_agent_trace_socket(NULL), "/tmp/from-env.sock") == 0, "inherited fd that is not a Unix socket: ignored");
        setenv("PS_AGENT_SOCKET_FD", "3x", 1);
        CHECK(strcmp(ps_agent_trace_socket(NULL), "/tmp/from-env.sock") == 0, "malformed fd number: ignored");
        setenv("PS_AGENT_SOCKET_FD", "99999", 1);
        CHECK(strcmp(ps_agent_trace_socket(NULL), "/tmp/from-env.sock") == 0, "fd that is not open: ignored");
        CHECK(ps_agent_trace_available("fd:99999") != 0 && ps_agent_trace_available("fd:") != 0 && ps_agent_trace_available("fd:-1") != 0,
              "fd: paths that name no socket: no agent");
        unsetenv("PS_AGENT_SOCKET_FD"); unsetenv("PS_AGENT_SOCKET");
        close(sv[0]); close(sv[1]); close(pp[0]); close(pp[1]);
    }
    struct ps_at_result none;
    CHECK(ps_agent_trace_run("/nonexistent/dir/agent.sock", &d, &none) == -1 && none.n_hops == 0, "run: cannot connect is -1");

    /* Against a stand-in agent over a real socket. */
    struct ps_at_request live = { .destination = "192.0.2.50", .method = "icmp", .hop_ping = 1, .timeout_ms = 8000 };
    pid_t pid = fake_agent(1);
    CHECK(ps_agent_trace_available(g_sock) == 0, "stand-in agent is reachable");
    waitpid(pid, NULL, 0);                      /* that connection used up the one-shot server */
    pid = fake_agent(1);
    long t0 = ms_now();
    int rc = ps_agent_trace_run(g_sock, &live, &r);
    CHECK(rc == 0 && r.n_hops == 2 && r.hops[0].ttl == 1 && r.hops[1].ttl == 2, "run: hops collected in order, other jobs ignored");
    CHECK(r.complete_json && r.analysis_json, "run: complete and analysis collected");
    CHECK(ms_now() - t0 < 2000, "run: returns as soon as the analysis arrives");
    ps_agent_trace_free(&r);
    waitpid(pid, NULL, 0); unlink(g_sock);

    pid = fake_agent(0);
    t0 = ms_now();
    rc = ps_agent_trace_run(g_sock, &live, &r);
    CHECK(rc == -3 && r.n_hops == 0, "run: the agent hanging up mid-trace is -3");
    CHECK(ms_now() - t0 < 2000, "run: and it is noticed at once, not at the timeout");
    ps_agent_trace_free(&r);
    waitpid(pid, NULL, 0); unlink(g_sock);

    /* An agent that accepts the request and never answers (job table full, a
     * method it does not have): give up after the first-frame wait. */
    pid = fake_agent(2);
    live.first_frame_ms = 400;
    t0 = ms_now();
    rc = ps_agent_trace_run(g_sock, &live, &r);
    CHECK(rc == -3 && r.n_hops == 0, "run: a silent agent is -3");
    CHECK(ms_now() - t0 >= 350 && ms_now() - t0 < 2000, "run: after the first-frame wait, not the whole timeout");
    ps_agent_trace_free(&r);
    kill(pid, SIGKILL); waitpid(pid, NULL, 0); unlink(g_sock);

    printf("%d/%d checks passed\n", passed, run);
    return passed == run ? 0 : 1;
}
