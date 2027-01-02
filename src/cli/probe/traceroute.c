#include "../args.h"
#include "../output/output.h"
#include "../runstate.h"
#include "../util/fail_on.h"
#include "agent_trace.h"
#include "finding.h"
#include "json.h"
#include "json_scan.h"
#include "ptr_cache.h"
#include "strbuf.h"
#include "traceroute.h"
#include "ulid.h"

int ps_probe_traceroute_run(int argc, char **argv, const struct ps_args *opts);

#include <getopt.h>
#include <netdb.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(void) {
    fprintf(stderr,
        "Usage: packetsonde probe traceroute <target> "
        "[--proto udp|tcp|icmp] [--mode classic|paris|dublin] [--port N] "
        "[--max-gap K] (stop after K dead hops; default 5, 0=off) "
        "[--ptr] [--ptr-timeout MS] "
        "[--engine auto|agent|local] [--agent-socket PATH] [--hop-wait MS] [--no-hop-ping]\n"
        "Defaults: --proto udp --mode classic --port 33434 (udp) / 80 (tcp).\n"
        "Engine: auto runs the trace on the local agent when one is listening\n"
        "(windowed probing, reply metadata, MPLS analysis) and otherwise in-process.\n"
        "--hop-wait and --no-hop-ping apply to the agent engine only.\n"
        "TCP: connect-based, hits stateful firewalls that drop UDP.\n"
        "ICMP: echo-request, all modes treated as classic.\n");
}

struct tr_emit_ctx {
    struct ps_output          *out;
    const char                *run_id;
    const char                *self_host;
    const char                *target;
    struct ps_traceroute_opts *to;
    struct ps_ptr_cache       *ptr;       /* NULL unless --ptr */
    int                        ptr_timeout_ms;
};

static int tr_emit_cb(const struct ps_tr_hop *h, void *u) {
    struct tr_emit_ctx *c = u;
    char ptr_name[256] = "";
    if (c->ptr && h->addr[0])
        ps_ptr_cache_wait(c->ptr, h->addr, c->ptr_timeout_ms, ptr_name, sizeof(ptr_name));

    char title[512];
    if (h->addr[0] && ptr_name[0])
        snprintf(title, sizeof(title), "hop %d: %s (%s) (%.1f ms)",
                 h->ttl, ptr_name, h->addr, h->rtt_us / 1000.0);
    else if (h->addr[0])
        snprintf(title, sizeof(title), "hop %d: %s (%.1f ms)",
                 h->ttl, h->addr, h->rtt_us / 1000.0);
    else
        snprintf(title, sizeof(title), "hop %d: *", h->ttl);

    /* ptr_name is getnameinfo()/NI_NAMEREQD output (DNS charset) and c->target
     * has already resolved successfully (else no hops would be emitted), so both
     * are JSON-safe; no escaping needed. "ptr" is always present for a stable
     * schema; "traced" records the run's destination per-hop. */
    char ev[640];
    snprintf(ev, sizeof(ev),
             "{\"proto\":\"%s\",\"mode\":\"%s\",\"ttl\":%d,\"rtt_us\":%ld,"
             "\"reached_dst\":%s,\"ptr\":\"%s\",\"traced\":\"%s\",\"engine\":\"local\"}",
             ps_tr_proto_str(c->to->proto), ps_tr_mode_str(c->to->mode),
             h->ttl, h->rtt_us, h->reached_dst ? "true" : "false", ptr_name, c->target);

    struct ps_finding f;
    ps_finding_init(&f, c->run_id, "cli.probe.traceroute", c->self_host,
                    "probe.traceroute.hop", PS_SEV_INFO, PS_CONF_FIRM, title);
    /* The hop's target is the hop itself (its IP) — NOT the trace destination,
     * so a "*" (no-reply) hop has no target instead of displaying the dest name. */
    if (h->addr[0]) ps_finding_set_target_ip(&f, h->addr, 0);
    ps_finding_set_evidence_json(&f, ev);
    ps_output_emit(c->out, &f);
    return 0;   /* Phase 2 adds SIGINT-driven stop here */
}

/* ---- agent engine ------------------------------------------------------ */

enum tr_engine { TR_ENGINE_AUTO = 0, TR_ENGINE_AGENT, TR_ENGINE_LOCAL };

/* Names and labels come from the network: keep them from driving a terminal. */
static void tr_printable(char *s)
{
    for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = '?';
}

/* The agent method for a proto / mode pair. */
static const char *tr_agent_method(const struct ps_traceroute_opts *to)
{
    if (to->mode == PS_TR_MODE_DUBLIN) return "dublin";
    if (to->proto == PS_TR_PROTO_TCP)  return "tcp";
    if (to->proto == PS_TR_PROTO_ICMP) return to->mode == PS_TR_MODE_PARIS ? "paris" : "icmp";
    return "udp";
}

/* Append ,"key":<value copied verbatim from obj> if obj has the key and it
 * fits; an evidence object is never left half-written. */
static void tr_copy_key(char *ev, size_t limit, size_t *off, const char *obj, const char *key)
{
    const char *v = ps_jscan_key(obj, key);
    const char *e = ps_jscan_skip(v);
    if (!v || !e) return;
    (void)ps_appendf(ev, limit, off, ",\"%s\":%.*s", key, (int)(e - v), v);
}

/* Start an evidence object with the keys every traceroute finding has.
 * Returns the offset after them (the object is still open). */
static size_t tr_ev_begin(char *ev, size_t cap, const struct ps_traceroute_opts *to,
                          int ttl, long rtt_us, int reached, const char *ptr, const char *traced)
{
    struct ps_json j;
    ps_json_init(&j, ev, cap);
    ps_json_object_begin(&j);
    if (to) {
        ps_json_key_string(&j, "proto", ps_tr_proto_str(to->proto));
        ps_json_key_string(&j, "mode",  ps_tr_mode_str(to->mode));
    }
    if (ttl > 0) {
        ps_json_key_int (&j, "ttl",         ttl);
        ps_json_key_int (&j, "rtt_us",      rtt_us);
        ps_json_key_bool(&j, "reached_dst", reached);
        ps_json_key_string(&j, "ptr",       ptr ? ptr : "");
    }
    ps_json_key_string(&j, "traced", traced);
    ps_json_key_string(&j, "engine", "agent");
    return j.error ? 0 : j.len;
}

static void tr_emit_agent_hop(struct tr_emit_ctx *c, const struct ps_at_hop *h, int reached_by_complete)
{
    char addr[64] = "", host[256] = "", kind[32] = "";
    (void)ps_jscan_key_str(h->json, "address",    addr, sizeof(addr));
    (void)ps_jscan_key_str(h->json, "hostname",   host, sizeof(host));
    (void)ps_jscan_key_str(h->json, "reply_kind", kind, sizeof(kind));
    tr_printable(addr);
    tr_printable(host);
    const char *name = (host[0] && strcmp(host, addr) != 0) ? host : "";

    double rtt_ms = 0.0;
    const char *r = ps_jscan_first(ps_jscan_key(h->json, "rtts"));
    const int have_rtt = r && ps_jscan_double(r, &rtt_ms) == 0;
    const long rtt_us = have_rtt ? (long)(rtt_ms * 1000.0 + 0.5) : 0;
    const int reached = addr[0] && (strcmp(kind, "echo_reply") == 0 || strcmp(kind, "tcp_reply") == 0 ||
                                    strcmp(kind, "port_unreachable") == 0 || reached_by_complete);

    char title[PS_FIND_TITLE_MAX];
    size_t t = 0;
    if (addr[0] && name[0]) (void)ps_appendf(title, sizeof(title), &t, "hop %d: %s (%s) (%.1f ms)", h->ttl, name, addr, rtt_ms);
    else if (addr[0])       (void)ps_appendf(title, sizeof(title), &t, "hop %d: %s (%.1f ms)", h->ttl, addr, rtt_ms);
    else                    (void)ps_appendf(title, sizeof(title), &t, "hop %d: *", h->ttl);
    for (const char *e = ps_jscan_first(ps_jscan_key(h->json, "mpls")); e; e = ps_jscan_next(e)) {
        long label = 0;
        if (ps_jscan_key_long(e, "label", &label) == 0) (void)ps_appendf(title, sizeof(title), &t, " [MPLS %ld]", label);
    }

    char ev[PS_FIND_EVIDENCE_MAX];
    size_t off = tr_ev_begin(ev, sizeof(ev) - 2, c->to, h->ttl, rtt_us, reached, name, c->target);
    if (off == 0) return;
    static const char *const copy[] = { "reply_kind", "icmp_type", "icmp_code", "icmp_code_name", "flow_id",
                                        "mpls", "reply", "quote", "mtu", "tcp", "iface", "ext" };
    for (size_t i = 0; i < sizeof(copy) / sizeof(copy[0]); i++)
        tr_copy_key(ev, sizeof(ev) - 2, &off, h->json, copy[i]);
    ev[off++] = '}'; ev[off] = '\0';

    struct ps_finding f;
    ps_finding_init(&f, c->run_id, "cli.probe.traceroute", c->self_host,
                    "probe.traceroute.hop", PS_SEV_INFO, PS_CONF_FIRM, title);
    if (addr[0]) ps_finding_set_target_ip(&f, addr, 0);
    ps_finding_set_evidence_json(&f, ev);
    ps_output_emit(c->out, &f);
}

static void tr_set_dest_target(struct ps_finding *f, const char *dest_ip, const char *target)
{
    if (dest_ip[0]) ps_finding_set_target_ip(f, dest_ip, 0);
    else            ps_finding_set_target_hostname(f, target, 0);
}

static void tr_emit_agent_analysis(struct tr_emit_ctx *c, const char *json)
{
    /* Low-confidence segments are guesses that differ between methods on the
     * same path: they stay in the evidence and out of the headline. */
    int segs = 0, guesses = 0;
    long hidden_total = 0;
    char detail[PS_FIND_TITLE_MAX] = "";
    size_t d = 0;
    for (const char *e = ps_jscan_first(ps_jscan_key(json, "mpls_segments")); e; e = ps_jscan_next(e)) {
        long from = 0, hidden = 0;
        int exact = 0;
        char kind[16] = "unknown", conf[12] = "low";
        (void)ps_jscan_key_str(e, "confidence", conf, sizeof(conf));
        if (strcmp(conf, "low") == 0) { guesses++; continue; }
        segs++;
        if (ps_jscan_key_long(e, "hidden_hops", &hidden) != 0 || hidden < 1 || hidden > 255) continue;
        (void)ps_jscan_key_long(e, "from_ttl", &from);
        (void)ps_jscan_key_bool(e, "hidden_exact", &exact);
        (void)ps_jscan_key_str(e, "kind", kind, sizeof(kind));
        tr_printable(kind);
        tr_printable(conf);
        hidden_total += hidden;
        (void)ps_appendf(detail, sizeof(detail), &d, "; after hop %ld: %s%ld hidden hop%s (MPLS tunnel, %s, %s confidence)",
                         from, exact ? "" : "~", hidden, hidden == 1 ? "" : "s", kind, conf);
    }
    char title[PS_FIND_TITLE_MAX];
    size_t t = 0;
    title[0] = '\0';
    if (segs == 0) (void)ps_appendf(title, sizeof(title), &t, "MPLS: no tunnels detected");
    else           (void)ps_appendf(title, sizeof(title), &t, "MPLS: %d tunnel segment%s, %ld hidden hop%s",
                                    segs, segs == 1 ? "" : "s", hidden_total, hidden_total == 1 ? "" : "s");
    if (guesses)   (void)ps_appendf(title, sizeof(title), &t, " (%d low-confidence guess%s not counted)",
                                    guesses, guesses == 1 ? "" : "es");
    (void)ps_appendf(title, sizeof(title), &t, "%s", detail);

    /* Segments first: if the ping list of a long path does not fit, it is
     * the part left out (and said so). */
    char ev[PS_FIND_EVIDENCE_MAX];
    size_t off = tr_ev_begin(ev, sizeof(ev) - 2, NULL, 0, 0, 0, NULL, c->target);
    if (off == 0) return;
    const char *sv = ps_jscan_key(json, "mpls_segments"), *se = ps_jscan_skip(sv);
    const char *pv = ps_jscan_key(json, "pings"),         *pe = ps_jscan_skip(pv);
    if (!sv || !se || ps_appendf(ev, sizeof(ev) - 2, &off, ",\"mpls_segments\":%.*s", (int)(se - sv), sv) != 0)
        (void)ps_appendf(ev, sizeof(ev) - 2, &off, ",\"mpls_segments\":[],\"mpls_segments_omitted\":true");
    if (!pv || !pe || ps_appendf(ev, sizeof(ev) - 2, &off, ",\"pings\":%.*s", (int)(pe - pv), pv) != 0)
        (void)ps_appendf(ev, sizeof(ev) - 2, &off, ",\"pings\":[],\"pings_omitted\":true");
    ev[off++] = '}'; ev[off] = '\0';

    char dest_ip[64] = "";
    (void)ps_jscan_key_str(json, "dest_ip", dest_ip, sizeof(dest_ip));
    struct ps_finding f;
    ps_finding_init(&f, c->run_id, "cli.probe.traceroute", c->self_host,
                    "probe.traceroute.analysis", PS_SEV_INFO, PS_CONF_FIRM, title);
    tr_set_dest_target(&f, dest_ip, c->target);
    ps_finding_set_evidence_json(&f, ev);
    ps_output_emit(c->out, &f);
}

static void tr_emit_agent_paths(struct tr_emit_ctx *c, const char *json)
{
    long flows = 0, unique = 0;
    (void)ps_jscan_key_long(json, "flow_count", &flows);
    (void)ps_jscan_key_long(json, "unique_paths", &unique);
    char title[PS_FIND_TITLE_MAX];
    snprintf(title, sizeof(title), "paths: %ld distinct over %ld flows", unique, flows);

    char ev[PS_FIND_EVIDENCE_MAX];
    size_t off = tr_ev_begin(ev, sizeof(ev) - 2, NULL, 0, 0, 0, NULL, c->target);
    if (off == 0) return;
    static const char *const copy[] = { "flow_count", "unique_paths", "reached_destination",
                                        "divergence_hops", "convergence_hops", "paths" };
    for (size_t i = 0; i < sizeof(copy) / sizeof(copy[0]); i++)
        tr_copy_key(ev, sizeof(ev) - 2, &off, json, copy[i]);
    ev[off++] = '}'; ev[off] = '\0';

    char dest_ip[64] = "";
    (void)ps_jscan_key_str(json, "dest_ip", dest_ip, sizeof(dest_ip));
    struct ps_finding f;
    ps_finding_init(&f, c->run_id, "cli.probe.traceroute", c->self_host,
                    "probe.traceroute.paths", PS_SEV_INFO, PS_CONF_FIRM, title);
    tr_set_dest_target(&f, dest_ip, c->target);
    ps_finding_set_evidence_json(&f, ev);
    ps_output_emit(c->out, &f);
}

static int tr_resolves(const char *target)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(target, NULL, &hints, &res) != 0 || !res) return 0;
    freeaddrinfo(res);
    return 1;
}

/* Run the trace on the agent and emit its findings.
 * Returns 0 done; 1 failed (reported); -1 the agent could not take it (nothing emitted). */
static int tr_run_agent(struct tr_emit_ctx *c, const char *socket_path, int hop_wait_ms, int hop_ping)
{
    struct ps_at_request req;
    memset(&req, 0, sizeof(req));
    req.destination = c->target;
    req.method      = tr_agent_method(c->to);
    req.tcp_port    = c->to->proto == PS_TR_PROTO_TCP ? c->to->dst_port : 0;
    req.hop_wait_ms = hop_wait_ms;
    req.hop_ping    = hop_ping;
    if (hop_wait_ms > 15000) req.first_frame_ms = hop_wait_ms + 5000;   /* a silent first hop takes this long to report */

    struct ps_at_result res;
    const int rc = ps_agent_trace_run(socket_path, &req, &res);
    if (rc == -1 || rc == -2) { ps_agent_trace_free(&res); return -1; }
    /* Hung up (or silent) before a single frame: it did not run the trace,
     * e.g. its client table was full. */
    if (rc == -3 && res.n_hops == 0 && !res.complete_json) { ps_agent_trace_free(&res); return -1; }

    int reached = 0;
    if (res.complete_json) (void)ps_jscan_key_bool(res.complete_json, "reached_destination", &reached);
    const int single_flow = strcmp(req.method, "dublin") != 0;
    for (int i = 0; i < res.n_hops; i++) {
        const int last = single_flow && i == res.n_hops - 1;
        tr_emit_agent_hop(c, &res.hops[i], last && reached);
    }
    if (res.paths_json)    tr_emit_agent_paths(c, res.paths_json);
    if (res.analysis_json) tr_emit_agent_analysis(c, res.analysis_json);
    ps_agent_trace_free(&res);
    if (rc == -3) {
        fprintf(stderr, "probe traceroute: agent trace timed out\n");
        return 1;
    }
    return 0;
}

int ps_probe_traceroute_run(int argc, char **argv, const struct ps_args *opts) {
    if (argc < 2) { usage(); return 2; }

    struct ps_traceroute_opts to = PS_TRACEROUTE_DEFAULTS;
    int port_set = 0;
    int enable_ptr = 0;
    int ptr_timeout_ms = 300;
    enum tr_engine engine = TR_ENGINE_AUTO;
    const char *agent_socket = opts->socket_path;   /* global --socket, if given */
    int hop_wait_ms = 0;
    int hop_ping = 1;

    static const struct option longopts[] = {
        { "proto",       required_argument, NULL, 'p' },
        { "mode",        required_argument, NULL, 'm' },
        { "port",        required_argument, NULL, 'P' },
        { "max-gap",     required_argument, NULL, 'g' },
        { "ptr",         no_argument,       NULL, 'r' },
        { "ptr-timeout", required_argument, NULL, 't' },
        { "engine",       required_argument, NULL, 'e' },
        { "agent-socket", required_argument, NULL, 's' },
        { "hop-wait",     required_argument, NULL, 'w' },
        { "no-hop-ping",  no_argument,       NULL, 'n' },
        { NULL, 0, NULL, 0 }
    };
    /* getopt does not permute here (POSIX environments stop option scanning at
     * the first non-option), so a target placed before options used to drop the
     * trailing options. Handle the single positional explicitly: when getopt
     * stops at a non-option, capture it as the target, step past it, and resume
     * — so options may appear before, after, or around the target. */
    const char *target = NULL;
    optind = 1;
    for (;;) {
        int c = getopt_long(argc, argv, "", longopts, NULL);
        if (c == -1) {
            if (optind < argc) {                 /* stopped at a non-option */
                if (target) {
                    fprintf(stderr, "probe traceroute: unexpected extra argument '%s'\n", argv[optind]);
                    return 2;
                }
                target = argv[optind++];         /* capture target, resume parsing */
                continue;
            }
            break;                                /* no args left: done */
        }
        switch (c) {
            case 'p':
                if      (!strcmp(optarg, "udp"))  to.proto = PS_TR_PROTO_UDP;
                else if (!strcmp(optarg, "tcp"))  to.proto = PS_TR_PROTO_TCP;
                else if (!strcmp(optarg, "icmp")) to.proto = PS_TR_PROTO_ICMP;
                else { usage(); return 2; }
                break;
            case 'm':
                if      (!strcmp(optarg, "classic")) to.mode = PS_TR_MODE_CLASSIC;
                else if (!strcmp(optarg, "paris"))   to.mode = PS_TR_MODE_PARIS;
                else if (!strcmp(optarg, "dublin"))  to.mode = PS_TR_MODE_DUBLIN;
                else { usage(); return 2; }
                break;
            case 'P':
                to.dst_port = (uint16_t)atoi(optarg);
                port_set = 1;
                break;
            case 'g': to.max_gap = atoi(optarg); break;
            case 'r': enable_ptr = 1; break;
            case 't': ptr_timeout_ms = atoi(optarg); break;
            case 'e':
                if      (!strcmp(optarg, "auto"))  engine = TR_ENGINE_AUTO;
                else if (!strcmp(optarg, "agent")) engine = TR_ENGINE_AGENT;
                else if (!strcmp(optarg, "local")) engine = TR_ENGINE_LOCAL;
                else { usage(); return 2; }
                break;
            case 's': agent_socket = optarg; break;
            case 'w': hop_wait_ms = atoi(optarg); break;
            case 'n': hop_ping = 0; break;
            default: usage(); return 2;
        }
    }

    if (!target) { usage(); return 2; }

    /* TCP traceroute targets a service port, not the UDP traceroute port. */
    if (to.proto == PS_TR_PROTO_TCP && !port_set) to.dst_port = 80;

    char self_host[256] = ""; gethostname(self_host, sizeof(self_host));
    char run_id[PS_ULID_STRLEN + 1]; ps_ulid_new(run_id, sizeof(run_id));

    struct ps_output_opts oopts; memset(&oopts, 0, sizeof(oopts));
    switch (opts->fmt) {
        case PS_FMT_TEXT:  oopts.fmt_force = PS_OFMT_TEXT;  break;
        case PS_FMT_JSON:  oopts.fmt_force = PS_OFMT_JSON;  break;
        case PS_FMT_JSONL: oopts.fmt_force = PS_OFMT_JSONL; break;
        case PS_FMT_QUIET: oopts.fmt_force = PS_OFMT_QUIET; break;
        default:           oopts.fmt_force = 0;             break;
    }
    oopts.color = opts->no_color ? 0 : 1;
    struct ps_output out; ps_output_init(&out, &oopts);

    struct ps_ptr_cache *ptr = enable_ptr ? ps_ptr_cache_new() : NULL;
    struct tr_emit_ctx ctx = {
        .out = &out, .run_id = run_id, .self_host = self_host,
        .target = target, .to = &to, .ptr = ptr, .ptr_timeout_ms = ptr_timeout_ms,
    };

    /* The agent engine, when asked for or when an agent is listening. */
    if (engine != TR_ENGINE_LOCAL) {
        const char *sock = ps_agent_trace_socket(agent_socket);
        const int have = ps_agent_trace_available(sock) == 0;
        if (engine == TR_ENGINE_AGENT && !have) {
            fprintf(stderr, "probe traceroute: no agent at %s (--engine agent)\n", sock);
            if (ptr) ps_ptr_cache_free(ptr);
            ps_output_close(&out);
            return 1;
        }
        /* The agent says nothing about a name it cannot resolve: check here. */
        int arc = -1;
        if (have && tr_resolves(target)) arc = tr_run_agent(&ctx, sock, hop_wait_ms, hop_ping);
        if (arc == -1 && engine == TR_ENGINE_AGENT) {
            fprintf(stderr, "probe traceroute: the agent could not run a trace to '%s'\n", target);
            arc = 1;
        }
        if (arc >= 0) {
            if (ptr) ps_ptr_cache_free(ptr);
            if (arc == 0) ps_output_snapshot(&out, &g_last_run_counts);
            ps_output_close(&out);
            return arc;
        }
        /* auto: fall through to the in-process tracer */
    }

    int rc = ps_traceroute_run_cb(target, &to, tr_emit_cb, &ctx);
    if (ptr) ps_ptr_cache_free(ptr);
    if (rc != 0) {
        fprintf(stderr,
                "probe traceroute: cannot run (proto=%s mode=%s) - "
                "udp classic requires kernel ICMP capability (cap_net_raw on "
                "Linux, sudo on macOS for raw fallback)\n",
                ps_tr_proto_str(to.proto), ps_tr_mode_str(to.mode));
        ps_output_close(&out);
        return 1;
    }
    ps_output_snapshot(&out, &g_last_run_counts);
    ps_output_close(&out);
    return 0;
}
