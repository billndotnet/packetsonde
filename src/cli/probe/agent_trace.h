#ifndef PS_AGENT_TRACE_H
#define PS_AGENT_TRACE_H

/*
 * agent_trace.h -- run a traceroute on the local agent's engine over its
 * socket and collect the frames. This is how `probe traceroute` (and so a
 * --via trace, which runs `probe traceroute` on the remote host) gets the
 * agent's methods, reply metadata, hop pings and MPLS analysis.
 */

#include <stddef.h>

#define PS_AT_MAX_HOPS          64
#define PS_AT_MAX_FLOWS         32
#define PS_AT_ANALYSIS_GRACE_MS 2500

struct ps_at_request {
    const char *destination;
    const char *method;        /* icmp | paris | udp | tcp | dublin */
    int max_hops;              /* 0 = agent default */
    int tcp_port;              /* 0 = agent default */
    int hop_wait_ms;           /* 0 = agent default */
    int hop_ping;              /* 1 default, 0 = send "hop_ping":false */
    int af;                    /* 4 | 6; 0 = 6 when the destination is an IPv6 literal, else the agent's default */
    int timeout_ms;            /* overall; 0 = 120000 */
    int first_frame_ms;        /* give up if the agent sends nothing for the job this long; 0 = 20000 */
};

struct ps_at_hop { int ttl; int flow_id; char *json; };   /* json: the final traceroute.hop payload */

struct ps_at_result {
    struct ps_at_hop *hops; int n_hops;   /* sorted by (flow_id, ttl); one per (flow_id, ttl) */
    char *complete_json;                  /* NULL if the trace timed out */
    char *analysis_json;                  /* NULL if none arrived within the grace */
    char *paths_json;                     /* Dublin path summary frame, if any */
};

/* 0 = agent reachable at socket_path (connects and disconnects). */
int  ps_agent_trace_available(const char *socket_path);
/* Resolve the socket path: explicit, else $PS_AGENT_SOCKET, else the agent's
 * default. With $PS_AGENT_SOCKET_LOCKED set (an agent running this program
 * for a --via request) only $PS_AGENT_SOCKET counts. "none" or "-" means
 * there is no agent socket: available / run then report no agent.
 * If $PS_AGENT_SOCKET_FD names an open Unix stream socket (handed down by an
 * agent), the result is "fd:N" whatever else is set; ps_agent_trace_run()
 * uses that socket once and closes it. */
const char *ps_agent_trace_socket(const char *explicit_path);
/* 0 ok; -1 cannot connect; -2 send failed (or bad request); -3 timed out
 * before traceroute.complete (out holds the hops that did arrive). */
int  ps_agent_trace_run(const char *socket_path, const struct ps_at_request *req,
                        struct ps_at_result *out);
void ps_agent_trace_free(struct ps_at_result *r);

/* The traceroute.request payload. Returns its length, or -1 (does not fit,
 * or the destination / method holds characters no host name or method has). */
int  ps_at_request_json(const struct ps_at_request *req, const char *job_id, char *buf, size_t cap);

/* Pure frame collector, used by ps_agent_trace_run and tested directly. */
struct ps_at_collector;
struct ps_at_collector *ps_at_collector_new(const char *job_id, int is_dublin);
int  ps_at_collector_feed(struct ps_at_collector *c, const char *channel, const char *payload); /* 1 = finished */
int  ps_at_collector_complete_seen(const struct ps_at_collector *c);
int  ps_at_collector_frames(const struct ps_at_collector *c);   /* frames taken for this job */
void ps_at_collector_take(struct ps_at_collector *c, struct ps_at_result *out);   /* also frees c */

#endif /* PS_AGENT_TRACE_H */
