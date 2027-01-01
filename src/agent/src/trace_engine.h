#ifndef PS_TRACE_ENGINE_H
#define PS_TRACE_ENGINE_H

/*
 * trace_engine.h -- windowed hop scheduler shared by the TTL-walking
 * traceroute modules (ICMP / Paris, UDP, TCP).
 *
 * A module owns sockets, probe encoding and reply parsing. The engine owns
 * the per-TTL state of one trace and decides what to send and when to
 * publish:
 *
 *   - Sliding window: up to PS_TR_WINDOW TTLs are in flight (probed, neither
 *     answered nor given up). As soon as one settles, the next TTL is
 *     started, so a silent TTL working through its retries does not hold up
 *     the TTLs behind it.
 *   - Each TTL has its own timeout: 0.8 s / 0.8 s / 1.5 s per attempt until
 *     the path has answered, then 3 x the slowest RTT seen + 100 ms (between
 *     half of and the whole fixed value). A silent TTL is re-sent (up to
 *     PS_TR_MAX_ATTEMPTS in total, each attempt waiting longer) unless
 *     PS_TR_RETRY_MAX_SILENT hops directly below it have already been given
 *     up as silent: a dead tail costs one timeout per PS_TR_WINDOW hops.
 *   - Once a terminal reply (destination reached / unreachable) is in, no
 *     TTL beyond it is started or retried. Silent TTLs in front of it are
 *     always retried, so the destination is not reported too far away.
 *   - Hops are published in TTL order, each as soon as every TTL before it
 *     is settled (answered hops are not held back by a later silent one).
 *     Exception: an intermediate hop (time exceeded) that answers while an
 *     earlier TTL is still unsettled is published at once ("early"), so a
 *     consumer can show it live; it is not published again in order.
 *     Terminal replies and silent hops still wait for TTL order, and the
 *     trace still ends in TTL order. A consumer places hops by TTL.
 *   - A reply for a TTL that was already published as silent (a late reply)
 *     is published again as a correction, also for PS_TR_LINGER_USEC after
 *     the trace completed. A consumer replaces the hop with the same TTL.
 *
 * Time is always passed in by the caller (microseconds, monotonic), so the
 * engine is deterministic under test.
 */

#include <stddef.h>
#include <stdint.h>

#include "reply_meta.h"

#define PS_TR_WINDOW            4      /* TTLs in flight at a time */
#define PS_TR_MAX_ATTEMPTS      3      /* first probe + 2 retries */
#define PS_TR_MAX_TTL           64     /* per-TTL history depth; max_hops is clamped to this */
#define PS_TR_RETRY_MAX_SILENT  3      /* retry only while fewer hops directly below are silent */
#define PS_TR_DEFAULT_DEAD_GAP  12     /* stop after this many silent hops once the path replied */
/* Pacing: probes to low TTLs are shared by every concurrent trace (they hit
 * the same first routers, which rate-limit ICMP errors), so they draw from a
 * token bucket per (address family, TTL): a burst, then one per interval. */
#define PS_TR_PACE_MAX_TTL      3
#define PS_TR_PACE_BURST        6
#define PS_TR_PACE_INTERVAL_USEC (500 * 1000ULL)
/* First probes of successive TTLs go out at least this far apart. */
#define PS_TR_STAGGER_USEC      (25 * 1000ULL)
#define PS_TR_LINGER_USEC       (3 * 1000000ULL) /* accept late replies this long after completion */
#define PS_TR_HOP_JSON_MAX      4096   /* a traceroute.hop frame with the largest reply metadata */

/* Hop pings: once a hop has answered with time-exceeded, its address gets
 * one ICMP echo. The echo reply's TTL, next to the time-exceeded's, is what
 * MPLS tunnel detection needs. Results are cached agent-wide per address and
 * the sends are paced agent-wide, so concurrent and repeated traces through
 * the same routers ping each of them once. */
#define PS_TR_PING_INTERVAL_USEC  (20 * 1000ULL)        /* all traces together: one ping per interval */
#define PS_TR_PING_TIMEOUT_USEC   (1000 * 1000ULL)
#define PS_TR_PING_CACHE_USEC     (600 * 1000000ULL)    /* a result (answered or not) is reused this long */
#define PS_TR_PING_CACHE_SIZE     1024
/* After traceroute.complete, the analysis is published once every ping has
 * settled, and no later than this. */
#define PS_TR_ANALYSIS_WAIT_USEC  (1500 * 1000ULL)

enum ps_tr_kind {
    PS_TR_KIND_NONE = 0,
    PS_TR_KIND_TIME_EXCEEDED,          /* intermediate hop */
    PS_TR_KIND_DEST,                   /* destination answered (echo reply, port unreachable, SYN-ACK/RST) */
    PS_TR_KIND_UNREACH,                /* other ICMP unreachable: the path ends here */
};

struct ps_tr_hop {
    uint64_t sent_usec[PS_TR_MAX_ATTEMPTS]; /* send time of each attempt */
    uint64_t send_due;      /* when `pending`: the next attempt goes out at/after this time */
    uint64_t sent_at;       /* when the latest attempt went out (caller's clock; timeouts run from it) */
    uint8_t  pending;       /* an attempt is scheduled but not sent yet */
    uint8_t  attempts;      /* attempts sent so far */
    uint8_t  replied;
    uint8_t  final;         /* given up as silent: no further attempts */
    uint8_t  published;     /* a traceroute.hop frame has been emitted */
    uint8_t  early;         /* published ahead of TTL order (answered while an earlier TTL was unsettled) */
    uint8_t  kind;          /* enum ps_tr_kind (when replied) */
    uint8_t  attempt;       /* which attempt the reply answered */
    int16_t  icmp_type;     /* -1 = not an ICMP reply */
    int16_t  icmp_code;
    double   rtt_ms;
    char     addr[64];      /* responder ("" = silent) */
    struct ps_reply_meta meta;  /* what else the reply said (meta.have == 0: nothing) */
    uint16_t ping_ref;      /* ping cache slot + 1 for this responder (0 = none yet) */
    uint8_t  ping_mine;     /* this trace sent that ping (else it came from the cache) */
    uint8_t  ping_skip;     /* this responder is not pinged */
};

struct ps_tr;

struct ps_tr_ops {
    /* Send attempt `attempt` (0-based) of the probe for `ttl`. Return the send
     * timestamp in usec if the transport knows it, else 0 (the engine then
     * uses `now`). */
    uint64_t (*send)(struct ps_tr *t, int ttl, int attempt, uint64_t now);
    /* Publish one hop. correction = 1: this TTL was published before as
     * silent and a late reply has now arrived (publish "correction":true). */
    void (*publish_hop)(struct ps_tr *t, int ttl, const struct ps_tr_hop *hop, int correction);
    /* The trace ended. reason: reached | unreachable | dead_gap | max_hops */
    void (*publish_complete)(struct ps_tr *t, int reached, int hop_count, const char *reason);
    /* Optional. Send one ICMP echo request to a hop's address. Return the
     * send timestamp in usec if the transport knows it, else 0. NULL: this
     * trace sends no hop pings. */
    uint64_t (*send_ping)(struct ps_tr *t, const char *addr, uint64_t now);
    /* Optional. Called once per trace after publish_complete, when every hop
     * ping has settled or PS_TR_ANALYSIS_WAIT_USEC has passed: publish what
     * takes more than one reply to know (ping results, MPLS segments). */
    void (*publish_analysis)(struct ps_tr *t);
};

enum ps_tr_ping_state { PS_TR_PING_NONE = 0, PS_TR_PING_SENT, PS_TR_PING_REPLIED, PS_TR_PING_TIMEOUT };

/* One cached hop ping. */
struct ps_tr_ping {
    char     addr[64];
    int      af;
    uint8_t  state;                               /* enum ps_tr_ping_state */
    uint8_t  reply_ttl, init_ttl, return_hops;    /* when REPLIED */
    double   rtt_ms;                              /* when REPLIED */
    uint64_t sent_usec;                           /* send stamp (transport clock if known) */
    uint64_t sent_at;                             /* when it was sent, caller's clock */
    uint64_t settled_usec;                        /* when it was answered or timed out */
};

struct ps_tr {
    const struct ps_tr_ops *ops;
    void    *owner;                 /* the module's job */
    int      af;                    /* AF_INET / AF_INET6 (pacing key) */
    char     dest_addr[64];         /* numeric destination: an unreachable from it counts as reached */
    int      max_hops;
    int      max_dead_gap;

    int      cur_hop;               /* first TTL not published yet */
    int      next_ttl;              /* first TTL not started yet */
    int      term_ttl;              /* lowest TTL with a terminal reply (0 = none) */
    uint64_t launch_due;            /* earliest send time of the next new TTL (stagger) */
    int      rtt_seen;              /* a reply with a usable RTT has come in */
    uint64_t rtt_max_usec;          /* slowest RTT seen so far (drives the timeouts) */
    uint64_t hop_wait_usec;         /* total wait for an unanswered TTL (ps_tr_set_hop_wait); 0 = default */
    int      any_reply_seen;
    int      consec_dead_hops;      /* published silent hops since the last reply (after any_reply_seen) */
    int      reached;
    int      done;                  /* traceroute.complete published */
    uint64_t done_usec;             /* when */
    int      hop_ping;              /* send hop pings (ps_tr_set_hop_ping) */
    int      analysis_done;         /* publish_analysis called */
    uint64_t ping_wait_since;       /* waiting for the shared ping budget since then (0 = not waiting) */
    uint64_t linger_until;          /* when done: late replies accepted until then */
    struct ps_tr_hop hops[PS_TR_MAX_TTL + 1];   /* index = TTL */
};

/* The clock modules use for engine calls (monotonic usec). Tests replace it
 * so on_job / on_response / tick share one synthetic timeline. */
typedef uint64_t (*ps_tr_clock_fn)(void);
void     ps_tr_set_clock(ps_tr_clock_fn fn);   /* NULL = ps_platform_now_usec */
uint64_t ps_tr_now(void);

/* Low-TTL pacing shared by all traces (and the Dublin module). Returns 1 and
 * consumes a token if a probe for (af, ttl), wanted since `due`, may go out
 * now; TTLs above PS_TR_PACE_MAX_TTL always pass. Tokens go to the request
 * that has waited longest (oldest `due`), so retries do not starve other
 * jobs' first probes. */
int  ps_tr_pace_take(int af, int ttl, uint64_t due, uint64_t now);
void ps_tr_pace_reset(void);   /* tests */

/* Per-request hop wait: the total wait for an unanswered TTL across its
 * attempts. The default 0.8 / 0.8 / 1.5 s schedule (3.1 s) scales to it;
 * 0 = default; clamped to PS_TR_HOP_WAIT_MIN_MS..PS_TR_HOP_WAIT_MAX_MS. */
#define PS_TR_HOP_WAIT_MIN_MS   500
#define PS_TR_HOP_WAIT_MAX_MS   10000
void     ps_tr_set_hop_wait(struct ps_tr *t, int hop_wait_ms);
uint64_t ps_tr_hop_attempt_timeout_usec(uint64_t hop_wait_usec, int attempt);
/* Timeout of attempt n of this trace (the hop wait, then RTT-based once the path has answered). */
uint64_t ps_tr_timeout_usec(const struct ps_tr *t, int attempt);

/* Fixed (longest) timeout of attempt n (0-based). */
uint64_t ps_tr_attempt_timeout_usec(int attempt);

/* Initialise and start the first TTLs. */
void ps_tr_start(struct ps_tr *t, const struct ps_tr_ops *ops, void *owner,
                 int af, const char *dest_addr, int max_hops, uint64_t now);

/* A reply matched this trace for `ttl`. attempt < 0 = unknown (the latest
 * attempt is assumed). rx_usec is the receive time. icmp_type < 0 = not an
 * ICMP reply. Returns 1 if the reply was used, 0 if it was ignored. */
int  ps_tr_on_reply(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                    const char *addr, int icmp_type, int icmp_code,
                    uint64_t rx_usec, uint64_t now);

/* As ps_tr_on_reply, and keeps what else the reply said (`meta`, may be
 * NULL) on the hop for the module to publish. */
int  ps_tr_on_reply_meta(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                         const char *addr, int icmp_type, int icmp_code,
                         const struct ps_reply_meta *meta,
                         uint64_t rx_usec, uint64_t now);

/* Hop pings on or off for this trace (default on). Call after ps_tr_start. */
void ps_tr_set_hop_ping(struct ps_tr *t, int enabled);

/* The agent-wide ping cache. ps_tr_ping_get: the entry for an address, or
 * NULL (never pinged, or the result has expired). ps_tr_ping_reply: an echo
 * reply from `addr` arrived with `reply_ttl`; returns 1 if it answered a
 * ping in flight. */
const struct ps_tr_ping *ps_tr_ping_get(int af, const char *addr, uint64_t now);
int  ps_tr_ping_reply(int af, const char *addr, int reply_ttl, uint64_t rx_usec);
void ps_tr_ping_reset(void);
/* Cache entries examined by lookups since start (a cost counter for tests and diagnostics). */
uint64_t ps_tr_ping_stat_compares(void);   /* tests */

/* The ping result for the responder of `ttl`, or NULL (silent hop, not a
 * time-exceeded hop, pings off, not sent yet). `*cached` (may be NULL) = 1
 * if this trace did not send the ping itself. */
const struct ps_tr_ping *ps_tr_hop_ping(const struct ps_tr *t, int ttl, int *cached, uint64_t now);

/* Build one traceroute.hop payload for an engine hop: the fields every
 * module publishes, then the reply metadata. `dest_kind` names a destination
 * reply for this probe type ("echo_reply", "port_unreachable", "tcp_reply").
 * The metadata is best effort: if the frame does not fit with it, it is
 * built without. Returns the length, or <= 0 if even that does not fit. */
int  ps_tr_hop_json(char *buf, size_t cap, const char *job_id, const char *destination,
                    const char *dest_ip, int af, int hop_number, const struct ps_tr_hop *hop,
                    const char *hostname, const char *dest_kind, int correction);
void ps_tr_set_hop_json_cap(size_t cap);   /* tests: lower the frame size limit; 0 = default */

/* Drive timeouts and scheduled sends. */
void ps_tr_tick(struct ps_tr *t, uint64_t now);

/* 1 while the trace is running or still accepting late replies. */
int  ps_tr_alive(const struct ps_tr *t, uint64_t now);

#endif /* PS_TRACE_ENGINE_H */
