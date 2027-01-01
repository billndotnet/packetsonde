/*
 * trace_engine.c -- windowed hop scheduler shared by the traceroute modules.
 * See trace_engine.h for the model.
 */

#include "trace_engine.h"
#include "json.h"
#include "platform/platform.h"

#include <string.h>
#include <sys/socket.h>

static ps_tr_clock_fn g_clock;

void ps_tr_set_clock(ps_tr_clock_fn fn) { g_clock = fn; }

uint64_t ps_tr_now(void) { return g_clock ? g_clock() : ps_platform_now_usec(); }

/* Longest wait per attempt: the first probe and the first retry wait 800 ms,
 * the last retry 1.5 s (slow or rate-limited hops get a longer chance). Once
 * the path has answered, the wait follows its RTTs: see timeout_usec. */
static const uint64_t k_attempt_timeout_usec[PS_TR_MAX_ATTEMPTS] = {
    800 * 1000ULL, 800 * 1000ULL, 1500 * 1000ULL,
};

/* ---- low-TTL pacing ------------------------------------------------ */

/* A waiter registration goes stale if the oldest waiter stops asking (its
 * job ended); live waiters ask every tick (~1 ms). */
#define PACE_WAIT_FRESH_USEC (50 * 1000ULL)

struct pace_bucket {
    int      init;
    uint64_t credit;     /* usec of credit; one probe costs PS_TR_PACE_INTERVAL_USEC */
    uint64_t last;       /* last refill */
    uint64_t wait_due;   /* oldest `due` among denied requests */
    uint64_t wait_at;    /* when that waiter last asked (0 = no waiter) */
};

static struct pace_bucket g_pace[2][PS_TR_PACE_MAX_TTL + 1];

void ps_tr_pace_reset(void) { memset(g_pace, 0, sizeof(g_pace)); }

int ps_tr_pace_take(int af, int ttl, uint64_t due, uint64_t now)
{
    if (ttl < 1 || ttl > PS_TR_PACE_MAX_TTL) return 1;
    struct pace_bucket *b = &g_pace[af == AF_INET6 ? 1 : 0][ttl];
    const uint64_t cap = PS_TR_PACE_BURST * PS_TR_PACE_INTERVAL_USEC;
    if (!b->init) {
        b->init   = 1;
        b->credit = cap;
        b->last   = now;
    }
    if (now > b->last) {
        b->credit += now - b->last;
        if (b->credit > cap) b->credit = cap;
    }
    b->last = now;

    const int waiter = b->wait_at != 0 && now - b->wait_at <= PACE_WAIT_FRESH_USEC;
    if (b->credit >= PS_TR_PACE_INTERVAL_USEC && (!waiter || due <= b->wait_due)) {
        b->credit -= PS_TR_PACE_INTERVAL_USEC;
        if (waiter) b->wait_at = 0;   /* the oldest waiter was served; the next one re-registers */
        return 1;
    }
    if (!waiter || due < b->wait_due) { b->wait_due = due; b->wait_at = now; }
    else if (due == b->wait_due)      { b->wait_at = now; }
    return 0;
}

uint64_t ps_tr_attempt_timeout_usec(int attempt)
{
    if (attempt < 0) attempt = 0;
    if (attempt >= PS_TR_MAX_ATTEMPTS) attempt = PS_TR_MAX_ATTEMPTS - 1;
    return k_attempt_timeout_usec[attempt];
}

/* Timeout of attempt `attempt` of this trace. Before anything has answered:
 * the fixed timeout. After that: 3 x the slowest RTT seen so far + 100 ms,
 * kept between half the fixed timeout and the fixed timeout. A reply that
 * comes in after its attempt timed out is still used (the TTL is being
 * retried, or it is corrected), so a short timeout costs a probe, not a hop. */
static uint64_t timeout_usec(const struct ps_tr *t, int attempt);

uint64_t ps_tr_hop_attempt_timeout_usec(uint64_t hop_wait_usec, int attempt)
{
    const uint64_t fixed = ps_tr_attempt_timeout_usec(attempt);
    if (hop_wait_usec == 0) return fixed;
    if (hop_wait_usec < PS_TR_HOP_WAIT_MIN_MS * 1000ULL) hop_wait_usec = PS_TR_HOP_WAIT_MIN_MS * 1000ULL;
    if (hop_wait_usec > PS_TR_HOP_WAIT_MAX_MS * 1000ULL) hop_wait_usec = PS_TR_HOP_WAIT_MAX_MS * 1000ULL;
    uint64_t total = 0;
    for (int i = 0; i < PS_TR_MAX_ATTEMPTS; i++) total += k_attempt_timeout_usec[i];
    return fixed * hop_wait_usec / total;
}

void ps_tr_set_hop_wait(struct ps_tr *t, int hop_wait_ms)
{
    t->hop_wait_usec = hop_wait_ms > 0 ? (uint64_t)hop_wait_ms * 1000ULL : 0;
}

uint64_t ps_tr_timeout_usec(const struct ps_tr *t, int attempt) { return timeout_usec(t, attempt); }

static uint64_t timeout_usec(const struct ps_tr *t, int attempt)
{
    const uint64_t fixed = ps_tr_hop_attempt_timeout_usec(t->hop_wait_usec, attempt);
    if (!t->rtt_seen) return fixed;
    uint64_t w = 3 * t->rtt_max_usec + 100 * 1000ULL;
    if (w < fixed / 2) w = fixed / 2;
    return w > fixed ? fixed : w;
}

static int settled(const struct ps_tr_hop *h) { return h->replied || h->final; }

/* A TTL past a terminal reply: no longer of interest. */
static int beyond_terminal(const struct ps_tr *t, int ttl)
{
    return t->term_ttl && ttl > t->term_ttl;
}

/* Hops given up as silent directly below `ttl`. A TTL that is still being
 * probed is skipped (it may yet answer); a reply ends the run. */
static int silent_below(const struct ps_tr *t, int ttl)
{
    int n = 0;
    for (int k = ttl - 1; k >= 1; k--) {
        const struct ps_tr_hop *h = &t->hops[k];
        if (h->replied) break;
        if (h->final) n++;
    }
    return n;
}

/* Send every scheduled attempt that is due. */
static void pump(struct ps_tr *t, uint64_t now)
{
    for (int ttl = t->cur_hop; ttl < t->next_ttl; ttl++) {
        struct ps_tr_hop *h = &t->hops[ttl];
        if (!h->pending || h->send_due > now) continue;
        if (h->attempts >= PS_TR_MAX_ATTEMPTS || beyond_terminal(t, ttl)) { h->pending = 0; continue; }
        if (!ps_tr_pace_take(t->af, ttl, h->send_due, now)) continue;   /* try again next tick */
        h->pending = 0;
        const int a = h->attempts;
        uint64_t ts = t->ops->send(t, ttl, a, now);
        h->sent_usec[a] = ts ? ts : now;
        h->attempts++;
        /* Timeouts run on the caller's clock (a transport timestamp may come
         * from a different clock; it is only used for the RTT). */
        h->sent_at = now;
    }
}

/* Start probing new TTLs while fewer than PS_TR_WINDOW are in flight. Once a
 * terminal reply is in, nothing beyond it is started. */
static void launch(struct ps_tr *t, uint64_t now)
{
    if (t->term_ttl) return;
    int inflight = 0;
    for (int ttl = t->cur_hop; ttl < t->next_ttl; ttl++)
        if (!settled(&t->hops[ttl])) inflight++;
    while (inflight < PS_TR_WINDOW && t->next_ttl <= t->max_hops) {
        struct ps_tr_hop *h = &t->hops[t->next_ttl];
        memset(h, 0, sizeof(*h));
        h->icmp_type = -1;
        h->pending   = 1;
        h->send_due  = t->launch_due > now ? t->launch_due : now;
        t->launch_due = h->send_due + PS_TR_STAGGER_USEC;
        t->next_ttl++;
        inflight++;
    }
}

/* An attempt timed out: schedule the next one, or give the TTL up as silent.
 * Retries stop once the path below has gone dark (bounded cost on a dead
 * tail). A silent TTL in front of a terminal reply is always retried: the
 * destination may be closer than the TTL that answered (several TTLs in
 * flight reach it, and only a later one may have been answered). */
static void expire(struct ps_tr *t, uint64_t now)
{
    for (int ttl = t->cur_hop; ttl < t->next_ttl; ttl++) {
        struct ps_tr_hop *h = &t->hops[ttl];
        if (settled(h) || h->pending || h->attempts == 0) continue;
        if (now < h->sent_at + timeout_usec(t, h->attempts - 1)) continue;
        if (beyond_terminal(t, ttl)) continue;
        const int before_terminal = t->term_ttl && ttl < t->term_ttl;
        if (h->attempts < PS_TR_MAX_ATTEMPTS &&
            (before_terminal || silent_below(t, ttl) < PS_TR_RETRY_MAX_SILENT)) {
            h->pending  = 1;
            h->send_due = now;
        } else {
            h->final = 1;
        }
    }
}

/* Publish, in TTL order, every hop whose predecessors are all settled.
 * Returns 1 if the trace ended. */
static int publish_ready(struct ps_tr *t, uint64_t now)
{
    while (t->cur_hop < t->next_ttl && settled(&t->hops[t->cur_hop])) {
        const int ttl = t->cur_hop;
        struct ps_tr_hop *h = &t->hops[ttl];
        h->published = 1;
        t->cur_hop++;
        if (!h->early) t->ops->publish_hop(t, ttl, h, 0);   /* an early hop went out already */

        if (h->replied) {
            t->any_reply_seen   = 1;
            t->consec_dead_hops = 0;
        } else if (t->any_reply_seen) {
            t->consec_dead_hops++;
        }

        const int unreach = h->replied && h->kind == PS_TR_KIND_UNREACH;
        if (h->replied && h->kind == PS_TR_KIND_DEST) t->reached = 1;
        /* An unreachable sent by the destination itself means we got there. */
        if (unreach && t->dest_addr[0] && strcmp(h->addr, t->dest_addr) == 0) t->reached = 1;

        const int dead = t->any_reply_seen && t->consec_dead_hops >= t->max_dead_gap;
        if (t->reached || unreach || ttl >= t->max_hops || dead) {
            /* An unreachable from the destination itself is reported as
             * reason "unreachable" with reached=true (unchanged behaviour). */
            const char *reason = unreach ? "unreachable"
                               : t->reached ? "reached"
                               : dead ? "dead_gap" : "max_hops";
            t->done = 1;
            t->done_usec = now;
            t->linger_until = now + PS_TR_LINGER_USEC;
            t->ops->publish_complete(t, t->reached, ttl, reason);
            return 1;
        }
    }
    return 0;
}

static void step(struct ps_tr *t, uint64_t now)
{
    if (t->done) return;
    expire(t, now);
    if (publish_ready(t, now)) return;
    launch(t, now);
    pump(t, now);
}

void ps_tr_start(struct ps_tr *t, const struct ps_tr_ops *ops, void *owner,
                 int af, const char *dest_addr, int max_hops, uint64_t now)
{
    memset(t, 0, sizeof(*t));
    t->ops   = ops;
    t->owner = owner;
    t->af    = af;
    if (dest_addr) {
        strncpy(t->dest_addr, dest_addr, sizeof(t->dest_addr) - 1);
    }
    if (max_hops < 1) max_hops = 1;
    if (max_hops > PS_TR_MAX_TTL) max_hops = PS_TR_MAX_TTL;
    t->max_hops     = max_hops;
    t->max_dead_gap = PS_TR_DEFAULT_DEAD_GAP;
    t->hop_ping     = 1;
    t->cur_hop      = 1;
    t->next_ttl     = 1;
    step(t, now);
}

/* After a late reply, recount the silent hops at the top of what has been
 * published, so the dead-gap stop sees the path as it really is. (The retry
 * bound reads the hops themselves: see silent_below.) */
static void recount_silent(struct ps_tr *t)
{
    int run = 0;
    for (int ttl = t->cur_hop - 1; ttl >= 1 && !t->hops[ttl].replied; ttl--) run++;
    t->any_reply_seen   = 1;
    t->consec_dead_hops = run;
}

int ps_tr_alive(const struct ps_tr *t, uint64_t now)
{
    return !t->done || now < t->linger_until;
}

int ps_tr_on_reply(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                   const char *addr, int icmp_type, int icmp_code,
                   uint64_t rx_usec, uint64_t now)
{
    return ps_tr_on_reply_meta(t, ttl, attempt, kind, addr, icmp_type, icmp_code, NULL, rx_usec, now);
}

static void ping_step(struct ps_tr *t, uint64_t now);

static int on_reply(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                    const char *addr, int icmp_type, int icmp_code,
                    const struct ps_reply_meta *meta,
                    uint64_t rx_usec, uint64_t now)
{
    if (ttl < 1 || ttl > t->max_hops) return 0;
    if (!ps_tr_alive(t, now)) return 0;
    struct ps_tr_hop *h = &t->hops[ttl];
    if (h->attempts == 0) return 0;          /* never probed */
    if (h->replied) return 1;                /* first reply wins */
    if (t->done && !h->published) return 0;  /* past the end of a finished trace */
    const int late = h->published;           /* published silent: correct it */

    if (attempt < 0 || attempt >= h->attempts) attempt = h->attempts - 1;
    const uint64_t sent = h->sent_usec[attempt];
    h->replied   = 1;
    h->pending   = 0;
    h->attempt   = (uint8_t)attempt;
    h->kind      = (uint8_t)kind;
    h->icmp_type = (int16_t)icmp_type;
    h->icmp_code = (int16_t)icmp_code;
    h->rtt_ms    = rx_usec > sent ? (double)(rx_usec - sent) / 1000.0 : 0.0;
    if (rx_usec > sent) {
        if (rx_usec - sent > t->rtt_max_usec) t->rtt_max_usec = rx_usec - sent;
        t->rtt_seen = 1;
    }
    if (addr) {
        strncpy(h->addr, addr, sizeof(h->addr) - 1);
        h->addr[sizeof(h->addr) - 1] = '\0';
    }
    if (meta) h->meta = *meta;
    else      memset(&h->meta, 0, sizeof(h->meta));

    if (late) {
        t->ops->publish_hop(t, ttl, h, 1);
        if (!t->done) recount_silent(t);
        return 1;
    }
    h->final = 0;   /* given up but not published yet: it answered after all */

    /* An intermediate hop answering behind a still-unsettled TTL goes out now
     * instead of waiting for it (it is not published again in order). */
    if (kind == PS_TR_KIND_TIME_EXCEEDED && !t->done &&
        !(t->term_ttl && ttl > t->term_ttl)) {
        int blocked = 0;
        for (int k = t->cur_hop; k < ttl && !blocked; k++) blocked = !settled(&t->hops[k]);
        if (blocked) {
            h->early = 1;
            t->ops->publish_hop(t, ttl, h, 0);
        }
    }

    if (kind == PS_TR_KIND_DEST || kind == PS_TR_KIND_UNREACH) {
        if (!t->term_ttl || ttl < t->term_ttl) t->term_ttl = ttl;
        /* TTLs in front of it that were given up on a dark path get their
         * remaining attempts after all (see expire). */
        for (int k = t->cur_hop; k < t->term_ttl; k++) {
            struct ps_tr_hop *b = &t->hops[k];
            if (b->final && b->attempts < PS_TR_MAX_ATTEMPTS) {
                b->final = 0; b->pending = 1; b->send_due = now;
            }
        }
    }
    step(t, now);
    return 1;
}

int ps_tr_on_reply_meta(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                        const char *addr, int icmp_type, int icmp_code,
                        const struct ps_reply_meta *meta,
                        uint64_t rx_usec, uint64_t now)
{
    const int used = on_reply(t, ttl, attempt, kind, addr, icmp_type, icmp_code, meta, rx_usec, now);
    if (used) ping_step(t, now);
    return used;
}

void ps_tr_tick(struct ps_tr *t, uint64_t now)
{
    step(t, now);
    ping_step(t, now);
}

/* ---- hop pings -------------------------------------------------------- */

static struct ps_tr_ping g_ping[PS_TR_PING_CACHE_SIZE];
static uint64_t g_ping_last;     /* when any trace last sent a ping */
static int      g_ping_any;      /* a ping has been sent since the last reset */

/* Sharing the budget between traces: a trace that owes a ping notes when it
 * started waiting, and g_ping_front is the earliest such time among the
 * traces refused since the last ping went out. When the budget frees, a trace
 * that has waited less than that leaves it to the one in front. */
static uint64_t g_ping_front = UINT64_MAX;

void ps_tr_ping_reset(void)
{
    memset(g_ping, 0, sizeof(g_ping));
    g_ping_last = 0;
    g_ping_any  = 0;
    g_ping_front = UINT64_MAX;
}

static uint64_t g_ping_compares;
uint64_t ps_tr_ping_stat_compares(void) { return g_ping_compares; }

void ps_tr_set_hop_ping(struct ps_tr *t, int enabled) { t->hop_ping = enabled ? 1 : 0; }

/* Bring an entry up to date: an unanswered ping times out; a settled result
 * expires. Returns 1 if the entry still holds something. */
static int ping_live(struct ps_tr_ping *e, uint64_t now)
{
    if (e->state == PS_TR_PING_NONE) return 0;
    if (e->state == PS_TR_PING_SENT) {
        if (now >= e->sent_at + PS_TR_PING_TIMEOUT_USEC) {
            e->state        = PS_TR_PING_TIMEOUT;
            e->settled_usec = e->sent_at + PS_TR_PING_TIMEOUT_USEC;
        }
        return 1;
    }
    if (now >= e->settled_usec + PS_TR_PING_CACHE_USEC) { e->state = PS_TR_PING_NONE; return 0; }
    return 1;
}

/* The cache is split into sets of PING_WAYS slots; an address lives only in
 * the set its hash names, so a lookup examines PING_WAYS entries, not the
 * whole cache (lookups run per hop on every tick of every trace). */
#define PING_WAYS 8
#define PING_SETS (PS_TR_PING_CACHE_SIZE / PING_WAYS)

static int ping_set(int af, const char *addr)
{
    uint32_t h = 2166136261u ^ (uint32_t)af;
    for (const unsigned char *p = (const unsigned char *)addr; *p; p++) h = (h ^ *p) * 16777619u;
    h ^= h >> 15;
    return (int)(h % PING_SETS) * PING_WAYS;
}

static struct ps_tr_ping *ping_find(int af, const char *addr, uint64_t now)
{
    const int base = ping_set(af, addr);
    for (int i = base; i < base + PING_WAYS; i++) {
        struct ps_tr_ping *e = &g_ping[i];
        g_ping_compares++;
        if (e->state == PS_TR_PING_NONE || e->af != af || strcmp(e->addr, addr) != 0) continue;
        return ping_live(e, now) ? e : NULL;
    }
    return NULL;
}

const struct ps_tr_ping *ps_tr_ping_get(int af, const char *addr, uint64_t now)
{
    return ping_find(af, addr, now);
}

/* A slot for a new ping to addr: a free one in its set, else the set's
 * oldest settled result. NULL if every slot of the set holds a ping in flight. */
static struct ps_tr_ping *ping_alloc(int af, const char *addr, uint64_t now)
{
    struct ps_tr_ping *oldest = NULL;
    const int base = ping_set(af, addr);
    for (int i = base; i < base + PING_WAYS; i++) {
        struct ps_tr_ping *e = &g_ping[i];
        if (!ping_live(e, now)) return e;
        if (e->state == PS_TR_PING_SENT) continue;
        if (!oldest || e->settled_usec < oldest->settled_usec) oldest = e;
    }
    return oldest;
}

int ps_tr_ping_reply(int af, const char *addr, int reply_ttl, uint64_t rx_usec)
{
    if (!addr || reply_ttl < 1 || reply_ttl > 255) return 0;
    const uint64_t now = ps_tr_now();
    struct ps_tr_ping *e = ping_find(af, addr, now);
    if (!e || e->state != PS_TR_PING_SENT) return 0;
    e->state        = PS_TR_PING_REPLIED;
    e->reply_ttl    = (uint8_t)reply_ttl;
    e->init_ttl     = ps_rm_init_ttl((uint8_t)reply_ttl);
    e->return_hops  = (uint8_t)(e->init_ttl - reply_ttl);
    e->rtt_ms       = rx_usec > e->sent_usec ? (double)(rx_usec - e->sent_usec) / 1000.0 : 0.0;
    e->settled_usec = now;
    return 1;
}

/* A hop that gets a ping: it answered with time-exceeded (a router on the
 * path, not the destination or the end of the path). */
static int ping_eligible(const struct ps_tr_hop *h)
{
    return h->replied && h->kind == PS_TR_KIND_TIME_EXCEEDED && h->addr[0] != '\0' && !h->ping_skip;
}

/* The cache entry a hop refers to, if it still belongs to that address. */
static struct ps_tr_ping *hop_ping_entry(const struct ps_tr *t, const struct ps_tr_hop *h, uint64_t now)
{
    if (!h->ping_ref || h->ping_ref > PS_TR_PING_CACHE_SIZE) return NULL;
    struct ps_tr_ping *e = &g_ping[h->ping_ref - 1];
    if (e->af != t->af || strcmp(e->addr, h->addr) != 0) return NULL;   /* slot reused since */
    return ping_live(e, now) ? e : NULL;
}

const struct ps_tr_ping *ps_tr_hop_ping(const struct ps_tr *t, int ttl, int *cached, uint64_t now)
{
    if (ttl < 1 || ttl > PS_TR_MAX_TTL) return NULL;
    const struct ps_tr_hop *h = &t->hops[ttl];
    if (!ping_eligible(h)) return NULL;
    const struct ps_tr_ping *e = hop_ping_entry(t, h, now);
    if (e && cached) *cached = !h->ping_mine;
    return e;
}

static int is_v6_link_local(const char *addr)
{
    return (addr[0] == 'f' || addr[0] == 'F') && (addr[1] == 'e' || addr[1] == 'E') &&
           (addr[2] == '8' || addr[2] == '9' || addr[2] == 'a' || addr[2] == 'A' ||
            addr[2] == 'b' || addr[2] == 'B');
}

/* Send the pings this trace owes (at most one per call, the budget is
 * shared), and publish the analysis once the trace is done and its pings
 * have settled or the wait is over. */
static void ping_step(struct ps_tr *t, uint64_t now)
{
    if (t->analysis_done) return;
    const int pinging = t->hop_ping && t->ops->send_ping != NULL;
    int outstanding = 0;
    int owed = 0;               /* a hop still needs a ping sent */

    if (pinging) {
        for (int ttl = 1; ttl < t->next_ttl && ttl <= PS_TR_MAX_TTL; ttl++) {
            struct ps_tr_hop *h = &t->hops[ttl];
            if (!ping_eligible(h)) continue;
            if (h->ping_ref) {
                const struct ps_tr_ping *e = hop_ping_entry(t, h, now);
                if (e && e->state == PS_TR_PING_SENT) outstanding++;
                continue;
            }
            if (t->af == AF_INET6 && is_v6_link_local(h->addr)) { h->ping_skip = 1; continue; }

            struct ps_tr_ping *e = ping_find(t->af, h->addr, now);
            if (e) {                                   /* another hop or trace already asked */
                h->ping_ref = (uint16_t)(e - g_ping + 1);
                if (e->state == PS_TR_PING_SENT) outstanding++;
                continue;
            }
            outstanding++;
            owed = 1;
            if (!t->ping_wait_since) t->ping_wait_since = now;
            if (g_ping_any && now < g_ping_last + PS_TR_PING_INTERVAL_USEC) {           /* budget spent */
                if (t->ping_wait_since < g_ping_front) g_ping_front = t->ping_wait_since;
                continue;
            }
            /* Someone has waited longer: theirs, unless they have gone away
             * (nobody took a free budget for two further intervals). */
            if (g_ping_any && g_ping_front < t->ping_wait_since &&
                now < g_ping_last + 3 * PS_TR_PING_INTERVAL_USEC) continue;
            e = ping_alloc(t->af, h->addr, now);
            if (!e) continue;
            g_ping_front = UINT64_MAX;
            t->ping_wait_since = 0;             /* back of the queue for the next one */
            memset(e, 0, sizeof(*e));
            strncpy(e->addr, h->addr, sizeof(e->addr) - 1);
            e->af      = t->af;
            e->state   = PS_TR_PING_SENT;
            e->sent_at = now;
            g_ping_last = now;
            g_ping_any  = 1;
            h->ping_ref  = (uint16_t)(e - g_ping + 1);
            h->ping_mine = 1;
            owed = 0;
            const uint64_t ts = t->ops->send_ping(t, h->addr, now);
            e->sent_usec = ts ? ts : now;
        }
    }

    if (!owed) t->ping_wait_since = 0;          /* nothing to send: not in the queue */

    if (!t->done) return;
    if (outstanding && now < t->done_usec + PS_TR_ANALYSIS_WAIT_USEC) return;
    t->analysis_done = 1;
    if (t->ops->publish_analysis) t->ops->publish_analysis(t);
}

/* ---- traceroute.hop payload ------------------------------------------- */

static size_t g_hop_json_cap;   /* 0 = no extra limit */
void ps_tr_set_hop_json_cap(size_t cap) { g_hop_json_cap = cap; }

static int hop_json(char *buf, size_t cap, const char *job_id, const char *destination,
                    const char *dest_ip, int af, int hop_number, const struct ps_tr_hop *hop,
                    const char *hostname, const char *dest_kind, int correction, int with_meta)
{
    struct ps_json j;
    ps_json_init(&j, buf, cap);

    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",      job_id);
    ps_json_key_string(&j, "destination", destination);
    ps_json_key_string(&j, "dest_ip",     dest_ip);
    ps_json_key_int   (&j, "hop_number",  hop_number);
    ps_json_key_string(&j, "address",     hop->replied ? hop->addr : "");
    ps_json_key_string(&j, "hostname",    hostname ? hostname : "");

    ps_json_array_begin(&j, "rtts");
    if (hop->replied) ps_json_array_double(&j, hop->rtt_ms);
    ps_json_array_end(&j);

    ps_json_key_bool(&j, "is_filtered", !hop->replied);
    if (hop->replied) {   /* additive annotations (only on answered hops) */
        ps_json_key_string(&j, "reply_kind",
                           hop->kind == PS_TR_KIND_UNREACH ? "unreachable"
                           : hop->kind == PS_TR_KIND_DEST ? dest_kind : "time_exceeded");
        if (hop->icmp_type >= 0) {
            ps_json_key_int(&j, "icmp_type", hop->icmp_type);
            ps_json_key_int(&j, "icmp_code", hop->icmp_code);
            if (with_meta) {
                const char *cn = ps_rm_icmp_code_name(af, hop->icmp_type, hop->icmp_code);
                if (cn) ps_json_key_string(&j, "icmp_code_name", cn);
            }
        }
        if (with_meta) ps_reply_meta_json(&j, &hop->meta);
    }
    if (correction) ps_json_key_bool(&j, "correction", 1);
    ps_json_object_end(&j);
    return ps_json_finish(&j);
}

int ps_tr_hop_json(char *buf, size_t cap, const char *job_id, const char *destination,
                   const char *dest_ip, int af, int hop_number, const struct ps_tr_hop *hop,
                   const char *hostname, const char *dest_kind, int correction)
{
    if (g_hop_json_cap && g_hop_json_cap < cap) cap = g_hop_json_cap;
    int n = hop_json(buf, cap, job_id, destination, dest_ip, af, hop_number, hop,
                     hostname, dest_kind, correction, 1);
    if (n <= 0)   /* the hop matters more than its metadata */
        n = hop_json(buf, cap, job_id, destination, dest_ip, af, hop_number, hop,
                     hostname, dest_kind, correction, 0);
    return n;
}
