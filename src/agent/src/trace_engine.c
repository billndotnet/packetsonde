/*
 * trace_engine.c -- windowed hop scheduler shared by the traceroute modules.
 * See trace_engine.h for the model.
 */

#include "trace_engine.h"
#include "platform/platform.h"

#include <string.h>
#include <sys/socket.h>

static ps_tr_clock_fn g_clock;

void ps_tr_set_clock(ps_tr_clock_fn fn) { g_clock = fn; }

uint64_t ps_tr_now(void) { return g_clock ? g_clock() : ps_platform_now_usec(); }

/* Wait per attempt: the first probe and the first retry wait 800 ms, the
 * last retry 1.5 s (slow or rate-limited hops get a longer chance). */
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

static int window_last(const struct ps_tr *t)
{
    int last = t->cur_hop + PS_TR_WINDOW - 1;
    return last > t->max_hops ? t->max_hops : last;
}

/* Send every scheduled attempt that is due. */
static void pump(struct ps_tr *t, uint64_t now)
{
    const int last = window_last(t);
    for (int ttl = t->cur_hop; ttl <= last; ttl++) {
        struct ps_tr_hop *h = &t->hops[ttl];
        if (!h->pending || h->send_due > now) continue;
        if (h->attempts >= PS_TR_MAX_ATTEMPTS) { h->pending = 0; continue; }
        if (!ps_tr_pace_take(t->af, ttl, h->send_due, now)) continue;   /* try again next tick */
        h->pending = 0;
        const int a = h->attempts;
        uint64_t ts = t->ops->send(t, ttl, a, now);
        h->sent_usec[a] = ts ? ts : now;
        h->attempts++;
        /* The deadline runs on the caller's clock (a transport timestamp may
         * come from a different clock; it is only used for the RTT). */
        h->deadline = now + ps_tr_attempt_timeout_usec(a);
    }
}

static void schedule_window(struct ps_tr *t, uint64_t now)
{
    const int last = window_last(t);
    for (int ttl = t->cur_hop; ttl <= last; ttl++) {
        struct ps_tr_hop *h = &t->hops[ttl];
        memset(h, 0, sizeof(*h));
        h->icmp_type = -1;
        h->pending   = 1;
        h->send_due  = now + (uint64_t)(ttl - t->cur_hop) * PS_TR_STAGGER_USEC;
    }
}

static int is_terminal(const struct ps_tr_hop *h)
{
    return h->replied && (h->kind == PS_TR_KIND_DEST || h->kind == PS_TR_KIND_UNREACH);
}

/* Publish the window up to `end` in order; returns 1 if the trace ended. */
static int publish_window(struct ps_tr *t, int end, uint64_t now)
{
    for (int ttl = t->cur_hop; ttl <= end; ttl++) {
        struct ps_tr_hop *h = &t->hops[ttl];
        h->published = 1;
        t->ops->publish_hop(t, ttl, h, 0);

        if (h->replied) {
            t->any_reply_seen   = 1;
            t->consec_dead_hops = 0;
            t->silent_run       = 0;
        } else {
            t->silent_run++;
            if (t->any_reply_seen) t->consec_dead_hops++;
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
            t->linger_until = now + PS_TR_LINGER_USEC;
            t->ops->publish_complete(t, t->reached, ttl, reason);
            return 1;
        }
    }
    return 0;
}

/* If the current window is resolved, retry its silent TTLs or publish it
 * and move on. */
static void resolve(struct ps_tr *t, uint64_t now)
{
    if (t->done) return;
    const int last = window_last(t);
    int end = last;
    for (int ttl = t->cur_hop; ttl <= last; ttl++) {
        const struct ps_tr_hop *h = &t->hops[ttl];
        if (h->replied) {
            if (is_terminal(h)) { end = ttl; break; }  /* later TTLs don't matter */
            continue;
        }
        if (h->pending || h->attempts == 0 || now < h->deadline) return;  /* still waiting */
    }

    /* Retry the silent TTLs before the first terminal reply, unless the path
     * has already gone dark for a while (bounded cost on a dead tail). A
     * terminal reply behind silent TTLs is always worth re-probing them:
     * the destination may be closer than the TTL that answered (several
     * TTLs of a window reach it, and only a later one may have replied). */
    const int terminal_seen = end < last || is_terminal(&t->hops[end]);
    if (t->silent_run < PS_TR_RETRY_MAX_SILENT || terminal_seen) {
        int scheduled = 0;
        for (int ttl = t->cur_hop; ttl <= end; ttl++) {
            struct ps_tr_hop *h = &t->hops[ttl];
            if (h->replied || h->attempts >= PS_TR_MAX_ATTEMPTS) continue;
            h->pending  = 1;
            h->send_due = now + (uint64_t)scheduled * PS_TR_STAGGER_USEC;
            scheduled++;
        }
        if (scheduled) { pump(t, now); return; }
    }

    if (publish_window(t, end, now)) return;

    t->cur_hop += PS_TR_WINDOW;
    schedule_window(t, now);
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
    t->cur_hop      = 1;
    schedule_window(t, now);
    pump(t, now);
}

/* After a late reply, recount the silent run behind the last published hop,
 * so the retry bound and the dead-gap stop see the path as it really is. */
static void recount_silent(struct ps_tr *t)
{
    int run = 0, top = 0;
    for (int ttl = t->max_hops; ttl >= 1; ttl--)
        if (t->hops[ttl].published) { top = ttl; break; }
    for (int ttl = top; ttl >= 1 && !t->hops[ttl].replied; ttl--) run++;
    t->any_reply_seen   = 1;
    t->silent_run       = run;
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
    if (addr) {
        strncpy(h->addr, addr, sizeof(h->addr) - 1);
        h->addr[sizeof(h->addr) - 1] = '\0';
    }

    if (late) {
        t->ops->publish_hop(t, ttl, h, 1);
        if (!t->done) recount_silent(t);
        return 1;
    }
    resolve(t, now);
    return 1;
}

void ps_tr_tick(struct ps_tr *t, uint64_t now)
{
    if (t->done) return;
    pump(t, now);
    resolve(t, now);
}
