/*
 * test_trace_engine_ping.c -- per-hop echo pings and analysis timing in the
 * trace engine. Fake ops, synthetic clock; no sockets.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/socket.h>

#include "trace_engine.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(cond, msg) do { \
    tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else      { printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } \
} while (0)

/* ---- harness --------------------------------------------------------- */

static uint64_t g_now;
static uint64_t fake_clock(void) { return g_now; }

struct rec {
    int      sends;
    int      pings;
    char     ping_addr[80][64];
    uint64_t ping_at[80];
    int      hops, completes, analyses;
    uint64_t complete_at, analysis_at;
};

static int g_total_pings;

static uint64_t op_send(struct ps_tr *t, int ttl, int attempt, uint64_t now)
{ (void)ttl; (void)attempt; (void)now; ((struct rec *)t->owner)->sends++; return 0; }
static void op_hop(struct ps_tr *t, int ttl, const struct ps_tr_hop *h, int corr)
{ (void)ttl; (void)h; (void)corr; ((struct rec *)t->owner)->hops++; }
static void op_complete(struct ps_tr *t, int reached, int hop_count, const char *reason)
{
    (void)reached; (void)hop_count; (void)reason;
    struct rec *r = t->owner;
    r->completes++; r->complete_at = g_now;
}
static uint64_t op_ping(struct ps_tr *t, const char *addr, uint64_t now)
{
    struct rec *r = t->owner;
    if (r->pings < 80) { snprintf(r->ping_addr[r->pings], 64, "%s", addr); r->ping_at[r->pings] = now; }
    r->pings++; g_total_pings++;
    return 0;
}
static void op_analysis(struct ps_tr *t)
{
    struct rec *r = t->owner;
    r->analyses++; r->analysis_at = g_now;
}

static const struct ps_tr_ops k_ops = {
    .send = op_send, .publish_hop = op_hop, .publish_complete = op_complete,
    .send_ping = op_ping, .publish_analysis = op_analysis,
};
static const struct ps_tr_ops k_ops_old = {
    .send = op_send, .publish_hop = op_hop, .publish_complete = op_complete,
};

static void reset_all(void)
{
    g_now = 1000000000ULL;
    g_total_pings = 0;
    ps_tr_set_clock(fake_clock);
    ps_tr_pace_reset();
    ps_tr_ping_reset();
}

static void start(struct ps_tr *t, struct rec *r, const struct ps_tr_ops *ops, int af,
                  const char *dest, int max_hops)
{
    memset(r, 0, sizeof(*r));
    memset(t, 0, sizeof(*t));
    ps_tr_start(t, ops, r, af, dest, max_hops, g_now);
}

/* Advance time in 1 ms steps, ticking every trace given. */
static void run(struct ps_tr **ts, int n, uint64_t ms)
{
    for (uint64_t i = 0; i < ms; i++) {
        g_now += 1000;
        for (int k = 0; k < n; k++) ps_tr_tick(ts[k], g_now);
    }
}
static void run1(struct ps_tr *t, uint64_t ms) { run(&t, 1, ms); }

static void te(struct ps_tr *t, int ttl, const char *addr)
{ ps_tr_on_reply(t, ttl, 0, PS_TR_KIND_TIME_EXCEEDED, addr, 11, 0, g_now, g_now); }
static void dest(struct ps_tr *t, int ttl, const char *addr)
{ ps_tr_on_reply(t, ttl, 0, PS_TR_KIND_DEST, addr, 0, 0, g_now, g_now); }

static int pinged(const struct rec *r, const char *addr)
{
    int n = 0;
    for (int i = 0; i < r->pings && i < 80; i++) if (strcmp(r->ping_addr[i], addr) == 0) n++;
    return n;
}

/* ---- tests ----------------------------------------------------------- */

static void test_ping_after_te(void)
{
    printf("test_ping_after_te\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    CHECK(r.pings == 0, "no ping before any reply");
    te(&t, 1, "192.0.2.1");
    run1(&t, 1);
    CHECK(r.pings == 1 && pinged(&r, "192.0.2.1") == 1, "one ping to the hop that answered, within a tick");
    run1(&t, 500);
    CHECK(r.pings == 1, "no second ping to the same hop");
    CHECK(r.sends >= 4, "probing continues as before");
}

static void test_no_ping_for_dest(void)
{
    printf("test_no_ping_for_dest\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    te(&t, 1, "192.0.2.1");
    dest(&t, 2, "192.0.2.50");
    run1(&t, 200);
    CHECK(r.completes == 1, "trace completed");
    CHECK(r.pings == 1 && pinged(&r, "192.0.2.50") == 0, "the destination is not pinged");

    reset_all();
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    ps_tr_on_reply(&t, 1, 0, PS_TR_KIND_UNREACH, "192.0.2.7", 3, 13, g_now, g_now);
    run1(&t, 200);
    CHECK(r.pings == 0, "an unreachable hop is not pinged");
}

static void test_one_ping_per_addr(void)
{
    printf("test_one_ping_per_addr\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    te(&t, 2, "192.0.2.9");
    te(&t, 4, "192.0.2.9");
    run1(&t, 300);
    CHECK(pinged(&r, "192.0.2.9") == 1 && r.pings == 1, "a router seen at two TTLs is pinged once");
    int c2 = -1, c4 = -1;
    const struct ps_tr_ping *p2 = ps_tr_hop_ping(&t, 2, &c2, g_now);
    const struct ps_tr_ping *p4 = ps_tr_hop_ping(&t, 4, &c4, g_now);
    CHECK(p2 && p4 && p2 == p4, "both TTLs see the same ping");
    CHECK(c2 == 0, "the TTL that triggered it: not cached");
}

static void test_global_pacing(void)
{
    printf("test_global_pacing\n");
    reset_all();
    struct ps_tr a, b; struct rec ra, rb;
    start(&a, &ra, &k_ops, AF_INET, "192.0.2.50", 30);
    start(&b, &rb, &k_ops, AF_INET, "192.0.2.51", 30);
    struct ps_tr *ts[2] = { &a, &b };
    run(ts, 2, 200);
    te(&a, 1, "10.1.0.1"); te(&a, 2, "10.1.0.2"); te(&a, 3, "10.1.0.3");
    te(&b, 1, "10.2.0.1"); te(&b, 2, "10.2.0.2"); te(&b, 3, "10.2.0.3");
    const uint64_t t0 = g_now;
    run(ts, 2, 1);
    CHECK(g_total_pings == 1, "one ping at t0 across both traces");
    while (g_now < t0 + 21000) run(ts, 2, 1);
    CHECK(g_total_pings == 2, "two by t0 + 20 ms");
    while (g_now < t0 + 110000) run(ts, 2, 1);
    CHECK(g_total_pings == 6, "all six by t0 + 100 ms (one every 20 ms)");
    CHECK(ra.pings == 3 && rb.pings == 3, "each trace pinged its own three hops");
}

static void test_cross_trace_cache(void)
{
    printf("test_cross_trace_cache\n");
    reset_all();
    struct ps_tr a, b; struct rec ra, rb;
    start(&a, &ra, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&a, 200);
    te(&a, 1, "192.0.2.1");
    run1(&a, 1);
    const uint64_t sent = ra.ping_at[0];
    CHECK(ps_tr_ping_reply(AF_INET, "192.0.2.1", 56, sent + 12300) == 1, "reply matches the in-flight ping");
    const struct ps_tr_ping *p = ps_tr_ping_get(AF_INET, "192.0.2.1", g_now);
    CHECK(p && p->state == PS_TR_PING_REPLIED, "entry is REPLIED");
    CHECK(p && p->reply_ttl == 56 && p->init_ttl == 64 && p->return_hops == 8, "reply ttl 56 -> init 64, 8 hops back");
    CHECK(p && p->rtt_ms > 12.29 && p->rtt_ms < 12.31, "rtt 12.3 ms");
    CHECK(ps_tr_ping_reply(AF_INET, "192.0.2.1", 56, sent + 20000) == 0, "a duplicate reply is not used");
    CHECK(ps_tr_ping_reply(AF_INET, "192.0.2.222", 56, g_now) == 0, "a reply from an address never pinged is not used");

    g_now += 5 * 1000000ULL;
    start(&b, &rb, &k_ops, AF_INET, "192.0.2.51", 30);
    run1(&b, 200);
    te(&b, 1, "192.0.2.1");
    run1(&b, 200);
    CHECK(rb.pings == 0, "a second trace 5 s later does not ping the same router again");
    int cached = -1;
    p = ps_tr_hop_ping(&b, 1, &cached, g_now);
    CHECK(p && p->state == PS_TR_PING_REPLIED && cached == 1, "it reads the cached result");

    g_now += 601 * 1000000ULL;
    struct ps_tr c; struct rec rc;
    start(&c, &rc, &k_ops, AF_INET, "192.0.2.52", 30);
    run1(&c, 200);
    te(&c, 1, "192.0.2.1");
    run1(&c, 200);
    CHECK(rc.pings == 1, "after the cache lifetime the router is pinged again");
}

static void test_ping_timeout(void)
{
    printf("test_ping_timeout\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    te(&t, 1, "192.0.2.1");
    run1(&t, 500);
    const struct ps_tr_ping *p = ps_tr_hop_ping(&t, 1, NULL, g_now);
    CHECK(p && p->state == PS_TR_PING_SENT, "in flight after 0.5 s");
    run1(&t, 600);
    p = ps_tr_hop_ping(&t, 1, NULL, g_now);
    CHECK(p && p->state == PS_TR_PING_TIMEOUT, "timed out after 1 s");
    CHECK(ps_tr_ping_reply(AF_INET, "192.0.2.1", 56, g_now) == 0, "a reply after the timeout is not used");
    CHECK(r.pings == 1, "no retry");
}

static void test_analysis_all_settled(void)
{
    printf("test_analysis_all_settled\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    run1(&t, 200);
    te(&t, 1, "192.0.2.1");
    run1(&t, 1);
    dest(&t, 2, "192.0.2.50");
    run1(&t, 1);
    CHECK(r.completes == 1, "complete published");
    CHECK(r.analyses == 0, "analysis waits for the outstanding ping");
    run1(&t, 200);
    CHECK(r.analyses == 0, "still waiting 200 ms later");
    ps_tr_ping_reply(AF_INET, "192.0.2.1", 60, g_now);
    run1(&t, 1);
    CHECK(r.analyses == 1, "analysis published once the last ping settles");
    CHECK(r.analysis_at - r.complete_at < 250000, "well before the deadline");
    run1(&t, 3000);
    CHECK(r.analyses == 1, "never published twice");
}

/* The ping budget is shared by every trace. When other traces keep it busy,
 * a finished trace does not wait for its turn beyond the deadline. */
#define BUSY 25
static struct ps_tr g_busy[BUSY];
static struct rec   g_busy_rec[BUSY];

static void test_analysis_deadline(void)
{
    printf("test_analysis_deadline\n");
    reset_all();
    struct ps_tr t; struct rec r;
    struct ps_tr *ts[BUSY + 1];
    char dst[64], addr[64];
    for (int i = 0; i < BUSY; i++) {
        snprintf(dst, sizeof(dst), "198.51.100.%d", i + 1);
        start(&g_busy[i], &g_busy_rec[i], &k_ops, AF_INET, dst, 30);
        ts[i] = &g_busy[i];
    }
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    ts[BUSY] = &t;
    /* Setup only: keep the low-TTL probe pacing out of the way so every
     * trace has probed TTLs 1-3 (this test is about the ping budget). */
    for (int k = 0; k < 40; k++) { ps_tr_pace_reset(); run(ts, BUSY + 1, 5); }
    int probed = r.sends >= 2;
    for (int i = 0; i < BUSY; i++) if (g_busy[i].hops[3].attempts == 0) probed = 0;
    CHECK(probed, "setup: every trace has probed TTLs 1-3");

    for (int i = 0; i < BUSY; i++)
        for (int ttl = 1; ttl <= 3; ttl++) {
            snprintf(addr, sizeof(addr), "10.%d.0.%d", i + 1, ttl);
            te(&g_busy[i], ttl, addr);          /* 75 pings queued: 1.5 s at one per 20 ms */
        }
    /* With the budget shared in turn among 26 traces, this one is served
     * about every 520 ms: four pings owed cannot all go out within 1.5 s. */
    for (int ttl = 1; ttl <= 4; ttl++) { snprintf(addr, sizeof(addr), "192.0.2.%d", ttl); te(&t, ttl, addr); }
    ps_tr_pace_reset(); run(ts, BUSY + 1, 40);  /* TTL 5 goes out */
    dest(&t, 5, "192.0.2.50");
    CHECK(r.completes == 1, "complete published");
    const uint64_t done = r.complete_at;
    while (g_now < done + 1400000ULL) run(ts, BUSY + 1, 1);
    CHECK(r.pings >= 1 && r.pings < 4, "it has had its turns, and a ping is still waiting for the shared budget at +1.4 s");
    CHECK(r.analyses == 0, "analysis not published yet");
    while (g_now < done + 1600000ULL) run(ts, BUSY + 1, 1);
    CHECK(r.analyses == 1, "published at the deadline without waiting further");
    CHECK(r.analysis_at >= done + PS_TR_ANALYSIS_WAIT_USEC &&
          r.analysis_at <= done + PS_TR_ANALYSIS_WAIT_USEC + 2000, "at completion + 1.5 s");
    run(ts, BUSY + 1, 3000);
    CHECK(r.analyses == 1, "never published twice");
}

static void test_complete_not_delayed(void)
{
    printf("test_complete_not_delayed\n");
    uint64_t at[2];
    for (int with = 0; with < 2; with++) {
        reset_all();
        struct ps_tr t; struct rec r;
        start(&t, &r, with ? &k_ops : &k_ops_old, AF_INET, "192.0.2.50", 30);
        const uint64_t t0 = g_now;
        run1(&t, 200);
        te(&t, 1, "192.0.2.1");
        run1(&t, 5);
        dest(&t, 2, "192.0.2.50");
        run1(&t, 2000);
        at[with] = r.complete_at - t0;
        if (with) CHECK(r.completes == 1 && r.pings == 1, "trace with pings completed");
        else      CHECK(r.completes == 1 && r.pings == 0 && r.analyses == 0, "ops without ping support: no pings, no analysis");
    }
    CHECK(at[0] == at[1], "traceroute.complete is published at the same instant with and without pings");
}

static void test_hop_ping_off(void)
{
    printf("test_hop_ping_off\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
    ps_tr_set_hop_ping(&t, 0);
    run1(&t, 200);
    te(&t, 1, "192.0.2.1");
    run1(&t, 50);
    dest(&t, 2, "192.0.2.50");
    run1(&t, 1);
    CHECK(r.pings == 0, "hop_ping off: no pings");
    CHECK(r.completes == 1 && r.analyses == 1, "analysis published right after complete");
    CHECK(r.analysis_at - r.complete_at <= 1000, "within a tick");
    CHECK(ps_tr_hop_ping(&t, 1, NULL, g_now) == NULL, "no ping result for the hop");
}

static void test_v6_linklocal(void)
{
    printf("test_v6_linklocal\n");
    reset_all();
    struct ps_tr t; struct rec r;
    start(&t, &r, &k_ops, AF_INET6, "2001:db8::50", 30);
    run1(&t, 200);
    te(&t, 1, "fe80::1");
    te(&t, 2, "2001:db8::2");
    run1(&t, 200);
    CHECK(pinged(&r, "fe80::1") == 0, "link-local responder is not pinged");
    CHECK(pinged(&r, "2001:db8::2") == 1, "global IPv6 responder is pinged");
    dest(&t, 3, "2001:db8::50");
    ps_tr_ping_reply(AF_INET6, "2001:db8::2", 60, g_now);
    run1(&t, 2);
    CHECK(r.analyses == 1, "the skipped hop does not hold the analysis back");
}

/* More distinct routers than the cache holds: old results are evicted, new
 * pings still go out, nothing stalls. */
static void test_cache_turnover(void)
{
    printf("test_cache_turnover\n");
    reset_all();
    struct ps_tr t; struct rec r;
    int sent_all = 1;
    char addr[64];
    for (int i = 0; i < PS_TR_PING_CACHE_SIZE + 100; i++) {
        ps_tr_pace_reset();                     /* setup only: low-TTL probe pacing out of the way */
        start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
        run1(&t, 30);
        snprintf(addr, sizeof(addr), "10.%d.%d.1", i / 250, i % 250);
        te(&t, 1, addr);
        run1(&t, 25);
        if (r.pings != 1) sent_all = 0;
        ps_tr_ping_reply(AF_INET, addr, 60, g_now);
    }
    CHECK(sent_all, "every one of 1124 distinct routers was pinged");
    int cached = 0;
    for (int i = 0; i < PS_TR_PING_CACHE_SIZE + 100; i++) {
        char a2[64];
        snprintf(a2, sizeof(a2), "10.%d.%d.1", i / 250, i % 250);
        if (ps_tr_ping_get(AF_INET, a2, g_now)) cached++;
    }
    CHECK(cached >= PS_TR_PING_CACHE_SIZE / 2 && cached < PS_TR_PING_CACHE_SIZE + 100, "older results made room (some evicted, most kept)");
    CHECK(ps_tr_ping_get(AF_INET, addr, g_now) != NULL, "the newest result is cached");
    dest(&t, 2, "192.0.2.50");
    run1(&t, 2);
    CHECK(r.analyses == 1, "analysis still published");
}

/* Review finding: a lookup must not walk the whole cache (it runs per hop, per tick). */
static void test_lookup_cost(void)
{
    printf("test_lookup_cost\n");
    reset_all();
    struct ps_tr t; struct rec r;
    char addr[64];
    for (int i = 0; i < 900; i++) {
        ps_tr_pace_reset();
        start(&t, &r, &k_ops, AF_INET, "192.0.2.50", 30);
        run1(&t, 30);
        snprintf(addr, sizeof(addr), "10.%d.%d.1", i / 250, i % 250);
        te(&t, 1, addr);
        run1(&t, 25);
        ps_tr_ping_reply(AF_INET, addr, 60, g_now);
    }
    uint64_t before = ps_tr_ping_stat_compares();
    (void)ps_tr_ping_get(AF_INET, "10.200.200.200", g_now);
    (void)ps_tr_ping_get(AF_INET, addr, g_now);
    uint64_t cost = ps_tr_ping_stat_compares() - before;
    CHECK(cost <= 32, "two lookups in a cache of 900 entries look at a handful of entries");
}

/* Review finding: concurrent traces share the ping budget instead of the first job slots taking it all. */
static void test_budget_is_shared_fairly(void)
{
    printf("test_budget_is_shared_fairly\n");
    reset_all();
    enum { N = 6 };
    struct ps_tr t[N]; struct rec r[N]; struct ps_tr *ts[N];
    char addr[64];
    for (int k = 0; k < N; k++) {
        ps_tr_pace_reset();
        start(&t[k], &r[k], &k_ops, AF_INET, "192.0.2.50", 30);
        ts[k] = &t[k];
        run1(&t[k], 90);             /* the first four TTLs are out */
    }
    for (int k = 0; k < N; k++)
        for (int ttl = 1; ttl <= 4; ttl++) {
            snprintf(addr, sizeof(addr), "10.9.%d.%d", k, ttl);
            te(&t[k], ttl, addr);
        }
    run(ts, N, 125);                 /* room for 6 or 7 of the 24 pings owed */
    int min = 99, max = 0;
    for (int k = 0; k < N; k++) { if (r[k].pings < min) min = r[k].pings; if (r[k].pings > max) max = r[k].pings; }
    CHECK(min >= 1, "after six ping intervals every one of six traces has sent a ping");
    CHECK(max <= 2, "no trace is served three times before another is served once");
    run(ts, N, 600);
    int all = 1;
    for (int k = 0; k < N; k++) if (r[k].pings != 4) all = 0;
    CHECK(all, "in the end every trace sent all four of its pings");
}

int main(void)
{
    test_ping_after_te();
    test_no_ping_for_dest();
    test_one_ping_per_addr();
    test_global_pacing();
    test_cross_trace_cache();
    test_ping_timeout();
    test_analysis_all_settled();
    test_analysis_deadline();
    test_complete_not_delayed();
    test_hop_ping_off();
    test_v6_linklocal();
    test_cache_turnover();
    test_lookup_cost();
    test_budget_is_shared_fairly();

    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
