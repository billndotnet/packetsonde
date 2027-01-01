/*
 * test_icmp_traceroute.c — Unit tests for the ICMP traceroute module.
 *
 * Tests packet crafting and response parsing WITHOUT needing root or network.
 * We include the .c file directly with PS_ICMP_TRACEROUTE_TESTING defined
 * to suppress the module symbol and access static helpers.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <sys/socket.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#include <arpa/inet.h>
#include <netinet/in.h>

/* Suppress the module definition to avoid duplicate symbol errors */
#define PS_ICMP_TRACEROUTE_TESTING 1

/* Pull in the implementation */
#include "../src/modules/icmp_traceroute.c"

/* ------------------------------------------------------------------ */
/* Helper                                                               */
/* ------------------------------------------------------------------ */

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(cond, msg) do { \
    tests_run++; \
    if (cond) { \
        tests_passed++; \
        printf("  PASS: %s\n", msg); \
    } else { \
        printf("  FAIL: %s  (line %d)\n", msg, __LINE__); \
    } \
} while(0)


/* ------------------------------------------------------------------ */
/* Fake module context: drive the real state machine without sockets    */
/* ------------------------------------------------------------------ */

#define FAKE_MAX_PUB 256
static struct { char channel[64]; char json[PS_TR_HOP_JSON_MAX]; } g_pub[FAKE_MAX_PUB];
static int g_pub_n;
static int g_next_handle;

static int fake_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return g_next_handle++; }
#define FAKE_MAX_SENT 1024
static struct { uint8_t ttl; uint16_t seq; uint16_t id; uint8_t type; char dst[64]; } g_sent[FAKE_MAX_SENT];
static int g_sent_n;
static int fake_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                         const uint8_t *pkt, uint32_t len)
{
    (void)c; (void)h; (void)d;
    if (len >= 8 && g_sent_n < FAKE_MAX_SENT) {
        uint16_t s; memcpy(&s, pkt + 6, 2);
        g_sent[g_sent_n].ttl = ttl;
        g_sent[g_sent_n].seq = ntohs(s);
        g_sent[g_sent_n].id   = (uint16_t)((pkt[4] << 8) | pkt[5]);
        g_sent[g_sent_n].type = pkt[0];
        g_sent[g_sent_n].dst[0] = '\0';
        if (d && d->sa_family == AF_INET)
            inet_ntop(AF_INET, &((const struct sockaddr_in *)d)->sin_addr, g_sent[g_sent_n].dst, 64);
        else if (d && d->sa_family == AF_INET6)
            inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)d)->sin6_addr, g_sent[g_sent_n].dst, 64);
        g_sent_n++;
    }
    return 0;
}
static int first_sends_for_ttl(int ttl)   /* attempt 0 only (ICMP seq == TTL) */
{
    int n = 0;
    for (int i = 0; i < g_sent_n; i++) if (g_sent[i].ttl == ttl && g_sent[i].seq == ttl) n++;
    return n;
}
static int sent_for_ttl(int ttl)
{
    int n = 0;
    for (int i = 0; i < g_sent_n; i++) if (g_sent[i].ttl == ttl) n++;
    return n;
}
/* Synthetic clock for tr_tick. */
static uint64_t g_now;
static uint64_t fake_clock(void) { return g_now; }
static void advance(ps_module_ctx_t *c, uint64_t ms)
{
    /* Step in 10 ms increments so staggered / paced sends go out on time. */
    for (uint64_t t = 0; t < ms; t += 10) { g_now += 10000; tr_tick(c, g_now); }
}
static int fake_publish(ps_module_ctx_t *c, const char *ch, const char *json, uint32_t n)
{
    (void)c;
    if (g_pub_n < FAKE_MAX_PUB) {
        snprintf(g_pub[g_pub_n].channel, sizeof(g_pub[0].channel), "%s", ch);
        size_t k = n < sizeof(g_pub[0].json) - 1 ? n : sizeof(g_pub[0].json) - 1;
        memcpy(g_pub[g_pub_n].json, json, k);
        g_pub[g_pub_n].json[k] = '\0';
        g_pub_n++;
    }
    return 1;
}

static void fake_ctx_init(ps_module_ctx_t *c)
{
    memset(c, 0, sizeof(*c));
    c->create_raw_socket = fake_create_raw;
    c->send_raw          = fake_send_raw;
    c->publish           = fake_publish;
    g_pub_n = 0;
    g_next_handle = 0;
    g_sent_n = 0;
    g_now = ps_platform_now_usec();
    ps_tr_set_clock(fake_clock);
    ps_tr_pace_reset();
    ps_tr_ping_reset();
    setenv("PS_TRACEROUTE_RDNS", "off", 1);   /* no DNS in unit tests */
}

static int count_pub(const char *channel, const char *needle)
{
    int n = 0;
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].channel, channel) == 0 && (!needle || strstr(g_pub[i].json, needle)))
            n++;
    return n;
}

static struct trace_job *job_by_id(struct icmp_tr_state *st, const char *id)
{
    for (int i = 0; i < ICMP_TR_MAX_JOBS; i++)
        if (st->jobs[i].active && strcmp(st->jobs[i].job_id, id) == 0) return &st->jobs[i];
    return NULL;
}

/* Build an IPv4 ICMP time-exceeded quoting an echo request (id, seq) to target. */
static uint32_t make_te_v4(uint8_t *pkt, const char *router, const char *target,
                           uint8_t type, uint8_t code, uint16_t id, uint16_t seq)
{
    memset(pkt, 0, 56);
    pkt[0] = 0x45; pkt[8] = 64; pkt[9] = IPPROTO_ICMP;
    struct in_addr a;
    inet_pton(AF_INET, router, &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = type; pkt[21] = code;
    pkt[28] = 0x45; pkt[37] = IPPROTO_ICMP;
    inet_pton(AF_INET, target, &a); memcpy(pkt + 44, &a, 4);
    pkt[48] = ICMP_TYPE_ECHO_REQUEST;
    uint16_t idn = htons(id), sn = htons(seq);
    memcpy(pkt + 52, &idn, 2); memcpy(pkt + 54, &sn, 2);
    return 56;
}

/* Reply to TTL `t` of job `j`, received `rtt_ms` after its first probe was sent. */
static void reply_te_rtt(ps_module_ctx_t *ctx, struct icmp_tr_state *st, struct trace_job *j,
                         const char *router, const char *target, int t, uint64_t rtt_ms)
{
    uint8_t pkt[64];
    uint32_t n = make_te_v4(pkt, router, target, ICMP_TYPE_TIME_EXCEEDED, 0, j->probe_id, (uint16_t)t);
    tr_on_response(ctx, pkt, n, j->tr.hops[t].sent_usec[0] + rtt_ms * 1000, st->sock4);
}

static struct ps_job make_job(const char *id, const char *dst, const char *method)
{
    struct ps_job j;
    memset(&j, 0, sizeof(j));
    snprintf(j.job_id, sizeof(j.job_id), "%s", id);
    snprintf(j.destination, sizeof(j.destination), "%s", dst);
    snprintf(j.method, sizeof(j.method), "%s", method);
    j.max_hops = 30;
    j.af = 4;
    return j;
}

/* hop_wait_ms (per request): the total wait for an unanswered TTL. The
 * 0.8 / 0.8 / 1.5 s attempt schedule scales to it; 0 keeps the default;
 * values clamp to 500..10000 ms. */
static void test_hop_wait_scales_timeouts(void)
{
    printf("test_hop_wait_scales_timeouts:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    CHECK(tr_init(&ctx) == 0, "hopwait: init");
    struct icmp_tr_state *st = ctx.userdata;

    struct ps_job d = make_job("D", "192.0.2.10", "paris");
    struct ps_job h = make_job("H", "192.0.2.11", "paris"); h.hop_wait_ms = 1550;
    struct ps_job big = make_job("X", "192.0.2.12", "paris"); big.hop_wait_ms = 60000;
    CHECK(tr_on_job(&ctx, &d) == 0 && tr_on_job(&ctx, &h) == 0 && tr_on_job(&ctx, &big) == 0, "hopwait: jobs start");
    struct trace_job *jd = job_by_id(st, "D"), *jh = job_by_id(st, "H"), *jx = job_by_id(st, "X");
    CHECK(jd && jh && jx, "hopwait: jobs active");
    CHECK(ps_tr_timeout_usec(&jd->tr, 0) == 800000ULL && ps_tr_timeout_usec(&jd->tr, 2) == 1500000ULL,
          "hopwait: no hop_wait_ms keeps 0.8 / 1.5 s");
    CHECK(ps_tr_timeout_usec(&jh->tr, 0) == 400000ULL && ps_tr_timeout_usec(&jh->tr, 2) == 750000ULL,
          "hopwait: 1550 ms halves every attempt");
    CHECK(ps_tr_timeout_usec(&jx->tr, 0) + ps_tr_timeout_usec(&jx->tr, 1) + ps_tr_timeout_usec(&jx->tr, 2) <= 10000000ULL &&
          ps_tr_timeout_usec(&jx->tr, 2) > 4000000ULL, "hopwait: clamps at 10 s total");
    CHECK(ps_tr_hop_attempt_timeout_usec(310000ULL * 10, 1) == 800000ULL && ps_tr_hop_attempt_timeout_usec(0, 2) == 1500000ULL &&
          ps_tr_hop_attempt_timeout_usec(100000ULL, 0) == ps_tr_hop_attempt_timeout_usec(500000ULL, 0),
          "hopwait: helper scales, defaults on 0, clamps at 500 ms");
}

/* Review H8: two concurrent Paris jobs to one destination must not share an
 * ICMP id, and each must receive its own replies. */
static void test_paris_same_destination_concurrent(void)
{
    printf("test_paris_same_destination_concurrent:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    CHECK(tr_init(&ctx) == 0, "paris2: init");
    struct icmp_tr_state *st = ctx.userdata;

    struct ps_job a = make_job("A", "192.0.2.9", "paris");
    struct ps_job b = make_job("B", "192.0.2.9", "paris");
    CHECK(tr_on_job(&ctx, &a) == 0 && tr_on_job(&ctx, &b) == 0, "paris2: both jobs start");
    struct trace_job *ja = job_by_id(st, "A"), *jb = job_by_id(st, "B");
    CHECK(ja && jb, "paris2: both jobs active");
    CHECK(ja->paris_id != jb->paris_id, "paris2: distinct ICMP ids for same destination");

    /* Re-trace stability: a lone Paris job to a destination keeps the
     * per-destination id (same as job A got). */
    uint16_t a_id = ja->paris_id;

    /* Hop 1 replies for B only. */
    uint8_t pkt[64];
    uint32_t n = make_te_v4(pkt, "10.0.0.1", "192.0.2.9", ICMP_TYPE_TIME_EXCEEDED, 0, jb->paris_id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(jb->tr.hops[1].replied == 1, "paris2: B's reply recorded on B");
    CHECK(ja->tr.hops[1].replied == 0, "paris2: B's reply NOT stolen by A");

    n = make_te_v4(pkt, "10.0.0.2", "192.0.2.9", ICMP_TYPE_TIME_EXCEEDED, 0, ja->paris_id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(ja->tr.hops[1].replied == 1 && strcmp(ja->tr.hops[1].addr, "10.0.0.2") == 0,
          "paris2: A's reply recorded on A");

    /* Finish A and start C to the same destination: C reuses A's stable id
     * as long as it doesn't collide with still-active B. */
    memset(ja, 0, sizeof(*ja));
    struct ps_job c = make_job("C", "192.0.2.9", "paris");
    CHECK(tr_on_job(&ctx, &c) == 0, "paris2: third job starts");
    CHECK(job_by_id(st, "C")->paris_id == a_id, "paris2: per-destination id reused when free");

    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Test 1: ICMPv4 checksum validity                                     */
/* ------------------------------------------------------------------ */

/*
 * RFC 792: The checksum is computed over the ICMP header and data.
 * After including the checksum field itself, the one's-complement sum
 * of all 16-bit words must equal 0xFFFF.
 */
static void test_icmpv4_checksum(void)
{
    printf("test_icmpv4_checksum:\n");

    uint8_t icmp[8];
    icmp[0] = ICMP_TYPE_ECHO_REQUEST;  /* type */
    icmp[1] = 0;                        /* code */
    icmp[2] = 0;                        /* checksum placeholder */
    icmp[3] = 0;

    uint16_t id = htons(ICMP_TR_PROBE_ID);
    memcpy(icmp + 4, &id, 2);

    uint16_t seq = htons(1);
    memcpy(icmp + 6, &seq, 2);

    uint16_t cksum = icmp_checksum(icmp, 8);
    memcpy(icmp + 2, &cksum, 2);

    /* Verify: sum of all 16-bit words including checksum should be 0xFFFF */
    uint32_t sum = 0;
    for (int i = 0; i < 8; i += 2) {
        uint16_t w;
        memcpy(&w, icmp + i, 2);
        sum += w;
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);

    CHECK(sum == 0xffff, "ICMP checksum: one's-complement sum of all words == 0xFFFF");
    CHECK(cksum != 0,    "ICMP checksum: non-zero for non-trivial packet");
}

/* ------------------------------------------------------------------ */
/* Test 2: Parse ICMPv4 Time Exceeded response                         */
/* ------------------------------------------------------------------ */

/*
 * Build a synthetic ICMP Time Exceeded packet and verify that
 * parse_icmpv4_response extracts the correct hop_number and flags.
 *
 * Structure (as delivered by priv worker — full raw IP packet):
 *
 *   [0..19]   Outer IP header (src = router, dst = us)
 *   [20..27]  ICMP Time Exceeded header (type=11, code=0, cksum, unused)
 *   [28..47]  Inner IP header (src = us, dst = target)
 *   [48..55]  Inner ICMP echo request (type=8, id=0x5053, seq=hop_num)
 */
static void test_parse_time_exceeded_v4(void)
{
    printf("test_parse_time_exceeded_v4:\n");

    const int HOP_NUM = 5;
    const char *ROUTER_IP  = "10.0.0.1";
    const char *OUR_IP     = "192.168.1.100";
    const char *TARGET_IP  = "8.8.8.8";

    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    /* ---- Outer IP header ---- */
    pkt[0]  = 0x45;          /* version=4, IHL=5 */
    pkt[8]  = 64;            /* TTL */
    pkt[9]  = IPPROTO_ICMP;  /* protocol */
    /* src = router */
    struct in_addr router_addr;
    inet_pton(AF_INET, ROUTER_IP, &router_addr);
    memcpy(pkt + 12, &router_addr, 4);
    /* dst = us */
    struct in_addr our_addr;
    inet_pton(AF_INET, OUR_IP, &our_addr);
    memcpy(pkt + 16, &our_addr, 4);

    /* ---- ICMP Time Exceeded header (bytes 20..27) ---- */
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;  /* type = 11 */
    pkt[21] = 0;                         /* code = 0 (TTL exceeded in transit) */
    /* checksum and unused left zero for test purposes */

    /* ---- Inner IP header (bytes 28..47) ---- */
    pkt[28] = 0x45;          /* version=4, IHL=5 */
    pkt[37] = IPPROTO_ICMP;  /* protocol */
    /* src = us */
    memcpy(pkt + 40, &our_addr, 4);
    /* dst = target */
    struct in_addr target_addr;
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    memcpy(pkt + 44, &target_addr, 4);

    /* ---- Inner ICMP echo request (bytes 48..55) ---- */
    pkt[48] = ICMP_TYPE_ECHO_REQUEST;  /* type = 8 */
    pkt[49] = 0;                        /* code = 0 */
    uint16_t id  = htons(ICMP_TR_PROBE_ID);
    uint16_t seq = htons((uint16_t)HOP_NUM);
    memcpy(pkt + 52, &id,  2);
    memcpy(pkt + 54, &seq, 2);

    /* ---- Parse ---- */
    struct icmp_parse_result res = parse_icmpv4_response(pkt, sizeof(pkt));

    CHECK(res.valid == 1,             "parse_time_exceeded: valid == 1");
    CHECK(res.is_time_exceeded == 1,  "parse_time_exceeded: is_time_exceeded == 1");
    CHECK(res.id  == ICMP_TR_PROBE_ID, "parse_time_exceeded: id == 0x5053");
    CHECK(res.seq == (uint16_t)HOP_NUM, "parse_time_exceeded: seq == hop_number");

    /* Verify source address is the router */
    CHECK(strcmp(res.src_addr, ROUTER_IP) == 0,
          "parse_time_exceeded: src_addr matches router IP");
}

/* ------------------------------------------------------------------ */
/* Test 3: Parse ICMPv4 Echo Reply (destination reached)               */
/* ------------------------------------------------------------------ */

static void test_parse_echo_reply_v4(void)
{
    printf("test_parse_echo_reply_v4:\n");

    const int HOP_NUM  = 8;
    const char *DST_IP = "8.8.8.8";

    uint8_t pkt[28];
    memset(pkt, 0, sizeof(pkt));

    /* Outer IP header */
    pkt[0] = 0x45;
    pkt[9] = IPPROTO_ICMP;
    struct in_addr dst_addr;
    inet_pton(AF_INET, DST_IP, &dst_addr);
    memcpy(pkt + 12, &dst_addr, 4);  /* src = destination responding */

    /* ICMP Echo Reply */
    pkt[20] = ICMP_TYPE_ECHO_REPLY;
    pkt[21] = 0;
    uint16_t id  = htons(ICMP_TR_PROBE_ID);
    uint16_t seq = htons((uint16_t)HOP_NUM);
    memcpy(pkt + 24, &id,  2);
    memcpy(pkt + 26, &seq, 2);

    struct icmp_parse_result res = parse_icmpv4_response(pkt, sizeof(pkt));

    CHECK(res.valid == 1,              "parse_echo_reply: valid == 1");
    CHECK(res.is_time_exceeded == 0,   "parse_echo_reply: is_time_exceeded == 0");
    CHECK(res.id  == ICMP_TR_PROBE_ID, "parse_echo_reply: id == 0x5053");
    CHECK(res.seq == (uint16_t)HOP_NUM, "parse_echo_reply: seq == hop_number");
    CHECK(strcmp(res.src_addr, DST_IP) == 0, "parse_echo_reply: src_addr matches destination");
}

/* ------------------------------------------------------------------ */
/* Test 4: Foreign ICMP packets are ignored                            */
/* ------------------------------------------------------------------ */

static void test_foreign_icmp_ignored(void)
{
    printf("test_foreign_icmp_ignored:\n");

    /* Echo reply with a different probe ID — should not be valid for us */
    uint8_t pkt[28];
    memset(pkt, 0, sizeof(pkt));

    pkt[0] = 0x45;
    pkt[9] = IPPROTO_ICMP;

    pkt[20] = ICMP_TYPE_ECHO_REPLY;
    uint16_t id  = htons(0x1234);   /* different ID */
    uint16_t seq = htons(3);
    memcpy(pkt + 24, &id,  2);
    memcpy(pkt + 26, &seq, 2);

    struct icmp_parse_result res = parse_icmpv4_response(pkt, sizeof(pkt));

    /* parse_icmpv4_response itself doesn't filter by ID — it returns valid=1.
     * The caller (tr_on_response) checks id == ICMP_TR_PROBE_ID.
     * Test that the ID is correctly extracted so the caller can reject it. */
    CHECK(res.valid == 1,           "foreign_icmp: packet parses OK");
    CHECK(res.id == 0x1234,         "foreign_icmp: foreign ID extracted correctly");
    CHECK(res.id != ICMP_TR_PROBE_ID, "foreign_icmp: ID != PS probe ID (caller rejects)");
}

/* ------------------------------------------------------------------ */
/* Test 5: Truncated packets are rejected                              */
/* ------------------------------------------------------------------ */

static void test_truncated_packets(void)
{
    printf("test_truncated_packets:\n");

    /* Too-short packet */
    uint8_t tiny[10] = {0x45, 0, 0, 0, 0, 0, 0, 64, IPPROTO_ICMP, 0};
    struct icmp_parse_result res = parse_icmpv4_response(tiny, sizeof(tiny));
    CHECK(res.valid == 0, "truncated: packet shorter than ICMP header rejected");

    /* Time Exceeded but truncated inner IP */
    uint8_t pkt[35];
    memset(pkt, 0, sizeof(pkt));
    pkt[0]  = 0x45;
    pkt[9]  = IPPROTO_ICMP;
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;
    pkt[21] = 0;
    /* Only 15 bytes of embedded packet — not enough for inner IP+ICMP */
    res = parse_icmpv4_response(pkt, sizeof(pkt));
    CHECK(res.valid == 0, "truncated: Time Exceeded with short embedded packet rejected");
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */


/* Review H12: ICMP destination-unreachable quoting our probe ends the trace
 * at that hop, with the responder address and the ICMP type/code. */
static void test_unreachable_ends_trace(void)
{
    printf("test_unreachable_ends_trace:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;

    struct ps_job a = make_job("U", "192.0.2.50", "icmp");
    CHECK(tr_on_job(&ctx, &a) == 0, "unreach: job starts");
    advance(&ctx, 100);   /* let the staggered window go out */
    struct trace_job *j = job_by_id(st, "U");
    uint16_t id = j->probe_id;

    uint8_t pkt[64];
    uint32_t n = make_te_v4(pkt, "10.0.0.1", "192.0.2.50", ICMP_TYPE_TIME_EXCEEDED, 0, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    /* Hop 2: firewall says admin-prohibited (type 3 code 13). */
    n = make_te_v4(pkt, "10.0.0.254", "192.0.2.50", ICMP_TYPE_DEST_UNREACH, 13, id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);

    /* Hops 3-4 never answer, but the trace must end now, not wait or go on. */
    CHECK(job_by_id(st, "U") == NULL, "unreach: job finished immediately");
    CHECK(count_pub("traceroute.hop", NULL) == 2, "unreach: exactly 2 hops published");
    CHECK(count_pub("traceroute.hop", "\"address\":\"10.0.0.254\"") == 1, "unreach: hop 2 has responder address");
    CHECK(count_pub("traceroute.hop", "\"reply_kind\":\"unreachable\"") == 1, "unreach: reply_kind=unreachable");
    CHECK(count_pub("traceroute.hop", "\"icmp_type\":3,\"icmp_code\":13") == 1, "unreach: icmp type/code");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":false") == 2, "unreach: hop not reported as filtered");
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":false") == 1, "unreach: complete not reached");
    CHECK(count_pub("traceroute.complete", "\"hop_count\":2") == 1, "unreach: hop_count=2");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"unreachable\"") == 1, "unreach: reason=unreachable");
    tr_shutdown(&ctx);

    /* Unreachable from the destination itself counts as reached. */
    fake_ctx_init(&ctx); tr_init(&ctx); st = ctx.userdata;
    struct ps_job b = make_job("V", "192.0.2.51", "icmp");
    tr_on_job(&ctx, &b);
    j = job_by_id(st, "V"); id = j->probe_id;
    n = make_te_v4(pkt, "192.0.2.51", "192.0.2.51", ICMP_TYPE_DEST_UNREACH, 10, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "unreach: from destination => reached");
    tr_shutdown(&ctx);
}

/* Review H9: v6 hops must carry the responder address. The worker prefixes
 * each v6 raw response with a synthetic IPv6 header (priv_protocol.h); feed
 * exactly that shape through tr_on_response. */
#include "priv_protocol.h"
static uint32_t make_v6_reply(uint8_t *out, const char *from, const char *target,
                              uint8_t type, uint16_t id, uint16_t seq)
{
    uint8_t icmp[8 + 40 + 8];
    uint32_t ilen;
    memset(icmp, 0, sizeof(icmp));
    icmp[0] = type;
    if (type == ICMPV6_TYPE_ECHO_REPLY) {
        uint16_t idn = htons(id), sn = htons(seq);
        memcpy(icmp + 4, &idn, 2); memcpy(icmp + 6, &sn, 2);
        ilen = 8;
    } else {
        uint8_t *in6 = icmp + 8;
        in6[0] = 0x60; in6[6] = 58;
        struct in6_addr t6; inet_pton(AF_INET6, target, &t6); memcpy(in6 + 24, &t6, 16);
        uint8_t *ie = in6 + 40;
        ie[0] = ICMPV6_TYPE_ECHO_REQUEST;
        uint16_t idn = htons(id), sn = htons(seq);
        memcpy(ie + 4, &idn, 2); memcpy(ie + 6, &sn, 2);
        ilen = sizeof(icmp);
    }
    struct in6_addr f6; inet_pton(AF_INET6, from, &f6);
    ps_priv_build_v6_synth_hdr(out, &f6, 58, (uint16_t)ilen, 0);
    memcpy(out + PS_PRIV_V6_SYNTH_HDR_LEN, icmp, ilen);
    return PS_PRIV_V6_SYNTH_HDR_LEN + ilen;
}

static void test_ipv6_hop_address(void)
{
    printf("test_ipv6_hop_address:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("V6", "2001:db8::50", "icmp6");
    r.af = 6;
    CHECK(tr_on_job(&ctx, &r) == 0, "v6: job starts");
    advance(&ctx, 100);   /* let the staggered window go out */
    struct trace_job *j = job_by_id(st, "V6");
    CHECK(j && j->af == AF_INET6, "v6: job is IPv6");
    uint16_t id = j->probe_id;

    uint8_t pkt[128];
    uint32_t n = make_v6_reply(pkt, "2001:db8::1", "2001:db8::50", ICMPV6_TYPE_TIME_EXCEEDED, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock6);
    CHECK(j->tr.hops[1].replied && strcmp(j->tr.hops[1].addr, "2001:db8::1") == 0, "v6: hop 1 address from synthetic header");

    /* Echo reply from someone other than the destination is rejected now
     * that the source is known. */
    n = make_v6_reply(pkt, "2001:db8::bad", "", ICMPV6_TYPE_ECHO_REPLY, id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock6);
    CHECK(!j->tr.hops[2].replied, "v6: echo reply from non-destination ignored");

    n = make_v6_reply(pkt, "2001:db8::50", "", ICMPV6_TYPE_ECHO_REPLY, id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock6);
    CHECK(job_by_id(st, "V6") == NULL, "v6: destination echo reply completes job");
    CHECK(count_pub("traceroute.hop", "\"address\":\"2001:db8::1\"") == 1, "v6: hop 1 published with address");
    CHECK(count_pub("traceroute.hop", "unknown") == 0, "v6: no 'unknown' addresses");
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "v6: reached");
    tr_shutdown(&ctx);
}


/* ------------------------------------------------------------------ */
/* Retries of silent TTLs (review Goal 2 item 1)                        */
/* ------------------------------------------------------------------ */

static uint16_t last_seq_for_ttl(int ttl)
{
    for (int i = g_sent_n - 1; i >= 0; i--) if (g_sent[i].ttl == ttl) return g_sent[i].seq;
    return 0;
}

/* Only the silent TTL is re-sent, with the attempt number in the high byte
 * of the ICMP sequence; the hops before it are published at once, the hops
 * after it once it is settled. */
static void test_retry_silent_ttls_only(void)
{
    printf("test_retry_silent_ttls_only:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("R", "192.0.2.60", "icmp");
    CHECK(tr_on_job(&ctx, &r) == 0, "retry: job starts");
    advance(&ctx, 200);
    uint16_t id = job_by_id(st, "R")->probe_id;
    CHECK(sent_for_ttl(1) == 1 && sent_for_ttl(4) == 1, "retry: window 1..4 sent once");

    uint8_t pkt[64];
    const char *rt[] = { "", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4" };
    for (int t = 1; t <= 4; t++) {
        if (t == 3) continue;
        uint32_t n = make_te_v4(pkt, rt[t], "192.0.2.60", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)t);
        tr_on_response(&ctx, pkt, n, 0, st->sock4);
    }
    CHECK(count_pub("traceroute.hop", NULL) == 3 && count_pub("traceroute.hop", "\"hop_number\":3") == 0,
          "retry: answered hops published at once, hop 4 too (early); silent TTL 3 not yet");

    advance(&ctx, 850);
    CHECK(sent_for_ttl(3) == 2, "retry: silent TTL 3 re-sent after the first timeout");
    CHECK(sent_for_ttl(1) == 1 && sent_for_ttl(2) == 1 && sent_for_ttl(4) == 1,
          "retry: answered TTLs are not re-sent");
    CHECK(last_seq_for_ttl(3) == ((1 << 8) | 3), "retry: attempt 1 rides in the sequence high byte");
    CHECK(count_pub("traceroute.hop", NULL) == 3, "retry: nothing more published while retrying");

    advance(&ctx, 850);
    CHECK(sent_for_ttl(3) == 3, "retry: second retry sent");
    CHECK(last_seq_for_ttl(3) == ((2 << 8) | 3), "retry: attempt 2 in the sequence");

    uint32_t n = make_te_v4(pkt, rt[3], "192.0.2.60", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)((2 << 8) | 3));
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", NULL) == 4, "retry: hops 3-4 published once TTL 3 answered");
    CHECK(count_pub("traceroute.hop", "\"address\":\"10.0.0.3\"") == 1, "retry: TTL 3 has its responder");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":true") == 0, "retry: no silent hop published");
    CHECK(sent_for_ttl(5) >= 1, "retry: later TTLs were probed meanwhile");
    tr_shutdown(&ctx);
}

/* Retries are bounded: once 3 consecutive hops have gone silent (after all
 * retries), later silent windows are not retried, so a dead tail costs one
 * timeout per window as before. */
static void test_retry_bounded_by_dead_gap(void)
{
    printf("test_retry_bounded_by_dead_gap:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("G", "192.0.2.61", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    /* A slow path (500 ms RTTs), so the fixed timeouts apply. */
    for (int t = 1; t <= 4; t++) reply_te_rtt(&ctx, st, job_by_id(st, "G"), "10.0.1.1", "192.0.2.61", t, 500);
    CHECK(count_pub("traceroute.hop", NULL) == 4, "deadgap: hops 1-4 published");

    /* Window 5..8 is dark: retried twice (0.8 s + 0.8 s + 1.5 s). */
    advance(&ctx, 200 + 800 + 800 + 1500 + 100);
    CHECK(sent_for_ttl(5) == 3 && sent_for_ttl(8) == 3, "deadgap: first dark window retried twice");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":true") == 4, "deadgap: hops 5-8 published silent");

    /* Window 9..12 is dark too, but the dead-gap counter is now >= 3. */
    advance(&ctx, 200 + 850);
    CHECK(sent_for_ttl(9) == 1 && sent_for_ttl(12) == 1, "deadgap: later dark window not retried");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":true") == 8, "deadgap: hops 9-12 published after one timeout");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Late replies (review Goal 2 item 3)                                  */
/* ------------------------------------------------------------------ */

static uint32_t make_echo_v4(uint8_t *pkt, const char *from, uint16_t id, uint16_t seq)
{
    memset(pkt, 0, 28);
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a; inet_pton(AF_INET, from, &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = ICMP_TYPE_ECHO_REPLY;
    uint16_t idn = htons(id), sn = htons(seq);
    memcpy(pkt + 24, &idn, 2); memcpy(pkt + 26, &sn, 2);
    return 28;
}

/* A reply that arrives after its TTL was published as silent produces a
 * second traceroute.hop for that TTL, marked "correction":true. */
static void test_late_reply_correction(void)
{
    printf("test_late_reply_correction:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("L", "192.0.2.62", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    struct trace_job *j = job_by_id(st, "L");
    uint16_t id = j->probe_id;
    uint8_t pkt[64];
    for (int t = 1; t <= 4; t++) {
        if (t == 3) continue;
        uint32_t n = make_te_v4(pkt, "10.0.2.1", "192.0.2.62", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)t);
        tr_on_response(&ctx, pkt, n, 0, st->sock4);
    }
    advance(&ctx, 800 + 800 + 1500 + 50);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":4") == 1, "late: hops up to 4 published");
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3,\"address\":\"\"") == 1, "late: TTL 3 published silent");
    CHECK(count_pub("traceroute.hop", "correction") == 0, "late: normal frames carry no correction key");

    /* The first attempt's reply finally arrives, 2.5 s after it was sent. */
    uint64_t sent0 = j->tr.hops[3].sent_usec[0];
    uint32_t n = make_te_v4(pkt, "10.0.2.3", "192.0.2.62", ICMP_TYPE_TIME_EXCEEDED, 0, id, 3);
    tr_on_response(&ctx, pkt, n, sent0 + 2500000, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3") == 2, "late: a corrected hop frame is published");
    CHECK(count_pub("traceroute.hop", "\"correction\":true") == 1, "late: frame marked correction");
    CHECK(count_pub("traceroute.hop",
                    "\"hop_number\":3,\"address\":\"10.0.2.3\",\"hostname\":\"10.0.2.3\",\"rtts\":[2500.000],\"is_filtered\":false") == 1,
          "late: corrected TTL 3 carries responder and RTT of attempt 0");

    /* A duplicate does not produce another correction. */
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"correction\":true") == 1, "late: duplicate ignored");
    tr_shutdown(&ctx);
}

/* Corrections are still accepted for a short while after the trace ended,
 * then the slot is freed. Replies for TTLs that were never published (past
 * the destination) are ignored. */
static void test_late_reply_after_complete(void)
{
    printf("test_late_reply_after_complete:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("M", "192.0.2.63", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    uint16_t id = job_by_id(st, "M")->probe_id;
    uint8_t pkt[64];
    /* TTL 2 answers from the destination; TTL 1 stays silent through its retries. */
    uint32_t n = make_echo_v4(pkt, "192.0.2.63", id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 800 + 800 + 1500 + 50);
    CHECK(job_by_id(st, "M") == NULL, "after: trace completed");
    CHECK(count_pub("traceroute.complete", "\"hop_count\":2") == 1, "after: reached at TTL 2");

    n = make_echo_v4(pkt, "192.0.2.63", id, 3);    /* TTL 3 was never published */
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3") == 0, "after: unpublished TTL ignored");

    n = make_te_v4(pkt, "10.0.3.1", "192.0.2.63", ICMP_TYPE_TIME_EXCEEDED, 0, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"correction\":true") == 1, "after: correction accepted after complete");

    /* After the grace period the job is gone and replies are ignored. */
    advance(&ctx, 3100);
    n = make_te_v4(pkt, "10.0.3.9", "192.0.2.63", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)((1 << 8) | 1));
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"correction\":true") == 1, "after: no correction after the grace period");
    int slots_in_use = 0;
    for (int i = 0; i < ICMP_TR_MAX_JOBS; i++) if (st->jobs[i].job_id[0]) slots_in_use++;
    CHECK(slots_in_use == 0, "after: slot freed after the grace period");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Pacing and staggered sends (review Goal 2 item 2)                    */
/* ------------------------------------------------------------------ */

/* The 4 probes of a window go out PS_TR_STAGGER_USEC apart, not at once. */
static void test_window_staggered(void)
{
    printf("test_window_staggered:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct ps_job r = make_job("S", "192.0.2.64", "icmp");
    tr_on_job(&ctx, &r);
    CHECK(sent_for_ttl(1) == 1 && sent_for_ttl(2) == 0 && sent_for_ttl(4) == 0,
          "stagger: only TTL 1 goes out at once");
    advance(&ctx, 30);
    CHECK(sent_for_ttl(2) == 1 && sent_for_ttl(3) == 0, "stagger: TTL 2 follows ~25 ms later");
    advance(&ctx, 60);
    CHECK(sent_for_ttl(3) == 1 && sent_for_ttl(4) == 1, "stagger: whole window out within ~75 ms");
    tr_shutdown(&ctx);
}

/* Concurrent traces share low-TTL routers: probes per (family, TTL) are
 * paced by a token bucket shared by all jobs (burst, then a steady rate). */
static void test_pacing_across_jobs(void)
{
    printf("test_pacing_across_jobs:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    char id[8], dst[32];
    for (int k = 0; k < 10; k++) {
        snprintf(id, sizeof(id), "P%d", k);
        snprintf(dst, sizeof(dst), "192.0.2.%d", 100 + k);
        struct ps_job r = make_job(id, dst, "icmp");
        tr_on_job(&ctx, &r);
    }
    CHECK(sent_for_ttl(1) == PS_TR_PACE_BURST, "pace: only a burst of TTL-1 probes goes out at once");
    advance(&ctx, PS_TR_PACE_INTERVAL_USEC / 1000 + 10);
    CHECK(sent_for_ttl(1) == PS_TR_PACE_BURST + 1, "pace: then one more per interval");
    /* Retries of the first jobs (due later) must not starve the first
     * probes of the others: the bucket serves the longest-waiting send. */
    advance(&ctx, 5 * (PS_TR_PACE_INTERVAL_USEC / 1000));
    CHECK(first_sends_for_ttl(1) == 10, "pace: every job's first TTL-1 probe sent before retries");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Transport timestamps (review Goal 2 item 7)                          */
/* ------------------------------------------------------------------ */

static uint64_t g_tx_stamp;
static int fake_send_raw_ts(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                            const uint8_t *pkt, uint32_t len, uint64_t *sent_usec)
{
    fake_send_raw(c, h, ttl, d, pkt, len);
    if (sent_usec) *sent_usec = g_tx_stamp;
    return 0;
}

/* RTT = transport receive time - transport send time, not the times at
 * which the agent got round to handling them. */
static void test_rtt_uses_transport_timestamps(void)
{
    printf("test_rtt_uses_transport_timestamps:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    ctx.send_raw_ts = fake_send_raw_ts;
    g_tx_stamp = g_now + 700;            /* the worker sent it 0.7 ms after the engine asked */
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("T", "192.0.2.65", "icmp");
    tr_on_job(&ctx, &r);
    uint16_t id = job_by_id(st, "T")->probe_id;
    uint8_t pkt[64];
    uint32_t n = make_echo_v4(pkt, "192.0.2.65", id, 1);   /* destination at TTL 1 */
    g_now += 5000;                       /* handled 5 ms later ... */
    tr_on_response(&ctx, pkt, n, g_tx_stamp + 1234, st->sock4);   /* ... but received 1.234 ms after send */
    CHECK(count_pub("traceroute.hop", "\"hop_number\":1,\"address\":\"192.0.2.65\",\"hostname\":\"192.0.2.65\",\"rtts\":[1.234]") == 1,
          "ts: RTT from transport send and receive stamps");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Destination hop count (review Goal 2 item 5)                         */
/* ------------------------------------------------------------------ */

/* When the destination answers a later TTL of a window while earlier TTLs
 * are silent, those earlier TTLs are re-probed even on a path that has gone
 * dark (where ordinary retries are off), so the destination is not reported
 * 1-3 hops too far. */
static void test_terminal_behind_silent_reprobed(void)
{
    printf("test_terminal_behind_silent_reprobed:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("D", "192.0.2.66", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    uint16_t id = job_by_id(st, "D")->probe_id;
    uint8_t pkt[64];
    /* A slow path (500 ms RTTs), so the fixed timeouts apply. */
    for (int t = 1; t <= 4; t++) reply_te_rtt(&ctx, st, job_by_id(st, "D"), "10.0.5.1", "192.0.2.66", t, 500);
    advance(&ctx, 3500);                          /* 5..8 dark, retried (with stagger) */
    advance(&ctx, 1000);                          /* 9..12 dark, not retried */
    CHECK(sent_for_ttl(9) == 1 && count_pub("traceroute.hop", NULL) == 12, "dest: path went dark (retries off)");

    advance(&ctx, 100);                           /* window 13..16 out */
    uint32_t n = make_echo_v4(pkt, "192.0.2.66", id, 14);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 850);
    CHECK(sent_for_ttl(13) == 2, "dest: silent TTL 13 before the destination re-probed");
    CHECK(sent_for_ttl(15) == 1 && sent_for_ttl(16) == 1, "dest: TTLs after the destination not re-probed");
    n = make_echo_v4(pkt, "192.0.2.66", id, (uint16_t)((1 << 8) | 13));
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.complete", "\"hop_count\":13") == 1, "dest: destination reported at TTL 13, not 14");
    CHECK(count_pub("traceroute.hop", "\"hop_number\":14") == 0, "dest: no hop published past the destination");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Sliding window: a silent TTL does not stall the trace                */
/* ------------------------------------------------------------------ */

/* A hop is published as soon as every TTL before it is settled, and TTLs
 * beyond a silent one keep being probed while it is retried. */
static void test_silent_ttl_does_not_stall(void)
{
    printf("test_silent_ttl_does_not_stall:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("SL", "192.0.2.70", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    uint16_t id = job_by_id(st, "SL")->probe_id;
    uint8_t pkt[64];
    uint32_t n;
    for (int t = 1; t <= 4; t++) {
        if (t == 3) continue;
        n = make_te_v4(pkt, "10.0.7.1", "192.0.2.70", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)t);
        tr_on_response(&ctx, pkt, n, 0, st->sock4);
    }
    CHECK(count_pub("traceroute.hop", "\"hop_number\":2") == 1, "slide: hops 1-2 published at once, not after TTL 3's retries");
    CHECK(count_pub("traceroute.hop", "\"hop_number\":4") == 1, "slide: hop 4 published as soon as it answers, ahead of silent TTL 3");

    advance(&ctx, 100);
    CHECK(sent_for_ttl(5) == 1 && sent_for_ttl(6) == 1 && sent_for_ttl(7) == 1,
          "slide: TTLs 5-7 probed while TTL 3 is still waiting");
    CHECK(sent_for_ttl(8) == 0, "slide: at most 4 TTLs in flight");
    for (int t = 5; t <= 7; t++) {
        n = make_te_v4(pkt, "10.0.7.2", "192.0.2.70", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)t);
        tr_on_response(&ctx, pkt, n, 0, st->sock4);
    }
    advance(&ctx, 100);
    CHECK(sent_for_ttl(8) == 1 && sent_for_ttl(10) == 1, "slide: the window keeps sliding");
    CHECK(count_pub("traceroute.hop", NULL) == 6 && count_pub("traceroute.complete", NULL) == 0,
          "slide: hops 5-7 published early too; the trace does not end past the unsettled TTL 3");

    advance(&ctx, 600);
    CHECK(sent_for_ttl(3) >= 2, "slide: TTL 3 retried on its own timeout");
    n = make_te_v4(pkt, "10.0.7.3", "192.0.2.70", ICMP_TYPE_TIME_EXCEEDED, 0, id, (uint16_t)((1 << 8) | 3));
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", NULL) == 7 && count_pub("traceroute.hop", "\"hop_number\":7") == 1 && count_pub("traceroute.hop", "\"hop_number\":4") == 1,
          "slide: TTL 3 answered: published once; early hops 4-7 are not sent again");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":true") == 0, "slide: no silent hop");
    tr_shutdown(&ctx);
}

/* The destination answers while a TTL before it is still silent: nothing
 * beyond the destination is probed again, and the trace ends at it. */
static void test_slide_stops_at_destination(void)
{
    printf("test_slide_stops_at_destination:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("SD", "192.0.2.71", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    uint16_t id = job_by_id(st, "SD")->probe_id;
    uint8_t pkt[64];
    uint32_t n = make_te_v4(pkt, "10.0.8.1", "192.0.2.71", ICMP_TYPE_TIME_EXCEEDED, 0, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    n = make_echo_v4(pkt, "192.0.2.71", id, 3);          /* destination at TTL 3; TTL 2 silent */
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3") == 0 && count_pub("traceroute.complete", NULL) == 0,
          "slide dest: a destination reply behind a silent TTL is not published early");
    advance(&ctx, 3200);                                  /* TTL 2 runs out of retries */
    CHECK(sent_for_ttl(2) == 3, "slide dest: silent TTL 2 before the destination fully retried");
    CHECK(sent_for_ttl(6) == 0 && sent_for_ttl(7) == 0, "slide dest: no new TTLs once the destination answered");
    CHECK(count_pub("traceroute.hop", NULL) == 3 && count_pub("traceroute.complete", "\"hop_count\":3") == 1,
          "slide dest: trace ends at the destination");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"reached\"") == 1, "slide dest: reason=reached");
    tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Timeouts follow the RTTs seen on the path                            */
/* ------------------------------------------------------------------ */

/* Once the path has answered, a silent TTL is not given the full fixed wait:
 * the timeout is 3 x the slowest RTT seen + 100 ms, at least half and at
 * most the whole fixed timeout of that attempt. */
static void test_timeout_follows_path_rtt(void)
{
    printf("test_timeout_follows_path_rtt:\n");
    CHECK(ps_tr_attempt_timeout_usec(0) == 800000 && ps_tr_attempt_timeout_usec(2) == 1500000,
          "rtt timeout: fixed timeouts unchanged (no reply seen yet)");

    /* Fast path (30 ms): the floor applies, 400 ms / 400 ms / 750 ms. */
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("TO", "192.0.2.80", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    struct trace_job *j = job_by_id(st, "TO");
    for (int t = 1; t <= 4; t++) if (t != 3) reply_te_rtt(&ctx, st, j, "10.0.9.1", "192.0.2.80", t, 30);
    advance(&ctx, 300);                               /* TTL 3 was sent at 50 ms; now 400 ms */
    CHECK(sent_for_ttl(3) == 1, "rtt timeout: not before the 400 ms floor");
    advance(&ctx, 100);
    CHECK(sent_for_ttl(3) == 2, "rtt timeout: fast path, TTL 3 retried after 400 ms, not 800 ms");
    advance(&ctx, 420);
    CHECK(sent_for_ttl(3) == 3, "rtt timeout: second retry 400 ms later");
    advance(&ctx, 650);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3") == 0, "rtt timeout: last attempt waits at least 750 ms");
    advance(&ctx, 100);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3,\"address\":\"\"") == 1,
          "rtt timeout: TTL 3 given up after 1.55 s instead of 3.1 s");
    tr_shutdown(&ctx);

    /* Slower path (200 ms): 3 x 200 + 100 = 700 ms. */
    fake_ctx_init(&ctx); tr_init(&ctx); st = ctx.userdata;
    struct ps_job r2 = make_job("TP", "192.0.2.81", "icmp");
    tr_on_job(&ctx, &r2);
    advance(&ctx, 250);
    j = job_by_id(st, "TP");
    for (int t = 1; t <= 4; t++) if (t != 3) reply_te_rtt(&ctx, st, j, "10.0.9.1", "192.0.2.81", t, 200);
    advance(&ctx, 450);                               /* 700 ms on the clock, TTL 3 sent at 50 ms */
    CHECK(sent_for_ttl(3) == 1, "rtt timeout: 200 ms path, no retry at 650 ms");
    advance(&ctx, 80);
    CHECK(sent_for_ttl(3) == 2, "rtt timeout: 200 ms path, retry after 700 ms");
    tr_shutdown(&ctx);

    /* Slow path (400 ms): 3 x 400 + 100 is above the fixed timeout, which caps it. */
    fake_ctx_init(&ctx); tr_init(&ctx); st = ctx.userdata;
    struct ps_job r3 = make_job("TQ", "192.0.2.82", "icmp");
    tr_on_job(&ctx, &r3);
    advance(&ctx, 450);
    j = job_by_id(st, "TQ");
    for (int t = 1; t <= 4; t++) if (t != 3) reply_te_rtt(&ctx, st, j, "10.0.9.1", "192.0.2.82", t, 400);
    advance(&ctx, 350);                               /* 800 ms on the clock, TTL 3 sent at 50 ms */
    CHECK(sent_for_ttl(3) == 1, "rtt timeout: slow path keeps the fixed 800 ms");
    advance(&ctx, 80);
    CHECK(sent_for_ttl(3) == 2, "rtt timeout: slow path retries after 800 ms");
    tr_shutdown(&ctx);
}

/* ---- reply metadata on hop frames ------------------------------------ */

static const char *pub_find(const char *channel, const char *needle)
{
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].channel, channel) == 0 && strstr(g_pub[i].json, needle)) return g_pub[i].json;
    return NULL;
}

/* A time-exceeded with the quote padded to 128 bytes and an RFC 4950 label
 * stack (one entry: label 24015, bottom of stack, TTL 1). 168 bytes. */
static uint32_t make_te_v4_mpls(uint8_t *pkt, const char *router, const char *target,
                                uint16_t id, uint16_t seq, uint8_t reply_ttl)
{
    memset(pkt, 0, 168);
    make_te_v4(pkt, router, target, ICMP_TYPE_TIME_EXCEEDED, 0, id, seq);
    pkt[8]  = reply_ttl;
    pkt[36] = 1;                                   /* quoted TTL */
    pkt[25] = 32;                                  /* RFC 4884 length: 32 words */
    uint8_t *e = pkt + 20 + 8 + 128;
    e[0] = 0x20;
    e[4] = 0; e[5] = 8; e[6] = 1; e[7] = 1;        /* object: 8 bytes, class 1, c-type 1 */
    const uint32_t lse = (24015u << 12) | (1u << 8) | 1u;
    e[8] = (uint8_t)(lse >> 24); e[9] = (uint8_t)(lse >> 16); e[10] = (uint8_t)(lse >> 8); e[11] = (uint8_t)lse;
    uint32_t sum = 0;
    for (int i = 0; i < 12; i += 2) sum += (uint32_t)((e[i] << 8) | e[i + 1]);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const uint16_t ck = (uint16_t)~sum;
    e[2] = (uint8_t)(ck >> 8); e[3] = (uint8_t)ck;
    return 168;
}

static void test_hop_frame_metadata(void)
{
    printf("test_hop_frame_metadata:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("M", "192.0.2.70", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    struct trace_job *j = job_by_id(st, "M");
    uint8_t pkt[256];

    /* TTL 1: a minimal reply. The existing keys keep their order; new keys follow. */
    uint32_t n = make_te_v4(pkt, "10.0.3.1", "192.0.2.70", ICMP_TYPE_TIME_EXCEEDED, 0, j->probe_id, 1);
    tr_on_response(&ctx, pkt, n, j->tr.hops[1].sent_usec[0] + 5000, st->sock4);
    const char *f = pub_find("traceroute.hop", "\"hop_number\":1");
    CHECK(f != NULL, "meta: hop 1 published");
    CHECK(f && strstr(f, "{\"job_id\":\"M\",\"destination\":\"192.0.2.70\",\"dest_ip\":\"192.0.2.70\",\"hop_number\":1,"
                         "\"address\":\"10.0.3.1\",\"hostname\":\"10.0.3.1\",\"rtts\":[5.000],\"is_filtered\":false,"
                         "\"reply_kind\":\"time_exceeded\",\"icmp_type\":11,\"icmp_code\":0,\"reply\":{\"ttl\":64,") == f,
          "meta: existing keys unchanged and first, reply object follows");
    CHECK(f && strstr(f, "\"quote\":{\"ttl\":0,\"bytes\":28,") != NULL, "meta: quote object");
    CHECK(f && strstr(f, "\"mpls\"") == NULL, "meta: no mpls key without labels");

    /* TTL 2: a labelled hop. */
    n = make_te_v4_mpls(pkt, "10.0.3.2", "192.0.2.70", j->probe_id, 2, 247);
    tr_on_response(&ctx, pkt, n, j->tr.hops[2].sent_usec[0] + 9000, st->sock4);
    f = pub_find("traceroute.hop", "\"hop_number\":2");
    CHECK(f && strstr(f, "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":true,\"ttl\":1}]") != NULL, "meta: mpls label on hop 2");
    CHECK(f && strstr(f, "\"reply\":{\"ttl\":247,\"init_ttl\":255,\"return_hops\":8,") != NULL, "meta: reply ttl on hop 2");
    CHECK(f && strstr(f, "\"quote\":{\"ttl\":1,\"bytes\":128,") != NULL, "meta: quoted ttl on hop 2");

    /* TTL 3: administratively prohibited -> code name, and the quote shows a rewritten destination. */
    n = make_te_v4(pkt, "10.0.3.3", "192.0.2.70", ICMP_TYPE_DEST_UNREACH, 13, j->probe_id, 3);
    tr_on_response(&ctx, pkt, n, j->tr.hops[3].sent_usec[0] + 9000, st->sock4);
    f = pub_find("traceroute.hop", "\"hop_number\":3");
    CHECK(f && strstr(f, "\"icmp_type\":3,\"icmp_code\":13,\"icmp_code_name\":\"admin_prohibited\",\"reply\":{") != NULL,
          "meta: icmp_code_name after icmp_code");
    CHECK(f && strstr(f, "\"dst_changed\":false") != NULL, "meta: destination not rewritten");

    /* A silent hop carries no metadata keys. */
    tr_shutdown(&ctx);
    fake_ctx_init(&ctx);
    tr_init(&ctx);
    st = ctx.userdata;
    struct ps_job r2 = make_job("S", "192.0.2.71", "icmp");
    tr_on_job(&ctx, &r2);
    advance(&ctx, 200);
    j = job_by_id(st, "S");
    n = make_te_v4(pkt, "10.0.3.9", "192.0.2.71", ICMP_TYPE_TIME_EXCEEDED, 0, j->probe_id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 800 + 800 + 1500 + 50);
    f = pub_find("traceroute.hop", "\"hop_number\":1,\"address\":\"\"");
    CHECK(f && strstr(f, "\"reply\"") == NULL && strstr(f, "\"quote\"") == NULL, "meta: silent hop has no metadata");
    tr_shutdown(&ctx);
}

/* If the hop JSON cannot be built with metadata, the hop still goes out without it. */
static void test_hop_frame_meta_overflow_fallback(void)
{
    printf("test_hop_frame_meta_overflow_fallback:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("O", "192.0.2.72", "icmp");
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    struct trace_job *j = job_by_id(st, "O");
    uint8_t pkt[256];

    ps_tr_set_hop_json_cap(260);   /* room for the plain hop, not for the metadata */
    uint32_t n = make_te_v4_mpls(pkt, "10.0.4.1", "192.0.2.72", j->probe_id, 1, 247);
    tr_on_response(&ctx, pkt, n, j->tr.hops[1].sent_usec[0] + 5000, st->sock4);
    ps_tr_set_hop_json_cap(0);
    const char *f = pub_find("traceroute.hop", "\"hop_number\":1");
    CHECK(f != NULL, "overflow: the hop is still published");
    CHECK(f && strstr(f, "\"address\":\"10.0.4.1\"") != NULL && strstr(f, "\"icmp_code\":0}") != NULL,
          "overflow: published without metadata keys");
    tr_shutdown(&ctx);
}

/* ---- hop pings and traceroute.analysis -------------------------------- */

static int pings_sent_to(const char *dst)
{
    int n = 0;
    for (int i = 0; i < g_sent_n; i++)
        if (g_sent[i].id == PS_TR_PING_ICMP_ID && (!dst || strcmp(g_sent[i].dst, dst) == 0)) n++;
    return n;
}
static int pub_index(const char *channel)
{
    for (int i = 0; i < g_pub_n; i++) if (strcmp(g_pub[i].channel, channel) == 0) return i;
    return -1;
}

static void test_hop_pings_and_analysis(void)
{
    printf("test_hop_pings_and_analysis:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("P", "192.0.2.80", "icmp");
    r.hop_ping = 1;
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    struct trace_job *j = job_by_id(st, "P");
    const uint16_t id = j->probe_id;
    uint8_t pkt[256];
    CHECK(pings_sent_to(NULL) == 0, "ping: none before a hop answers");

    uint32_t n = make_te_v4(pkt, "10.0.4.1", "192.0.2.80", ICMP_TYPE_TIME_EXCEEDED, 0, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    n = make_te_v4(pkt, "10.0.4.2", "192.0.2.80", ICMP_TYPE_TIME_EXCEEDED, 0, id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 60);
    CHECK(pings_sent_to("10.0.4.1") == 1 && pings_sent_to("10.0.4.2") == 1 && pings_sent_to(NULL) == 2,
          "ping: one echo request with id 0x5350 to each responding hop");
    int ok = 1;
    for (int i = 0; i < g_sent_n; i++)
        if (g_sent[i].id == PS_TR_PING_ICMP_ID && (g_sent[i].type != 8 || g_sent[i].ttl != 64)) ok = 0;
    CHECK(ok, "ping: ICMP echo request sent with TTL 64");

    n = make_echo_v4(pkt, "192.0.2.80", id, 3);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 20);
    CHECK(count_pub("traceroute.complete", NULL) == 1, "ping: trace completed");
    CHECK(pings_sent_to("192.0.2.80") == 0, "ping: the destination is not pinged");
    CHECK(count_pub("traceroute.analysis", NULL) == 0, "analysis: not before the pings settle");

    const int hops_before = count_pub("traceroute.hop", NULL);
    n = make_echo_v4(pkt, "10.0.4.1", PS_TR_PING_ICMP_ID, 1); pkt[8] = 253;
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    n = make_echo_v4(pkt, "10.0.4.2", PS_TR_PING_ICMP_ID, 1); pkt[8] = 62;
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 20);
    CHECK(count_pub("traceroute.hop", NULL) == hops_before, "ping: replies produce no hop frames");
    CHECK(count_pub("traceroute.analysis", NULL) == 1, "analysis: published once the pings are answered");
    CHECK(pub_index("traceroute.complete") >= 0 && pub_index("traceroute.complete") < pub_index("traceroute.analysis"),
          "analysis: after traceroute.complete");
    const char *f = pub_find("traceroute.analysis", "\"job_id\":\"P\"");
    CHECK(f && strstr(f, "\"destination\":\"192.0.2.80\",\"dest_ip\":\"192.0.2.80\"") != NULL, "analysis: identity keys");
    CHECK(f && strstr(f, "{\"address\":\"10.0.4.1\",\"hop_numbers\":[1],\"replied\":true,\"ttl\":253,\"init_ttl\":255,\"return_hops\":2,") != NULL,
          "analysis: hop 1 ping result");
    CHECK(f && strstr(f, "{\"address\":\"10.0.4.2\",\"hop_numbers\":[2],\"replied\":true,\"ttl\":62,\"init_ttl\":64,\"return_hops\":2,") != NULL,
          "analysis: hop 2 ping result");
    CHECK(f && strstr(f, "\"mpls_segments\":[") != NULL, "analysis: mpls_segments present");
    advance(&ctx, 4000);
    CHECK(count_pub("traceroute.analysis", NULL) == 1, "analysis: exactly one");
    tr_shutdown(&ctx);
}

static void test_hop_ping_off(void)
{
    printf("test_hop_ping_off:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    struct ps_job r = make_job("Q", "192.0.2.81", "icmp");
    r.hop_ping = 0;
    tr_on_job(&ctx, &r);
    advance(&ctx, 200);
    struct trace_job *j = job_by_id(st, "Q");
    const uint16_t id = j->probe_id;
    uint8_t pkt[256];
    uint32_t n = make_te_v4(pkt, "10.0.4.1", "192.0.2.81", ICMP_TYPE_TIME_EXCEEDED, 0, id, 1);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 100);
    n = make_echo_v4(pkt, "192.0.2.81", id, 2);
    tr_on_response(&ctx, pkt, n, 0, st->sock4);
    advance(&ctx, 20);
    CHECK(pings_sent_to(NULL) == 0, "hop_ping off: no echo requests");
    CHECK(count_pub("traceroute.complete", NULL) == 1 && count_pub("traceroute.analysis", NULL) == 1,
          "hop_ping off: analysis published right after complete");
    const char *f = pub_find("traceroute.analysis", "\"job_id\":\"Q\"");
    CHECK(f && strstr(f, "\"pings\":[]") != NULL, "hop_ping off: pings is empty");
    tr_shutdown(&ctx);
}

/* A trace's own id is never the hop-ping id, or ping replies would be taken for probe replies. */
static void test_probe_id_avoids_ping_id(void)
{
    printf("test_probe_id_avoids_ping_id:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    tr_init(&ctx);
    struct icmp_tr_state *st = ctx.userdata;
    CHECK(icmp_unique_id(st, NULL, PS_TR_PING_ICMP_ID) != PS_TR_PING_ICMP_ID, "id allocation skips 0x5350");
    CHECK(icmp_unique_id(st, NULL, 0x1234) == 0x1234, "other ids are unaffected");
    tr_shutdown(&ctx);
}

int main(void)
{
    printf("=== test_icmp_traceroute ===\n");

    test_icmpv4_checksum();
    test_parse_time_exceeded_v4();
    test_parse_echo_reply_v4();
    test_foreign_icmp_ignored();
    test_truncated_packets();
    test_paris_same_destination_concurrent();
    test_hop_wait_scales_timeouts();
    test_unreachable_ends_trace();
    test_ipv6_hop_address();
    test_retry_silent_ttls_only();
    test_retry_bounded_by_dead_gap();
    test_late_reply_correction();
    test_late_reply_after_complete();
    test_window_staggered();
    test_pacing_across_jobs();
    test_rtt_uses_transport_timestamps();
    test_terminal_behind_silent_reprobed();
    test_silent_ttl_does_not_stall();
    test_slide_stops_at_destination();
    test_timeout_follows_path_rtt();
    test_hop_frame_metadata();
    test_hop_frame_meta_overflow_fallback();
    test_hop_pings_and_analysis();
    test_hop_ping_off();
    test_probe_id_avoids_ping_id();

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);

    if (tests_passed != tests_run) {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    printf("All tests passed.\n");
    return 0;
}
