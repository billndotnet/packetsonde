/*
 * test_udp_traceroute.c — Unit tests for the UDP traceroute module.
 *
 * Tests response parsing WITHOUT needing root or network access.
 * We include the .c file directly with PS_UDP_TRACEROUTE_TESTING defined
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
#define PS_UDP_TRACEROUTE_TESTING 1

/* Pull in the implementation */
#include "../src/modules/udp_traceroute.c"
#include "trace_engine.h"

/* ------------------------------------------------------------------ */
/* Test framework                                                       */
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
/* Test 1: Parse ICMP Time Exceeded containing embedded UDP            */
/* ------------------------------------------------------------------ */

/*
 * Structure (as delivered by priv worker — full raw IPv4 packet):
 *
 *   [0..19]   Outer IP header (src = router, dst = us)
 *   [20..27]  ICMP Time Exceeded header (type=11, code=0)
 *   [28..47]  Inner IP header (src = us, dst = target, proto = UDP)
 *   [48..55]  Inner UDP header (src_port=0x5053, dst_port=33434+hop)
 */
static void test_parse_time_exceeded_with_udp(void)
{
    printf("test_parse_time_exceeded_with_udp:\n");

    const int    HOP_NUM   = 4;
    const char  *ROUTER_IP = "10.0.0.1";
    const char  *OUR_IP    = "192.168.1.100";
    const char  *TARGET_IP = "8.8.8.8";
    const uint16_t EXPECTED_DST_PORT = (uint16_t)(UDP_TR_DST_PORT + HOP_NUM);

    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    /* ---- Outer IP header ---- */
    pkt[0] = 0x45;          /* version=4, IHL=5 */
    pkt[8] = 64;            /* TTL */
    pkt[9] = IPPROTO_ICMP;

    struct in_addr router_addr, our_addr, target_addr;
    inet_pton(AF_INET, ROUTER_IP, &router_addr);
    inet_pton(AF_INET, OUR_IP,    &our_addr);
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    memcpy(pkt + 12, &router_addr, 4);   /* src = router */
    memcpy(pkt + 16, &our_addr,    4);   /* dst = us */

    /* ---- ICMP Time Exceeded header (bytes 20..27) ---- */
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;   /* type = 11 */
    pkt[21] = 0;                          /* code = 0 */
    /* checksum and unused left zero for test */

    /* ---- Inner IP header (bytes 28..47) ---- */
    pkt[28] = 0x45;          /* version=4, IHL=5 */
    pkt[37] = IPPROTO_UDP;   /* protocol */
    memcpy(pkt + 40, &our_addr,    4);   /* src = us */
    memcpy(pkt + 44, &target_addr, 4);   /* dst = target */

    /* ---- Inner UDP header (bytes 48..55) ---- */
    uint16_t sp = htons(UDP_TR_SRC_PORT);          /* 0x5053 */
    uint16_t dp = htons(EXPECTED_DST_PORT);        /* 33434 + hop */
    uint16_t ul = htons(12);                       /* 8 hdr + 4 payload */
    memcpy(pkt + 48, &sp, 2);
    memcpy(pkt + 50, &dp, 2);
    memcpy(pkt + 52, &ul, 2);
    /* checksum left zero */

    /* ---- Parse ---- */
    struct udp_parse_result res = parse_udpv4_icmp_response(pkt, sizeof(pkt));

    CHECK(res.valid == 1,
          "parse_time_exceeded_udp: valid == 1");
    CHECK(res.is_time_exceeded == 1,
          "parse_time_exceeded_udp: is_time_exceeded == 1");
    CHECK(res.src_port == UDP_TR_SRC_PORT,
          "parse_time_exceeded_udp: src_port == 0x5053");
    CHECK(res.dst_port == EXPECTED_DST_PORT,
          "parse_time_exceeded_udp: dst_port == 33434 + hop");

    /* Verify hop number extracted from dst_port */
    int extracted_hop = (int)(res.dst_port - UDP_TR_DST_PORT);
    CHECK(extracted_hop == HOP_NUM,
          "parse_time_exceeded_udp: extracted hop matches expected hop number");

    /* Verify source address is the router */
    CHECK(strcmp(res.src_addr, ROUTER_IP) == 0,
          "parse_time_exceeded_udp: src_addr matches router IP");
}

/* ------------------------------------------------------------------ */
/* Test 2: Parse ICMP Port Unreachable (destination reached)           */
/* ------------------------------------------------------------------ */

/*
 * ICMP Destination Unreachable / Port Unreachable (type=3, code=3) means
 * the destination host received the UDP probe and rejected it — the trace
 * has reached its target.
 *
 * Structure:
 *   [0..19]   Outer IP header (src = target, dst = us)
 *   [20..27]  ICMP Dest Unreachable header (type=3, code=3)
 *   [28..47]  Inner IP header (proto = UDP)
 *   [48..55]  Inner UDP header (src_port=0x5053, dst_port=33434+hop)
 */
static void test_parse_port_unreachable(void)
{
    printf("test_parse_port_unreachable:\n");

    const int    HOP_NUM   = 10;
    const char  *TARGET_IP = "8.8.8.8";
    const char  *OUR_IP    = "192.168.1.100";
    const uint16_t EXPECTED_DST_PORT = (uint16_t)(UDP_TR_DST_PORT + HOP_NUM);

    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    /* ---- Outer IP header ---- */
    pkt[0] = 0x45;
    pkt[8] = 64;
    pkt[9] = IPPROTO_ICMP;

    struct in_addr target_addr, our_addr;
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    inet_pton(AF_INET, OUR_IP,    &our_addr);
    memcpy(pkt + 12, &target_addr, 4);   /* src = target (sending the error) */
    memcpy(pkt + 16, &our_addr,    4);   /* dst = us */

    /* ---- ICMP Dest Unreachable (type=3, code=3 Port Unreachable) ---- */
    pkt[20] = ICMP_TYPE_DEST_UNREACHABLE;   /* type = 3 */
    pkt[21] = ICMP_CODE_PORT_UNREACHABLE;   /* code = 3 */

    /* ---- Inner IP header (bytes 28..47) ---- */
    pkt[28] = 0x45;
    pkt[37] = IPPROTO_UDP;
    memcpy(pkt + 40, &our_addr,    4);
    memcpy(pkt + 44, &target_addr, 4);

    /* ---- Inner UDP header (bytes 48..55) ---- */
    uint16_t sp = htons(UDP_TR_SRC_PORT);
    uint16_t dp = htons(EXPECTED_DST_PORT);
    uint16_t ul = htons(12);
    memcpy(pkt + 48, &sp, 2);
    memcpy(pkt + 50, &dp, 2);
    memcpy(pkt + 52, &ul, 2);

    /* ---- Parse ---- */
    struct udp_parse_result res = parse_udpv4_icmp_response(pkt, sizeof(pkt));

    CHECK(res.valid == 1,
          "parse_port_unreachable: valid == 1");
    CHECK(res.is_time_exceeded == 0,
          "parse_port_unreachable: is_time_exceeded == 0 (destination reached)");
    CHECK(res.src_port == UDP_TR_SRC_PORT,
          "parse_port_unreachable: src_port == 0x5053");
    CHECK(res.dst_port == EXPECTED_DST_PORT,
          "parse_port_unreachable: dst_port == 33434 + hop");

    /* is_time_exceeded == 0 is the signal that destination was reached */
    CHECK(!res.is_time_exceeded,
          "parse_port_unreachable: !is_time_exceeded means dest reached flag should be set");

    /* Verify the responder address is the target */
    CHECK(strcmp(res.src_addr, TARGET_IP) == 0,
          "parse_port_unreachable: src_addr matches target IP");
}

/* ------------------------------------------------------------------ */
/* Test 3: Non-UDP embedded packet is rejected                         */
/* ------------------------------------------------------------------ */

static void test_non_udp_embedded_rejected(void)
{
    printf("test_non_udp_embedded_rejected:\n");

    /* Build a Time Exceeded with inner proto = ICMP (not UDP) */
    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    pkt[0] = 0x45;
    pkt[9] = IPPROTO_ICMP;

    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;
    pkt[21] = 0;

    /* Inner IP header — set proto to ICMP (not UDP) */
    pkt[28] = 0x45;
    pkt[37] = IPPROTO_ICMP;  /* <-- ICMP, not UDP */

    struct udp_parse_result res = parse_udpv4_icmp_response(pkt, sizeof(pkt));
    CHECK(res.valid == 0,
          "non_udp_embedded: ICMP-in-ICMP packet rejected (proto not UDP)");
}

/* ------------------------------------------------------------------ */
/* Test 4: Truncated packets are rejected                              */
/* ------------------------------------------------------------------ */

static void test_truncated_packets(void)
{
    printf("test_truncated_packets:\n");

    /* Packet too short for outer IP header */
    uint8_t tiny[10];
    memset(tiny, 0, sizeof(tiny));
    tiny[0] = 0x45;
    struct udp_parse_result res = parse_udpv4_icmp_response(tiny, sizeof(tiny));
    CHECK(res.valid == 0, "truncated: too short for IP header rejected");

    /* Time Exceeded but truncated — no room for inner IP+UDP */
    uint8_t pkt[35];
    memset(pkt, 0, sizeof(pkt));
    pkt[0]  = 0x45;
    pkt[9]  = IPPROTO_ICMP;
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;
    pkt[21] = 0;
    /* Only 15 bytes of embedded packet — not enough */
    res = parse_udpv4_icmp_response(pkt, sizeof(pkt));
    CHECK(res.valid == 0, "truncated: Time Exceeded with short embedded packet rejected");
}

/* ------------------------------------------------------------------ */
/* Test 5: Wrong ICMP type (e.g. echo reply) is rejected              */
/* ------------------------------------------------------------------ */

static void test_wrong_icmp_type_rejected(void)
{
    printf("test_wrong_icmp_type_rejected:\n");

    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    pkt[0] = 0x45;
    pkt[9] = IPPROTO_ICMP;
    pkt[20] = 0;  /* type=0 ICMP Echo Reply — not Time Exceeded or Dest Unreach */
    pkt[21] = 0;

    struct udp_parse_result res = parse_udpv4_icmp_response(pkt, sizeof(pkt));
    CHECK(res.valid == 0,
          "wrong_icmp_type: Echo Reply is not a valid UDP trace response");
}


/* ------------------------------------------------------------------ */
/* State-machine tests with a fake module context                      */
/* ------------------------------------------------------------------ */

#define FAKE_MAX_PUB 128
static struct { char channel[64]; char json[PS_TR_HOP_JSON_MAX]; } g_pub[FAKE_MAX_PUB];
static int g_pub_n, g_next_handle;
#define USENT_MAX 1024
static struct { uint16_t sport, dport, ulen; uint8_t ttl; } g_sent[USENT_MAX];
static int g_sent_n;
static uint64_t g_now;
static uint64_t fake_clock(void) { return g_now; }

static int fake_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return g_next_handle++; }
/* Hop pings (ICMP echo requests with id 0x5350) are recorded apart from probes. */
static struct { char dst[64]; int handle; uint8_t ttl; } g_ping[16];
static int g_ping_n;
static int record_ping(int h, uint8_t ttl, const struct sockaddr *d, const uint8_t *pkt, uint32_t len)
{
    if (len != PS_TR_PING_LEN || pkt[0] != 8 || pkt[4] != 0x53 || pkt[5] != 0x50) return 0;
    if (g_ping_n < 16) {
        g_ping[g_ping_n].handle = h; g_ping[g_ping_n].ttl = ttl;
        inet_ntop(AF_INET, &((const struct sockaddr_in *)d)->sin_addr, g_ping[g_ping_n].dst, 64);
    }
    g_ping_n++;
    return 1;
}
static uint32_t mk_ping_reply(uint8_t *pkt, const char *from, uint8_t ttl)
{
    memset(pkt, 0, 36);
    pkt[0] = 0x45; pkt[3] = 36; pkt[8] = ttl; pkt[9] = 1;
    inet_pton(AF_INET, from, pkt + 12);
    pkt[24] = 0x53; pkt[25] = 0x50;
    return 36;
}
static int count_chan(const char *channel);
static int chan_index(const char *channel);

static int fake_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                         const uint8_t *pkt, uint32_t len)
{
    (void)c; (void)h;
    if (record_ping(h, ttl, d, pkt, len)) return 0;
    /* v4 probes carry an IP header (IP_HDRINCL); v6 probes start at UDP. */
    const uint8_t *udp = (d->sa_family == AF_INET6) ? pkt : pkt + 20;
    if ((uint32_t)(udp - pkt) + 8 <= len && g_sent_n < USENT_MAX) {
        uint16_t sp, dp, ul;
        memcpy(&sp, udp, 2); memcpy(&dp, udp + 2, 2); memcpy(&ul, udp + 4, 2);
        g_sent[g_sent_n].sport = ntohs(sp);
        g_sent[g_sent_n].dport = ntohs(dp);
        g_sent[g_sent_n].ulen  = ntohs(ul);
        g_sent[g_sent_n].ttl   = ttl;
        g_sent_n++;
    }
    return 0;
}
static int fake_publish(ps_module_ctx_t *c, const char *ch, const char *json, uint32_t n)
{
    (void)c;
    if (g_pub_n < FAKE_MAX_PUB) {
        snprintf(g_pub[g_pub_n].channel, sizeof(g_pub[0].channel), "%s", ch);
        size_t k = n < sizeof(g_pub[0].json) - 1 ? n : sizeof(g_pub[0].json) - 1;
        memcpy(g_pub[g_pub_n].json, json, k); g_pub[g_pub_n].json[k] = '\0';
        g_pub_n++;
    }
    return 1;
}
static void fake_ctx_init(ps_module_ctx_t *c)
{
    memset(c, 0, sizeof(*c));
    c->create_raw_socket = fake_create_raw;
    c->send_raw = fake_send_raw;
    c->publish  = fake_publish;
    g_pub_n = g_next_handle = g_sent_n = 0;
    g_ping_n = 0;
    ps_tr_ping_reset();
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    g_now = ps_platform_now_usec();
    ps_tr_set_clock(fake_clock);
    ps_tr_pace_reset();
}
static void advance(ps_module_ctx_t *c, uint64_t ms)
{
    for (uint64_t t = 0; t < ms; t += 10) { g_now += 10000; udp_tr_tick(c, g_now); }
}
static int sent_for_ttl(int ttl)
{
    int n = 0;
    for (int i = 0; i < g_sent_n; i++) if (g_sent[i].ttl == ttl) n++;
    return n;
}
static int last_ulen_for_ttl(int ttl)
{
    for (int i = g_sent_n - 1; i >= 0; i--) if (g_sent[i].ttl == ttl) return g_sent[i].ulen;
    return 0;
}
static int count_pub(const char *ch, const char *needle)
{
    int n = 0;
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].channel, ch) == 0 && (!needle || strstr(g_pub[i].json, needle))) n++;
    return n;
}
static struct udp_trace_job *ujob(struct udp_tr_state *st, const char *id)
{
    for (int i = 0; i < UDP_TR_MAX_JOBS; i++)
        if (st->jobs[i].active && strcmp(st->jobs[i].job_id, id) == 0) return &st->jobs[i];
    return NULL;
}
static uint32_t make_reply_v4(uint8_t *pkt, const char *router, const char *target,
                              uint8_t type, uint8_t code, uint16_t sport, uint16_t dport)
{
    memset(pkt, 0, 56);
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a;
    inet_pton(AF_INET, router, &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = type; pkt[21] = code;
    pkt[28] = 0x45; pkt[37] = IPPROTO_UDP;
    inet_pton(AF_INET, target, &a); memcpy(pkt + 44, &a, 4);
    uint16_t sp = htons(sport), dp = htons(dport);
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2);
    return 56;
}
/* Same, quoting a UDP length. */
static uint32_t make_reply_v4_len(uint8_t *pkt, const char *router, const char *target,
                                  uint8_t type, uint8_t code, uint16_t sport, uint16_t dport,
                                  uint16_t ulen)
{
    uint32_t n = make_reply_v4(pkt, router, target, type, code, sport, dport);
    uint16_t ul = htons(ulen); memcpy(pkt + 52, &ul, 2);
    return n;
}
static struct ps_job ujobreq(const char *id, const char *dst)
{
    struct ps_job j; memset(&j, 0, sizeof(j));
    snprintf(j.job_id, sizeof(j.job_id), "%s", id);
    snprintf(j.destination, sizeof(j.destination), "%s", dst);
    snprintf(j.method, sizeof(j.method), "udp");
    j.max_hops = 40; j.af = 4;
    return j;
}

/* Review H7: two concurrent UDP jobs at the same hop each get their own reply. */
static void test_concurrent_jobs_demux(void)
{
    printf("test_concurrent_jobs_demux:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job ra = ujobreq("A", "192.0.2.10"), rb = ujobreq("B", "198.51.100.20");
    CHECK(udp_tr_on_job(&ctx, &ra) == 0 && udp_tr_on_job(&ctx, &rb) == 0, "udp demux: both start");
    struct udp_trace_job *a = ujob(st, "A"), *b = ujob(st, "B");
    CHECK(a->src_port != b->src_port, "udp demux: distinct source ports");
    CHECK(g_sent_n == 2 && g_sent[0].sport == a->src_port && g_sent[1].sport == b->src_port,
          "udp demux: probes carry the per-job source port");

    /* B's hop-1 reply arrives first: it must go to B, not to A (lower slot). */
    uint8_t pkt[64];
    uint32_t n = make_reply_v4_len(pkt, "10.9.9.9", "198.51.100.20", ICMP_TYPE_TIME_EXCEEDED, 0,
                                   b->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(!a->tr.hops[1].replied, "udp demux: A not credited with B's reply");
    CHECK(b->tr.hops[1].replied && strcmp(b->tr.hops[1].addr, "10.9.9.9") == 0,
          "udp demux: B recorded its reply");

    /* Right port but wrong quoted destination: ignored. */
    n = make_reply_v4_len(pkt, "10.9.9.8", "203.0.113.1", ICMP_TYPE_TIME_EXCEEDED, 0,
                          a->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(!a->tr.hops[1].replied, "udp demux: foreign destination ignored");
    CHECK(a->tr.max_hops == 40, "udp demux: max_hops above 30 honoured");
    udp_tr_shutdown(&ctx);
}

/* Review Goal 2 item 9: UDP probes TTLs 4 at a time (one probe each, not 3
 * identical ones), retries silent TTLs with the attempt in the UDP length (on
 * the same flow),
 * and publishes late replies as corrections. */
static void test_udp_windowed_retry_late(void)
{
    printf("test_udp_windowed_retry_late:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("W", "192.0.2.30");
    udp_tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    struct udp_trace_job *j = ujob(st, "W");
    CHECK(g_sent_n == 4, "udp window: one probe for each of TTLs 1-4");
    int ok = 1;
    for (int k = 0; k < g_sent_n; k++)
        if (g_sent[k].dport != UDP_TR_DST_PORT || g_sent[k].sport != j->src_port ||
            g_sent[k].ulen != 12 + (g_sent[k].ttl - 1) * PS_TR_MAX_ATTEMPTS) ok = 0;
    CHECK(ok, "udp window: one flow (fixed ports) for every TTL, TTL in the UDP length");

    uint8_t pkt[64];
    for (int t = 1; t <= 4; t++) {
        if (t == 3) continue;
        uint32_t n = make_reply_v4_len(pkt, "10.3.0.1", "192.0.2.30", ICMP_TYPE_TIME_EXCEEDED, 0,
                                       j->src_port, UDP_TR_DST_PORT, udp_tr_len(t, 0));
        udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    advance(&ctx, 500);
    CHECK(sent_for_ttl(3) == 2 && last_ulen_for_ttl(3) == udp_tr_len(3, 1) &&
          g_sent[g_sent_n - 1].dport == UDP_TR_DST_PORT,
          "udp retry: silent TTL 3 re-sent on the same flow, attempt 1 in the UDP length");
    CHECK(sent_for_ttl(1) == 1, "udp retry: answered TTL not re-sent");
    advance(&ctx, 2500);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":4") == 1 &&
          count_pub("traceroute.hop", "\"hop_number\":3,\"address\":\"\"") == 1, "udp retry: hops up to 4 published, TTL 3 silent");

    uint32_t n = make_reply_v4_len(pkt, "10.3.0.3", "192.0.2.30", ICMP_TYPE_TIME_EXCEEDED, 0,
                                   j->src_port, UDP_TR_DST_PORT, udp_tr_len(3, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(count_pub("traceroute.hop", "\"hop_number\":3,\"address\":\"10.3.0.3\"") == 1 &&
          count_pub("traceroute.hop", "\"correction\":true") == 1, "udp late: correction published");
    udp_tr_shutdown(&ctx);
}

/* Review Goal 2 item 9: a firewalled tail stops after the dead gap instead
 * of walking to max_hops at 3 s per hop. */
static void test_udp_dead_gap(void)
{
    printf("test_udp_dead_gap:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("G", "192.0.2.31");
    udp_tr_on_job(&ctx, &r);
    struct udp_trace_job *j = ujob(st, "G");
    uint8_t pkt[64];
    uint32_t n = make_reply_v4_len(pkt, "10.3.1.1", "192.0.2.31", ICMP_TYPE_TIME_EXCEEDED, 0,
                                   j->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    advance(&ctx, 20000);
    CHECK(count_pub("traceroute.complete", "\"reason\":\"dead_gap\"") == 1, "udp deadgap: stopped on the dead gap");
    CHECK(count_pub("traceroute.complete", "\"hop_count\":13") == 1, "udp deadgap: after 12 silent hops");
    CHECK(sent_for_ttl(20) == 0, "udp deadgap: did not walk on to max_hops");
    udp_tr_shutdown(&ctx);
}

/* Review H12: admin-prohibited ends the UDP trace at that hop. */
static void test_unreachable_ends_udp_trace(void)
{
    printf("test_unreachable_ends_udp_trace:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("U", "192.0.2.77");
    udp_tr_on_job(&ctx, &r);
    struct udp_trace_job *j = ujob(st, "U");
    uint8_t pkt[64];
    uint32_t n = make_reply_v4_len(pkt, "10.1.1.1", "192.0.2.77", ICMP_TYPE_DEST_UNREACHABLE, 13,
                                   j->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(ujob(st, "U") == NULL, "udp unreach: job finished");
    CHECK(count_pub("traceroute.hop", "\"reply_kind\":\"unreachable\"") == 1, "udp unreach: reply_kind");
    CHECK(count_pub("traceroute.hop", "\"icmp_type\":3,\"icmp_code\":13") == 1, "udp unreach: type/code");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"unreachable\"") == 1, "udp unreach: reason");
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":false") == 1, "udp unreach: not reached");

    /* Port unreachable from the destination still means reached. */
    fake_ctx_init(&ctx); udp_tr_init(&ctx); st = ctx.userdata;
    udp_tr_on_job(&ctx, &r);
    j = ujob(st, "U");
    n = make_reply_v4_len(pkt, "192.0.2.77", "192.0.2.77", ICMP_TYPE_DEST_UNREACHABLE, 3,
                          j->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "udp port-unreach: reached");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"reached\"") == 1, "udp port-unreach: reason=reached");
    udp_tr_shutdown(&ctx);
}

#include "priv_protocol.h"
/* Review H9: v6 UDP trace hop address from the worker's synthetic header. */
static void test_ipv6_hop_address_udp(void)
{
    printf("test_ipv6_hop_address_udp:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("U6", "2001:db8::77");
    r.af = 6;
    CHECK(udp_tr_on_job(&ctx, &r) == 0, "udp v6: job starts");
    struct udp_trace_job *j = ujob(st, "U6");

    uint8_t icmp[8 + 40 + 8];
    memset(icmp, 0, sizeof(icmp));
    icmp[0] = ICMPV6_TYPE_TIME_EXCEEDED;
    uint8_t *in6 = icmp + 8;
    in6[0] = 0x60; in6[6] = IPPROTO_UDP;
    struct in6_addr t6; inet_pton(AF_INET6, "2001:db8::77", &t6); memcpy(in6 + 24, &t6, 16);
    uint16_t sp = htons(j->src_port), dp = htons(UDP_TR_DST_PORT), ul = htons(udp_tr_len(1, 0));
    memcpy(in6 + 40, &sp, 2); memcpy(in6 + 42, &dp, 2); memcpy(in6 + 44, &ul, 2);

    uint8_t pkt[160];
    struct in6_addr f6; inet_pton(AF_INET6, "2001:db8::1", &f6);
    ps_priv_build_v6_synth_hdr(pkt, &f6, 58, sizeof(icmp), 0);
    memcpy(pkt + PS_PRIV_V6_SYNTH_HDR_LEN, icmp, sizeof(icmp));
    udp_tr_on_response(&ctx, pkt, PS_PRIV_V6_SYNTH_HDR_LEN + sizeof(icmp), 0, st->recv_sock6);
    CHECK(j->tr.hops[1].replied, "udp v6: hop 1 accepted");
    advance(&ctx, 4000);   /* the rest of the window stays silent */
    CHECK(count_pub("traceroute.hop", "\"address\":\"2001:db8::1\"") == 1, "udp v6: hop address published");
    udp_tr_shutdown(&ctx);
}

/* One flow per trace: the TTL and the attempt travel in the UDP length, the
 * only probe field that both stays out of the ECMP hash and comes back intact
 * in an ICMP quote through NAT / NAT64 (the IP id does not). */
static void test_udp_length_identifies_probe(void)
{
    printf("test_udp_length_identifies_probe:\n");
    int ok = 1;
    for (int ttl = 1; ttl <= UDP_TR_MAX_HOPS; ttl++)
        for (int a = 0; a < PS_TR_MAX_ATTEMPTS; a++) {
            int t2 = 0, a2 = -1;
            if (!udp_tr_decode(udp_tr_len(ttl, a), &t2, &a2) || t2 != ttl || a2 != a) ok = 0;
        }
    CHECK(ok, "udp length: every (TTL, attempt) round-trips");
    int t = 0, a = 0;
    CHECK(!udp_tr_decode(11, &t, &a) && !udp_tr_decode(0, &t, &a), "udp length: too short rejected");
    CHECK(!udp_tr_decode((uint16_t)(udp_tr_len(UDP_TR_MAX_HOPS, PS_TR_MAX_ATTEMPTS - 1) + 1), &t, &a),
          "udp length: beyond the last TTL rejected");

    /* The wire: TTL 9 attempt 2 is one packet of exactly that length. */
    uint8_t buf[512];
    struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET; inet_pton(AF_INET, "192.0.2.9", &dst.sin_addr);
    uint32_t n = build_udpv4_probe(buf, sizeof(buf), 9, &dst, 0, 2, 0x5053);
    uint16_t dp, ul; memcpy(&dp, buf + 22, 2); memcpy(&ul, buf + 24, 2);
    CHECK(n == 20u + udp_tr_len(9, 2) && ntohs(ul) == udp_tr_len(9, 2) && ntohs(dp) == UDP_TR_DST_PORT,
          "udp length: v4 probe built with the fixed port and the coded length");
    n = build_udpv6_probe(buf, sizeof(buf), 64, 0, 2, 0x5053);
    memcpy(&ul, buf + 4, 2);
    CHECK(n == udp_tr_len(64, 2) && ntohs(ul) == n, "udp length: v6 probe for the last TTL fits");

    /* A reply whose quoted length is not one of ours is not guessed at. */
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("L", "192.0.2.32");
    udp_tr_on_job(&ctx, &r);
    advance(&ctx, 100);
    struct udp_trace_job *j = ujob(st, "L");
    uint8_t pkt[64];
    n = make_reply_v4_len(pkt, "10.3.2.1", "192.0.2.32", ICMP_TYPE_TIME_EXCEEDED, 0,
                          j->src_port, UDP_TR_DST_PORT, 9);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    int any = 0;
    for (int k = 1; k <= 4; k++) if (j->tr.hops[k].replied) any = 1;
    CHECK(!any, "udp length: undecodable quoted length ignored");
    n = make_reply_v4_len(pkt, "10.3.2.4", "192.0.2.32", ICMP_TYPE_TIME_EXCEEDED, 0,
                          j->src_port, UDP_TR_DST_PORT, udp_tr_len(4, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(j->tr.hops[4].replied && !j->tr.hops[1].replied, "udp length: TTL taken from the quoted length");
    udp_tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

/* Turn a 56-byte ICMP error into a 168-byte one: quote padded to 128 bytes
 * (RFC 4884 length 32 words) plus an RFC 4950 label stack with one entry
 * (label 24015, bottom of stack, TTL 1). */
static uint32_t add_mpls_ext(uint8_t *pkt, uint8_t reply_ttl, uint8_t quoted_ttl)
{
    memset(pkt + 56, 0, 168 - 56);
    pkt[8]  = reply_ttl;
    pkt[36] = quoted_ttl;
    pkt[25] = 32;
    uint8_t *e = pkt + 20 + 8 + 128;
    e[0] = 0x20;
    e[4] = 0; e[5] = 8; e[6] = 1; e[7] = 1;
    const uint32_t lse = (24015u << 12) | (1u << 8) | 1u;
    e[8] = (uint8_t)(lse >> 24); e[9] = (uint8_t)(lse >> 16); e[10] = (uint8_t)(lse >> 8); e[11] = (uint8_t)lse;
    uint32_t sum = 0;
    for (int i = 0; i < 12; i += 2) sum += (uint32_t)((e[i] << 8) | e[i + 1]);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const uint16_t ck = (uint16_t)~sum;
    e[2] = (uint8_t)(ck >> 8); e[3] = (uint8_t)ck;
    return 168;
}

static const char *upub_find(const char *ch, const char *needle)
{
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].channel, ch) == 0 && strstr(g_pub[i].json, needle)) return g_pub[i].json;
    return NULL;
}

/* A UDP trace hop carries what the ICMP error said beyond the responder. */
static void test_udp_hop_metadata(void)
{
    printf("test_udp_hop_metadata:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("UM", "192.0.2.90");
    udp_tr_on_job(&ctx, &r);
    struct udp_trace_job *j = ujob(st, "UM");
    uint8_t pkt[256];

    uint32_t n = make_reply_v4_len(pkt, "10.9.0.1", "192.0.2.90", ICMP_TYPE_TIME_EXCEEDED, 0,
                                   j->src_port, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    n = add_mpls_ext(pkt, 247, 1);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    const char *f = upub_find("traceroute.hop", "\"hop_number\":1");
    CHECK(f != NULL, "udp meta: hop 1 published");
    CHECK(f && strstr(f, "\"reply_kind\":\"time_exceeded\",\"icmp_type\":11,\"icmp_code\":0,\"reply\":{\"ttl\":247,\"init_ttl\":255,\"return_hops\":8,") != NULL,
          "udp meta: reply object after the existing keys");
    CHECK(f && strstr(f, "\"quote\":{\"ttl\":1,\"bytes\":128,") != NULL, "udp meta: quote object");
    CHECK(f && strstr(f, "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":true,\"ttl\":1}]") != NULL, "udp meta: mpls label");

    /* The destination's port-unreachable: reply kind unchanged, code named. */
    advance(&ctx, 200);                                   /* TTL 2 is out (sends are staggered) */
    n = make_reply_v4_len(pkt, "192.0.2.90", "192.0.2.90", ICMP_TYPE_DEST_UNREACHABLE, 3,
                          j->src_port, UDP_TR_DST_PORT, udp_tr_len(2, 0));
    pkt[8] = 52;
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    f = upub_find("traceroute.hop", "\"hop_number\":2");
    CHECK(f && strstr(f, "\"reply_kind\":\"port_unreachable\",\"icmp_type\":3,\"icmp_code\":3,\"icmp_code_name\":\"port_unreachable\",\"reply\":{\"ttl\":52,\"init_ttl\":64,\"return_hops\":12,") != NULL,
          "udp meta: destination reply keeps its kind, gains code name and reply ttl");
    udp_tr_shutdown(&ctx);
}

static int count_chan(const char *channel)
{ int n = 0; for (int i = 0; i < g_pub_n; i++) if (strcmp(g_pub[i].channel, channel) == 0) n++; return n; }
static int chan_index(const char *channel)
{ for (int i = 0; i < g_pub_n; i++) if (strcmp(g_pub[i].channel, channel) == 0) return i; return -1; }

static void udp_ping_trace(int hop_ping)
{
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("UP", "192.0.2.95");
    r.hop_ping = hop_ping;
    udp_tr_on_job(&ctx, &r);
    advance(&ctx, 300);
    struct udp_trace_job *j = ujob(st, "UP");
    const uint16_t sport = j->src_port;
    uint8_t pkt[256];
    uint32_t n = make_reply_v4_len(pkt, "10.9.5.1", "192.0.2.95", ICMP_TYPE_TIME_EXCEEDED, 0, sport, UDP_TR_DST_PORT, udp_tr_len(1, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    n = make_reply_v4_len(pkt, "10.9.5.2", "192.0.2.95", ICMP_TYPE_TIME_EXCEEDED, 0, sport, UDP_TR_DST_PORT, udp_tr_len(2, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    advance(&ctx, 60);
    if (hop_ping) {
        CHECK(g_ping_n == 2 && strcmp(g_ping[0].dst, "10.9.5.1") == 0 && strcmp(g_ping[1].dst, "10.9.5.2") == 0,
              "udp ping: one echo request to each responding hop");
        CHECK(g_ping[0].handle == st->recv_sock4 && g_ping[0].ttl == 64, "udp ping: on the ICMP socket, TTL 64");
    } else {
        CHECK(g_ping_n == 0, "udp hop_ping off: no echo requests");
    }
    n = make_reply_v4_len(pkt, "192.0.2.95", "192.0.2.95", ICMP_TYPE_DEST_UNREACHABLE, 3, sport, UDP_TR_DST_PORT, udp_tr_len(3, 0));
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    advance(&ctx, 20);
    CHECK(count_chan("traceroute.complete") == 1, "udp ping: trace completed");
    if (hop_ping) {
        CHECK(count_chan("traceroute.analysis") == 0, "udp analysis: not before the pings settle");
        const int hops = count_chan("traceroute.hop");
        n = mk_ping_reply(pkt, "10.9.5.1", 250); udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
        n = mk_ping_reply(pkt, "10.9.5.2", 249); udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
        advance(&ctx, 20);
        CHECK(count_chan("traceroute.hop") == hops, "udp ping: replies produce no hop frames");
    }
    CHECK(count_chan("traceroute.analysis") == 1 && chan_index("traceroute.complete") < chan_index("traceroute.analysis"),
          "udp analysis: one frame, after traceroute.complete");
    const char *f = upub_find("traceroute.analysis", "\"job_id\":\"UP\"");
    if (hop_ping)
        CHECK(f && strstr(f, "{\"address\":\"10.9.5.1\",\"hop_numbers\":[1],\"replied\":true,\"ttl\":250,") &&
              strstr(f, "{\"address\":\"10.9.5.2\",\"hop_numbers\":[2],\"replied\":true,\"ttl\":249,"), "udp analysis: ping results");
    else
        CHECK(f && strstr(f, "\"pings\":[]") != NULL, "udp hop_ping off: pings is empty");
    advance(&ctx, 4000);
    CHECK(count_chan("traceroute.analysis") == 1, "udp analysis: exactly one");
    udp_tr_shutdown(&ctx);
}
static void test_udp_hop_pings(void)
{
    printf("test_udp_hop_pings:\n");
    udp_ping_trace(1);
    udp_ping_trace(0);
}

int main(void)
{
    printf("=== test_udp_traceroute ===\n");

    test_parse_time_exceeded_with_udp();
    test_parse_port_unreachable();
    test_non_udp_embedded_rejected();
    test_truncated_packets();
    test_wrong_icmp_type_rejected();
    test_concurrent_jobs_demux();
    test_unreachable_ends_udp_trace();
    test_ipv6_hop_address_udp();
    test_udp_windowed_retry_late();
    test_udp_dead_gap();
    test_udp_length_identifies_probe();
    test_udp_hop_metadata();
    test_udp_hop_pings();

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);

    if (tests_passed != tests_run) {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    printf("All tests passed.\n");
    return 0;
}
