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
    const uint16_t EXPECTED_DST_PORT = (uint16_t)(UDP_TR_BASE_DST_PORT + HOP_NUM);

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
    int extracted_hop = (int)(res.dst_port - UDP_TR_BASE_DST_PORT);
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
    const uint16_t EXPECTED_DST_PORT = (uint16_t)(UDP_TR_BASE_DST_PORT + HOP_NUM);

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
static struct { char channel[64]; char json[1024]; } g_pub[FAKE_MAX_PUB];
static int g_pub_n, g_next_handle;
static uint16_t g_sent_src_port[16];
static int g_sent_n;

static int fake_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return g_next_handle++; }
static int fake_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                         const uint8_t *pkt, uint32_t len)
{
    (void)c; (void)h; (void)ttl; (void)d;
    if (len >= 22 && g_sent_n < 16) {
        uint16_t sp; memcpy(&sp, pkt + 20, 2);
        g_sent_src_port[g_sent_n++] = ntohs(sp);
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
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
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
    CHECK(g_sent_n >= 6 && g_sent_src_port[0] == a->src_port && g_sent_src_port[3] == b->src_port,
          "udp demux: probes carry the per-job source port");

    /* B's hop-1 reply arrives first: it must go to B, not to A (lower slot). */
    uint8_t pkt[64];
    uint32_t n = make_reply_v4(pkt, "10.9.9.9", "198.51.100.20", ICMP_TYPE_TIME_EXCEEDED, 0,
                               b->src_port, UDP_TR_BASE_DST_PORT + 1);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(a->cur_hop == 1, "udp demux: A not advanced by B's reply");
    CHECK(b->cur_hop == 2, "udp demux: B advanced by its reply");
    CHECK(count_pub("traceroute.hop", "\"job_id\":\"B\"") == 1 &&
          count_pub("traceroute.hop", "\"job_id\":\"A\"") == 0, "udp demux: hop published under B");

    /* Right port but wrong quoted destination: ignored. */
    n = make_reply_v4(pkt, "10.9.9.8", "203.0.113.1", ICMP_TYPE_TIME_EXCEEDED, 0,
                      a->src_port, UDP_TR_BASE_DST_PORT + 1);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(a->cur_hop == 1, "udp demux: foreign destination ignored");

    /* Hops beyond 30 are accepted when max_hops allows (was hard-capped at 30). */
    a->cur_hop = 35;
    n = make_reply_v4(pkt, "10.9.9.7", "192.0.2.10", ICMP_TYPE_TIME_EXCEEDED, 0,
                      a->src_port, UDP_TR_BASE_DST_PORT + 35);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(a->cur_hop == 36, "udp demux: hop 35 accepted with max_hops=40");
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
    uint32_t n = make_reply_v4(pkt, "10.1.1.1", "192.0.2.77", ICMP_TYPE_DEST_UNREACHABLE, 13,
                               j->src_port, UDP_TR_BASE_DST_PORT + 1);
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
    n = make_reply_v4(pkt, "192.0.2.77", "192.0.2.77", ICMP_TYPE_DEST_UNREACHABLE, 3,
                      j->src_port, UDP_TR_BASE_DST_PORT + 1);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "udp port-unreach: reached");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"reached\"") == 1, "udp port-unreach: reason=reached");
    udp_tr_shutdown(&ctx);
}

/* A path that replied and then goes dark stops after 12 silent hops with
 * reason=dead_gap, same rule as icmp/paris and dublin. */
static void test_udp_dead_gap_stops_trace(void)
{
    printf("test_udp_dead_gap_stops_trace:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("UG", "192.0.2.78");
    udp_tr_on_job(&ctx, &r);
    struct udp_trace_job *j = ujob(st, "UG");
    uint8_t pkt[64];
    uint32_t n = make_reply_v4(pkt, "10.1.1.1", "192.0.2.78", ICMP_TYPE_TIME_EXCEEDED, 0,
                               j->src_port, UDP_TR_BASE_DST_PORT + 1);
    udp_tr_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(ujob(st, "UG") && ujob(st, "UG")->cur_hop == 2, "udp dead gap: hop 1 answered, now probing hop 2");

    for (int i = 0; i < 11; i++) udp_tr_tick(&ctx, ps_platform_now_usec() + 4000000ULL);
    CHECK(ujob(st, "UG") != NULL, "udp dead gap: 11 silent hops do not stop the trace");
    udp_tr_tick(&ctx, ps_platform_now_usec() + 4000000ULL);
    CHECK(ujob(st, "UG") == NULL, "udp dead gap: 12 silent hops stop the trace");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"dead_gap\"") == 1, "udp dead gap: complete reason=dead_gap");
    udp_tr_shutdown(&ctx);
}

/* Sequential methods (tcp, udp) wait one shared per-hop timeout of 1.5 s. */
static void test_udp_hop_timeout(void)
{
    printf("test_udp_hop_timeout:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    struct udp_tr_state *st = ctx.userdata;
    struct ps_job r = ujobreq("UTO", "192.0.2.79");
    udp_tr_on_job(&ctx, &r);
    struct udp_trace_job *j = ujob(st, "UTO");
    uint64_t sent = 0;
    for (int k = 0; k < UDP_TR_PROBES; k++) if (j->probes[k].sent_usec > sent) sent = j->probes[k].sent_usec;
    CHECK(UDP_TR_TIMEOUT_USEC == 1500000ULL, "udp: per-hop timeout is 1.5 s");
    udp_tr_tick(&ctx, sent + 1400000ULL);
    CHECK(ujob(st, "UTO")->cur_hop == 1, "udp: 1.4 s after the probes the hop is still waiting");
    udp_tr_tick(&ctx, sent + 1600000ULL);
    CHECK(ujob(st, "UTO")->cur_hop == 2, "udp: 1.6 s after the probes the hop times out");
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
    uint16_t sp = htons(j->src_port), dp = htons(UDP_TR_BASE_DST_PORT + 1);
    memcpy(in6 + 40, &sp, 2); memcpy(in6 + 42, &dp, 2);

    uint8_t pkt[160];
    struct in6_addr f6; inet_pton(AF_INET6, "2001:db8::1", &f6);
    ps_priv_build_v6_synth_hdr(pkt, &f6, 58, sizeof(icmp));
    memcpy(pkt + PS_PRIV_V6_SYNTH_HDR_LEN, icmp, sizeof(icmp));
    udp_tr_on_response(&ctx, pkt, PS_PRIV_V6_SYNTH_HDR_LEN + sizeof(icmp), 0, st->recv_sock6);
    CHECK(j->cur_hop == 2, "udp v6: hop 1 accepted");
    CHECK(count_pub("traceroute.hop", "\"address\":\"2001:db8::1\"") == 1, "udp v6: hop address published");
    udp_tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */


/* A job the module claims but cannot start must still end on
 * traceroute.complete (reason=error), or the client waits forever. */
static void test_failed_start_completes_udp(void)
{
    printf("test_failed_start_completes_udp:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    for (int i = 0; i < UDP_TR_MAX_JOBS; i++) {
        char id[16]; snprintf(id, sizeof(id), "F%d", i);
        struct ps_job f = ujobreq(id, "192.0.2.61");
        udp_tr_on_job(&ctx, &f);
    }
    struct ps_job over = ujobreq("OVER", "192.0.2.61");
    CHECK(udp_tr_on_job(&ctx, &over) == -1, "udp fail: no free slot returns -1");
    CHECK(count_pub("traceroute.complete", "\"job_id\":\"OVER\"") == 1, "udp fail: complete published");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"error\",\"error\":\"no_job_slots\"") == 1,
          "udp fail: reason=error, error=no_job_slots");
    udp_tr_shutdown(&ctx);
}

/* Backslashes double when JSON-escaped: a long hostile destination must not
 * overflow the failure payload and silently swallow the completion. */
static void test_failed_start_long_destination(void)
{
    printf("test_failed_start_long_destination:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    for (int i = 0; i < UDP_TR_MAX_JOBS; i++) {
        char id[16]; snprintf(id, sizeof(id), "F%d", i);
        struct ps_job f = ujobreq(id, "192.0.2.63");
        udp_tr_on_job(&ctx, &f);
    }
    char dest[256];
    memset(dest, '\\', 255); dest[255] = '\0';
    struct ps_job over = ujobreq("LONG", dest);
    CHECK(udp_tr_on_job(&ctx, &over) == -1, "long dest: no free slot returns -1");
    CHECK(count_pub("traceroute.complete", "\"job_id\":\"LONG\"") == 1,
          "long dest: failure completion still published");
    udp_tr_shutdown(&ctx);
}


static int fail_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return -1; }

static void test_failed_start_causes_udp(void)
{
    printf("test_failed_start_causes_udp:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    udp_tr_init(&ctx);
    char longname[96]; memset(longname, 'a', 70); strcpy(longname + 70, ".example");
    struct ps_job d = ujobreq("DNS", longname);
    CHECK(udp_tr_on_job(&ctx, &d) == -1, "udp dns: returns -1");
    CHECK(count_pub("traceroute.complete", "\"error\":\"dns_failed\"") == 1, "udp dns: error=dns_failed");
    udp_tr_shutdown(&ctx);

    fake_ctx_init(&ctx); ctx.create_raw_socket = fail_create_raw;
    udp_tr_init(&ctx);
    struct ps_job s = ujobreq("SOCK", "192.0.2.71");
    CHECK(udp_tr_on_job(&ctx, &s) == -1, "udp sock: returns -1");
    CHECK(count_pub("traceroute.complete", "\"error\":\"no_socket\"") == 1, "udp sock: error=no_socket");
    udp_tr_shutdown(&ctx);
}

int main(void)
{
    printf("=== test_udp_traceroute ===\n");
    test_failed_start_causes_udp();
    test_failed_start_completes_udp();
    test_failed_start_long_destination();

    test_parse_time_exceeded_with_udp();
    test_parse_port_unreachable();
    test_non_udp_embedded_rejected();
    test_truncated_packets();
    test_wrong_icmp_type_rejected();
    test_concurrent_jobs_demux();
    test_unreachable_ends_udp_trace();
    test_udp_dead_gap_stops_trace();
    test_udp_hop_timeout();
    test_ipv6_hop_address_udp();

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);

    if (tests_passed != tests_run) {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    printf("All tests passed.\n");
    return 0;
}
