/*
 * test_trace_analysis.c -- hop ping packets, the ping reply matcher, and the
 * traceroute.analysis payload.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "trace_analysis.h"
#include "trace_engine.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(cond, msg) do { \
    tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else      { printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } \
} while (0)

static uint64_t g_now;
static uint64_t fake_clock(void) { return g_now; }

static uint64_t op_send(struct ps_tr *t, int ttl, int attempt, uint64_t now)
{ (void)t; (void)ttl; (void)attempt; (void)now; return 0; }
static void op_hop(struct ps_tr *t, int ttl, const struct ps_tr_hop *h, int corr)
{ (void)t; (void)ttl; (void)h; (void)corr; }
static void op_complete(struct ps_tr *t, int reached, int hop_count, const char *reason)
{ (void)t; (void)reached; (void)hop_count; (void)reason; }
static uint64_t op_ping(struct ps_tr *t, const char *addr, uint64_t now)
{ (void)t; (void)addr; (void)now; return 0; }
static const struct ps_tr_ops k_ops = {
    .send = op_send, .publish_hop = op_hop, .publish_complete = op_complete, .send_ping = op_ping,
};

static void reset_all(void)
{
    g_now = 5000000000ULL;
    ps_tr_set_clock(fake_clock);
    ps_tr_pace_reset();
    ps_tr_ping_reset();
}
static void run(struct ps_tr *t, int ms)
{ for (int i = 0; i < ms; i++) { g_now += 1000; ps_tr_tick(t, g_now); } }

static uint16_t csum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (n & 1) s += (uint32_t)(p[n - 1] << 8);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* An IPv4 echo reply from `src` with the given id and TTL. */
static uint32_t v4_echo_reply(uint8_t *b, const char *src, uint16_t id, uint8_t ttl)
{
    memset(b, 0, 36);
    b[0] = 0x45; b[3] = 36; b[8] = ttl; b[9] = 1;
    inet_pton(AF_INET, src, b + 12);
    inet_pton(AF_INET, "192.0.2.200", b + 16);
    b[20] = 0; b[24] = (uint8_t)(id >> 8); b[25] = (uint8_t)id; b[27] = 1;
    return 36;
}
static uint32_t v6_echo_reply(uint8_t *b, const char *src, uint16_t id, uint8_t hlim)
{
    memset(b, 0, 56);
    b[0] = 0x60; b[5] = 16; b[6] = 58; b[7] = hlim;
    inet_pton(AF_INET6, src, b + 8);
    b[40] = 129; b[44] = (uint8_t)(id >> 8); b[45] = (uint8_t)id;
    return 56;
}

static void test_ping_build(void)
{
    printf("test_ping_build\n");
    uint8_t b[64];
    int n = ps_trace_ping_build(AF_INET, 7, b, sizeof(b));
    CHECK(n == PS_TR_PING_LEN && b[0] == 8 && b[1] == 0, "v4: echo request, 16 bytes");
    CHECK(b[4] == 0x53 && b[5] == 0x50, "v4: id 0x5350");
    CHECK(b[6] == 0 && b[7] == 7, "v4: sequence");
    CHECK(csum(b, (size_t)n) == 0, "v4: checksum verifies");
    n = ps_trace_ping_build(AF_INET6, 9, b, sizeof(b));
    CHECK(n == PS_TR_PING_LEN && b[0] == 128 && b[1] == 0 && b[4] == 0x53 && b[5] == 0x50 && b[7] == 9,
          "v6: echo request, id 0x5350");
    CHECK(ps_trace_ping_build(AF_INET, 1, b, 8) == 0, "too small a buffer: 0");
}

static void test_on_packet(void)
{
    printf("test_on_packet\n");
    reset_all();
    struct ps_tr t;
    uint8_t b[64];
    ps_tr_start(&t, &k_ops, NULL, AF_INET, "192.0.2.50", 30, g_now);
    run(&t, 200);
    ps_tr_on_reply(&t, 1, 0, PS_TR_KIND_TIME_EXCEEDED, "192.0.2.1", 11, 0, g_now, g_now);
    run(&t, 5);

    uint32_t n = v4_echo_reply(b, "192.0.2.1", 0x1234, 250);
    CHECK(ps_trace_ping_on_packet(AF_INET, b, n, g_now) == 0, "another id: not ours");
    const struct ps_tr_ping *p = ps_tr_ping_get(AF_INET, "192.0.2.1", g_now);
    CHECK(p && p->state == PS_TR_PING_SENT, "and the ping is still in flight");

    n = v4_echo_reply(b, "192.0.2.1", PS_TR_PING_ICMP_ID, 250);
    int crashed_or_matched = 0;
    for (uint32_t k = 0; k < 28; k++) crashed_or_matched |= ps_trace_ping_on_packet(AF_INET, b, k, g_now);
    CHECK(crashed_or_matched == 0, "every length short of the ICMP header: 0");
    b[20] = 8;
    CHECK(ps_trace_ping_on_packet(AF_INET, b, n, g_now) == 0, "an echo request with our id: not a reply");
    b[20] = 0;
    CHECK(ps_trace_ping_on_packet(AF_INET, b, n, g_now + 4000) == 1, "echo reply with id 0x5350: taken");
    p = ps_tr_ping_get(AF_INET, "192.0.2.1", g_now);
    CHECK(p && p->state == PS_TR_PING_REPLIED && p->reply_ttl == 250 && p->init_ttl == 255 && p->return_hops == 5,
          "cache entry REPLIED with the packet's TTL");
    n = v4_echo_reply(b, "192.0.2.99", PS_TR_PING_ICMP_ID, 250);
    CHECK(ps_trace_ping_on_packet(AF_INET, b, n, g_now) == 1, "our id from an address never pinged: still consumed");
    CHECK(ps_tr_ping_get(AF_INET, "192.0.2.99", g_now) == NULL, "but nothing is recorded");

    /* IPv6 */
    reset_all();
    ps_tr_start(&t, &k_ops, NULL, AF_INET6, "2001:db8::50", 30, g_now);
    run(&t, 200);
    ps_tr_on_reply(&t, 1, 0, PS_TR_KIND_TIME_EXCEEDED, "2001:db8::1", 3, 0, g_now, g_now);
    run(&t, 5);
    n = v6_echo_reply(b, "2001:db8::1", PS_TR_PING_ICMP_ID, 60);
    int any = 0;
    for (uint32_t k = 0; k < 48; k++) any |= ps_trace_ping_on_packet(AF_INET6, b, k, g_now);
    CHECK(any == 0, "v6: every length short of the ICMPv6 header: 0");
    CHECK(ps_trace_ping_on_packet(AF_INET6, b, n, g_now) == 1, "v6: echo reply taken");
    p = ps_tr_ping_get(AF_INET6, "2001:db8::1", g_now);
    CHECK(p && p->state == PS_TR_PING_REPLIED && p->reply_ttl == 60 && p->init_ttl == 64, "v6: hop limit from the synthetic header");
}

static void test_json_empty(void)
{
    printf("test_json_empty\n");
    reset_all();
    struct ps_tr t;
    char buf[PS_TR_ANALYSIS_JSON_MAX];
    ps_tr_start(&t, &k_ops, NULL, AF_INET, "192.0.2.50", 30, g_now);
    run(&t, 100);
    ps_tr_on_reply(&t, 1, 0, PS_TR_KIND_DEST, "192.0.2.50", 0, 0, g_now, g_now);
    int n = ps_trace_analysis_json(&t, "job-1", "example.net", "192.0.2.50", g_now, buf, sizeof(buf));
    CHECK(n > 0 && (size_t)n == strlen(buf), "built");
    CHECK(strstr(buf, "\"job_id\":\"job-1\"") && strstr(buf, "\"destination\":\"example.net\"") &&
          strstr(buf, "\"dest_ip\":\"192.0.2.50\""), "identity keys");
    CHECK(strstr(buf, "\"pings\":[]") && strstr(buf, "\"mpls_segments\":[]"), "both arrays present and empty");
    CHECK(ps_trace_analysis_json(&t, "job-1", "example.net", "192.0.2.50", g_now, buf, 20) <= 0, "too small a buffer: failure");
}

static void test_json_loop(void)
{
    printf("test_json_loop\n");
    reset_all();
    struct ps_tr t;
    char buf[PS_TR_ANALYSIS_JSON_MAX];
    ps_tr_start(&t, &k_ops, NULL, AF_INET, "192.0.2.50", 30, g_now);
    run(&t, 200);
    ps_tr_on_reply(&t, 2, 0, PS_TR_KIND_TIME_EXCEEDED, "192.0.2.9", 11, 0, g_now, g_now);
    ps_tr_on_reply(&t, 4, 0, PS_TR_KIND_TIME_EXCEEDED, "192.0.2.9", 11, 0, g_now, g_now);
    ps_tr_on_reply(&t, 3, 0, PS_TR_KIND_TIME_EXCEEDED, "192.0.2.3", 11, 0, g_now, g_now);
    run(&t, 50);
    ps_tr_ping_reply(AF_INET, "192.0.2.9", 61, g_now + 2500);
    int n = ps_trace_analysis_json(&t, "j", "d", "192.0.2.50", g_now, buf, sizeof(buf));
    CHECK(n > 0, "built");
    CHECK(strstr(buf, "{\"address\":\"192.0.2.9\",\"hop_numbers\":[2,4],\"replied\":true,\"ttl\":61,\"init_ttl\":64,\"return_hops\":3,\"rtt_ms\":") != NULL,
          "one entry for the router seen at TTL 2 and 4, with the reply");
    CHECK(strstr(buf, "{\"address\":\"192.0.2.3\",\"hop_numbers\":[3],\"replied\":false,\"cached\":false}") != NULL,
          "an unanswered ping: replied false, no ttl keys");
    const char *a = strstr(buf, "192.0.2.9"), *b = a ? strstr(a + 1, "192.0.2.9") : NULL;
    CHECK(a && !b, "the address appears once");
    CHECK(strstr(buf, "\"cached\":false") != NULL, "cached flag present");

    /* A second trace through the same router reads the cache. */
    struct ps_tr u;
    ps_tr_start(&u, &k_ops, NULL, AF_INET, "192.0.2.51", 30, g_now);
    run(&u, 200);
    ps_tr_on_reply(&u, 1, 0, PS_TR_KIND_TIME_EXCEEDED, "192.0.2.9", 11, 0, g_now, g_now);
    run(&u, 5);
    n = ps_trace_analysis_json(&u, "j2", "d", "192.0.2.51", g_now, buf, sizeof(buf));
    CHECK(n > 0 && strstr(buf, "\"hop_numbers\":[1],\"replied\":true") && strstr(buf, "\"cached\":true"), "second trace: cached true");
}

static void te_meta(struct ps_tr *t, int ttl, const char *addr, int reply_ttl)
{
    struct ps_reply_meta m;
    memset(&m, 0, sizeof(m));
    m.have = PS_RM_OUTER | PS_RM_QUOTE;
    m.reply_ttl = (uint8_t)reply_ttl;
    m.init_ttl = ps_rm_init_ttl((uint8_t)reply_ttl);
    m.return_hops = (uint8_t)(m.init_ttl - reply_ttl);
    m.q_ttl = 1;
    ps_tr_on_reply_meta(t, ttl, 0, PS_TR_KIND_TIME_EXCEEDED, addr, 11, 0, &m, g_now, g_now);
}

static void test_json_segment(void)
{
    printf("test_json_segment\n");
    reset_all();
    struct ps_tr t;
    char buf[PS_TR_ANALYSIS_JSON_MAX];
    ps_tr_start(&t, &k_ops, NULL, AF_INET, "192.0.2.50", 30, g_now);
    run(&t, 200);
    for (int ttl = 1; ttl <= 4; ttl++) {        /* the first four answer, so the window moves on to 5-7 */
        char a[32]; snprintf(a, sizeof(a), "10.0.0.%d", ttl);
        ps_tr_on_reply(&t, ttl, 0, PS_TR_KIND_TIME_EXCEEDED, a, 11, 0, g_now, g_now);
    }
    for (int k = 0; k < 40; k++) { ps_tr_pace_reset(); run(&t, 10); }
    /* Junos-style: time-exceeded from 255, echo from 64. Return lengths
     * TE 6,11,12 vs echo 6,7,8 at TTL 5,6,7. */
    te_meta(&t, 5, "10.0.0.5", 255 - 6);
    te_meta(&t, 6, "10.0.0.6", 255 - 11);
    te_meta(&t, 7, "10.0.0.7", 255 - 12);
    run(&t, 200);
    CHECK(ps_tr_ping_reply(AF_INET, "10.0.0.5", 64 - 6, g_now) == 1 &&
          ps_tr_ping_reply(AF_INET, "10.0.0.6", 64 - 7, g_now) == 1 &&
          ps_tr_ping_reply(AF_INET, "10.0.0.7", 64 - 8, g_now) == 1, "setup: three pings answered");
    int n = ps_trace_analysis_json(&t, "j", "d", "192.0.2.50", g_now, buf, sizeof(buf));
    CHECK(n > 0, "built");
    CHECK(strstr(buf, "\"mpls_segments\":[{\"kind\":\"invisible\",\"from_ttl\":5,\"to_ttl\":6,\"hidden_hops\":4,"
                      "\"hidden_exact\":false,\"confidence\":\"medium\","
                      "\"evidence\":[\"te_init_255_echo_init_64\",\"return_len_gap\"]}]") != NULL,
          "one invisible segment between TTL 5 and 6, 4 hidden, medium");

    /* Labels on a hop become an explicit segment. */
    reset_all();
    ps_tr_start(&t, &k_ops, NULL, AF_INET, "192.0.2.50", 30, g_now);
    run(&t, 200);
    struct ps_reply_meta m;
    memset(&m, 0, sizeof(m));
    m.have = PS_RM_OUTER | PS_RM_QUOTE | PS_RM_MPLS;
    m.reply_ttl = 253; m.init_ttl = 255; m.return_hops = 2; m.q_ttl = 1;
    m.n_labels = 1; m.labels[0].label = 24001; m.labels[0].ttl = 1; m.labels[0].s = 1;
    ps_tr_on_reply_meta(&t, 2, 0, PS_TR_KIND_TIME_EXCEEDED, "10.0.0.2", 11, 0, &m, g_now, g_now);
    n = ps_trace_analysis_json(&t, "j", "d", "192.0.2.50", g_now, buf, sizeof(buf));
    CHECK(n > 0 && strstr(buf, "{\"kind\":\"explicit\",\"from_ttl\":2,\"to_ttl\":2,\"hidden_hops\":0,\"hidden_exact\":true,"
                               "\"confidence\":\"high\",\"evidence\":[\"labels\"]}") != NULL,
          "a labelled hop: explicit segment");
}

static void test_request_hop_ping(void)
{
    printf("test_request_hop_ping\n");
    CHECK(ps_trace_request_hop_ping("{\"job_id\":\"a\",\"destination\":\"x\"}") == 1, "absent: on");
    CHECK(ps_trace_request_hop_ping("{\"job_id\":\"a\",\"hop_ping\":false}") == 0, "false: off");
    CHECK(ps_trace_request_hop_ping("{\"hop_ping\" : false ,\"job_id\":\"a\"}") == 0, "false with spaces: off");
    CHECK(ps_trace_request_hop_ping("{\"hop_ping\":true,\"x\":false}") == 1, "true, with a later false elsewhere: on");
    CHECK(ps_trace_request_hop_ping("{\"hop_ping\":0}") == 0, "0: off");
    CHECK(ps_trace_request_hop_ping("{\"hop_ping\":\"false\"}") == 1, "a string is not a boolean: on");
    CHECK(ps_trace_request_hop_ping("{\"hop_ping\"") == 1, "cut off after the key: on");
    CHECK(ps_trace_request_hop_ping("") == 1 && ps_trace_request_hop_ping(NULL) == 1, "empty / NULL: on");
}

int main(void)
{
    test_ping_build();
    test_on_packet();
    test_json_empty();
    test_json_loop();
    test_json_segment();
    test_request_hop_ping();
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
