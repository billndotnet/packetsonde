/*
 * test_tcp_traceroute.c — Unit tests for the TCP SYN traceroute module.
 *
 * Tests TCP checksum computation and response parsing WITHOUT needing root
 * or a live network. We include the .c file directly with
 * PS_TCP_TRACEROUTE_TESTING defined to suppress the module symbol and
 * access static helpers.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <sys/socket.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

/* Suppress the module definition to avoid duplicate symbol errors */
#define PS_TCP_TRACEROUTE_TESTING 1

/* Pull in the implementation */
#include <net/if.h>
#include <sys/time.h>
#include "../src/modules/tcp_traceroute.c"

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
/* Test 1: TCP checksum over pseudo-header                             */
/* ------------------------------------------------------------------ */

/*
 * Construct a TCP SYN header with known fields, compute the checksum via
 * tcp_checksum_v4(), then verify by recomputing manually.
 *
 * The one's-complement sum of the pseudo-header + TCP segment (including
 * the checksum field) must equal 0xFFFF.
 */
static void test_tcp_checksum(void)
{
    printf("test_tcp_checksum:\n");

    const char *SRC_IP = "192.168.1.100";
    const char *DST_IP = "93.184.216.34";  /* example.com */
    const uint16_t SRC_PORT = TCP_TR_BASE_SRC_PORT;
    const uint16_t DST_PORT = 443;
    const uint32_t SEQ_NUM  = 1;

    struct in_addr src, dst;
    inet_pton(AF_INET, SRC_IP, &src);
    inet_pton(AF_INET, DST_IP, &dst);

    /* Build a 20-byte TCP SYN header */
    uint8_t tcp[20];
    memset(tcp, 0, sizeof(tcp));

    uint16_t sp = htons(SRC_PORT);
    uint16_t dp = htons(DST_PORT);
    uint32_t sq = htonl(SEQ_NUM);

    memcpy(tcp + 0, &sp, 2);   /* src port */
    memcpy(tcp + 2, &dp, 2);   /* dst port */
    memcpy(tcp + 4, &sq, 4);   /* seq */
    tcp[12] = 0x50;              /* data offset = 5 */
    tcp[13] = TCP_FLAG_SYN;      /* SYN */
    uint16_t win = htons(1024);
    memcpy(tcp + 14, &win, 2);

    /* Compute checksum */
    uint16_t cksum = tcp_checksum_v4(&src, &dst, tcp, 20);
    memcpy(tcp + 16, &cksum, 2);

    CHECK(cksum != 0, "tcp_checksum: non-zero for non-trivial packet");

    /*
     * Verify: manually compute the one's-complement sum of the pseudo-header
     * + TCP segment (now including the checksum). It must equal 0xFFFF.
     */
    uint8_t pseudo[12 + 20];
    memcpy(pseudo,     &src.s_addr, 4);
    memcpy(pseudo + 4, &dst.s_addr, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    uint16_t tlen = htons(20);
    memcpy(pseudo + 10, &tlen, 2);
    memcpy(pseudo + 12, tcp, 20);

    uint32_t sum = 0;
    for (int i = 0; i + 1 < (int)(12 + 20); i += 2) {
        uint16_t w;
        memcpy(&w, pseudo + i, 2);
        sum += w;
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);

    CHECK(sum == 0xffff,
          "tcp_checksum: one's-complement sum of pseudo-header + TCP == 0xFFFF");
}

/* ------------------------------------------------------------------ */
/* Test 2: Parse ICMP Time Exceeded containing embedded TCP header     */
/* ------------------------------------------------------------------ */

/*
 * Build a synthetic ICMP Time Exceeded packet with an embedded IP+TCP
 * segment. Verify that parse_icmp_time_exceeded_v4 extracts the correct
 * hop number (from TCP seq) and job index (from TCP src_port).
 *
 * Structure (raw IPv4 packet):
 *   [0..19]   Outer IP header (src=router, dst=us)
 *   [20..27]  ICMP Time Exceeded header (type=11, code=0, cksum, unused)
 *   [28..47]  Inner IP header (src=us, dst=target)
 *   [48..55]  Inner TCP header (first 8 bytes: src_port, dst_port, seq[4])
 */
static void test_parse_icmp_time_exceeded_with_tcp(void)
{
    printf("test_parse_icmp_time_exceeded_with_tcp:\n");

    const int     HOP_NUM   = 7;
    const int     JOB_IDX   = 2;
    const uint16_t SRC_PORT = (uint16_t)(TCP_TR_BASE_SRC_PORT + JOB_IDX);
    const uint16_t DST_PORT = 443;
    const char *ROUTER_IP   = "10.0.0.1";
    const char *OUR_IP      = "192.168.1.5";
    const char *TARGET_IP   = "8.8.8.8";

    uint8_t pkt[56];
    memset(pkt, 0, sizeof(pkt));

    /* ---- Outer IP header ---- */
    pkt[0] = 0x45;           /* version=4, IHL=5 */
    pkt[8] = 64;             /* TTL */
    pkt[9] = IPPROTO_ICMP;
    struct in_addr router_addr, our_addr, target_addr;
    inet_pton(AF_INET, ROUTER_IP, &router_addr);
    inet_pton(AF_INET, OUR_IP,    &our_addr);
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    memcpy(pkt + 12, &router_addr, 4);  /* src = router */
    memcpy(pkt + 16, &our_addr,    4);  /* dst = us */

    /* ---- ICMP Time Exceeded header (bytes 20..27) ---- */
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;  /* type = 11 */
    pkt[21] = 0;                         /* code = 0 */

    /* ---- Inner IP header (bytes 28..47) ---- */
    pkt[28] = 0x45;
    pkt[37] = IPPROTO_TCP;
    memcpy(pkt + 40, &our_addr,    4);  /* src = us */
    memcpy(pkt + 44, &target_addr, 4);  /* dst = target */

    /* ---- Inner TCP header (first 8 bytes, bytes 48..55) ---- */
    uint16_t sp = htons(SRC_PORT);
    uint16_t dp = htons(DST_PORT);
    uint32_t sq = htonl((uint32_t)HOP_NUM);
    memcpy(pkt + 48, &sp, 2);   /* src_port */
    memcpy(pkt + 50, &dp, 2);   /* dst_port */
    memcpy(pkt + 52, &sq, 4);   /* seq = hop number */

    /* ---- Parse ---- */
    struct tcp_parse_result res = parse_icmp_time_exceeded_v4(pkt, sizeof(pkt));

    CHECK(res.valid == 1,
          "parse_icmp_time_exceeded: valid == 1");
    CHECK(res.is_time_exceeded == 1,
          "parse_icmp_time_exceeded: is_time_exceeded == 1");
    CHECK(res.job_src_port == SRC_PORT,
          "parse_icmp_time_exceeded: job_src_port matches expected (job index encoded)");
    CHECK(res.hop_seq == (uint32_t)HOP_NUM,
          "parse_icmp_time_exceeded: hop_seq matches hop number");
    CHECK(strcmp(res.src_addr, ROUTER_IP) == 0,
          "parse_icmp_time_exceeded: src_addr matches router IP");
}

/* ------------------------------------------------------------------ */
/* Test 3: Parse TCP SYN-ACK response (destination reached)           */
/* ------------------------------------------------------------------ */

/*
 * Build a synthetic TCP SYN-ACK packet (with IP header) as would be
 * received on the raw TCP socket when the destination responds.
 * Verify destination-reached detection and port matching.
 *
 * Structure:
 *   [0..19]   IP header (src=target, dst=us)
 *   [20..39]  TCP header (src_port=443, dst_port=0x5053+idx, flags=SYN|ACK)
 */
static void test_parse_synack_response(void)
{
    printf("test_parse_synack_response:\n");

    const int     JOB_IDX   = 1;
    const uint16_t OUR_PORT = (uint16_t)(TCP_TR_BASE_SRC_PORT + JOB_IDX);
    const uint16_t DST_PORT = 443;
    const char *TARGET_IP   = "93.184.216.34";

    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));

    /* ---- IP header ---- */
    pkt[0] = 0x45;
    pkt[8] = 64;
    pkt[9] = IPPROTO_TCP;
    struct in_addr target_addr;
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    memcpy(pkt + 12, &target_addr, 4);  /* src = target */
    /* dst (us) left as 0 — not checked */

    /* ---- TCP header ---- */
    uint16_t sp = htons(DST_PORT);  /* target's src port = 443 */
    uint16_t dp = htons(OUR_PORT);  /* our src port that we sent */
    uint32_t sq = htonl(0);         /* target's seq */
    uint32_t ak = htonl(2);         /* ack = our_seq + 1 */
    memcpy(pkt + 20, &sp, 2);       /* src_port */
    memcpy(pkt + 22, &dp, 2);       /* dst_port */
    memcpy(pkt + 24, &sq, 4);       /* seq */
    memcpy(pkt + 28, &ak, 4);       /* ack */
    pkt[32] = 0x50;                  /* data offset = 5 */
    pkt[33] = TCP_FLAG_SYN | TCP_FLAG_ACK;  /* SYN|ACK */

    /* ---- Parse ---- */
    struct tcp_parse_result res = parse_tcp_reply_v4(pkt, sizeof(pkt));

    CHECK(res.valid == 1,
          "parse_synack: valid == 1");
    CHECK(res.is_time_exceeded == 0,
          "parse_synack: is_time_exceeded == 0 (direct TCP reply)");
    CHECK(res.is_rst == 0,
          "parse_synack: is_rst == 0 (SYN-ACK, not RST)");
    CHECK(res.job_src_port == OUR_PORT,
          "parse_synack: job_src_port matches our source port");
    CHECK(strcmp(res.src_addr, TARGET_IP) == 0,
          "parse_synack: src_addr matches target IP");
}

/* ------------------------------------------------------------------ */
/* Test 4: Parse TCP RST response                                      */
/* ------------------------------------------------------------------ */

static void test_parse_rst_response(void)
{
    printf("test_parse_rst_response:\n");

    const int     JOB_IDX   = 0;
    const uint16_t OUR_PORT = (uint16_t)(TCP_TR_BASE_SRC_PORT + JOB_IDX);
    const uint16_t DST_PORT = 80;
    const char *TARGET_IP   = "192.0.2.1";

    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));

    pkt[0] = 0x45;
    pkt[9] = IPPROTO_TCP;
    struct in_addr target_addr;
    inet_pton(AF_INET, TARGET_IP, &target_addr);
    memcpy(pkt + 12, &target_addr, 4);

    uint16_t sp = htons(DST_PORT);
    uint16_t dp = htons(OUR_PORT);
    memcpy(pkt + 20, &sp, 2);
    memcpy(pkt + 22, &dp, 2);
    pkt[32] = 0x50;
    pkt[33] = TCP_FLAG_RST;  /* RST only */

    struct tcp_parse_result res = parse_tcp_reply_v4(pkt, sizeof(pkt));

    CHECK(res.valid == 1,
          "parse_rst: valid == 1");
    CHECK(res.is_rst == 1,
          "parse_rst: is_rst == 1");
    CHECK(res.job_src_port == OUR_PORT,
          "parse_rst: job_src_port matches our source port");
}

/* ------------------------------------------------------------------ */
/* Test 5: Truncated ICMP packet rejected                             */
/* ------------------------------------------------------------------ */

static void test_truncated_icmp_rejected(void)
{
    printf("test_truncated_icmp_rejected:\n");

    /* Too short to hold outer IP header */
    uint8_t tiny[10];
    memset(tiny, 0, sizeof(tiny));
    tiny[0] = 0x45;
    struct tcp_parse_result res = parse_icmp_time_exceeded_v4(tiny, sizeof(tiny));
    CHECK(res.valid == 0,
          "truncated_icmp: packet shorter than ICMP body rejected");

    /*
     * Has ICMP TE type but inner data truncated to 10 bytes — not enough
     * for a full inner IP header (20 bytes) + 8 bytes TCP.
     * Buffer is 38 bytes: outer IP(20) + ICMP TE header(8) + inner IP stub(10).
     * pkt[37] = inner_ip[9] = protocol field (offset 28+9=37, which is in range).
     */
    uint8_t pkt[38];
    memset(pkt, 0, sizeof(pkt));
    pkt[0]  = 0x45;
    pkt[9]  = IPPROTO_ICMP;
    pkt[20] = ICMP_TYPE_TIME_EXCEEDED;
    pkt[21] = 0;
    /* inner IP starts at offset 28; proto at offset 28+9=37 */
    pkt[28] = 0x45;  /* inner IP version+IHL */
    pkt[37] = IPPROTO_TCP;
    res = parse_icmp_time_exceeded_v4(pkt, sizeof(pkt));
    CHECK(res.valid == 0,
          "truncated_icmp: Time Exceeded with truncated inner TCP rejected");
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */


/* ------------------------------------------------------------------ */
/* Review H10: the SYN on the wire must carry a checksum that is valid  */
/* for the source address in its IP header, and replies are validated.  */
/* ------------------------------------------------------------------ */

static int verify_wire_tcp_checksum(const uint8_t *pkt)
{
    uint8_t pseudo[12 + 20];
    memcpy(pseudo, pkt + 12, 4);           /* ip_src as sent */
    memcpy(pseudo + 4, pkt + 16, 4);       /* ip_dst */
    pseudo[8] = 0; pseudo[9] = IPPROTO_TCP;
    uint16_t tlen = htons(20); memcpy(pseudo + 10, &tlen, 2);
    memcpy(pseudo + 12, pkt + 20, 20);
    uint32_t sum = 0;
    for (int i = 0; i < 32; i += 2) { uint16_t w; memcpy(&w, pseudo + i, 2); sum += w; }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return sum == 0xffff;
}

static void test_wire_probe_checksum(void)
{
    printf("test_wire_probe_checksum:\n");
    struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, "93.184.216.34", &dst.sin_addr);
    struct in_addr src; inet_pton(AF_INET, "192.168.1.100", &src);
    uint8_t pkt[64];
    CHECK(build_tcpv4_probe(pkt, sizeof(pkt), 5, &dst, &src, 0x5053, 443, 5) == 40,
          "wire_probe: built");
    struct in_addr ip_src; memcpy(&ip_src, pkt + 12, 4);
    CHECK(ip_src.s_addr == src.s_addr, "wire_probe: ip_src set to learned source");
    CHECK(verify_wire_tcp_checksum(pkt), "wire_probe: TCP checksum valid for header's ip_src");
}

static void test_learn_src_loopback(void)
{
    printf("test_learn_src_loopback:\n");
    struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
    struct in_addr src;
    CHECK(tcp_tr_learn_src4(&dst, 443, &src) == 0, "learn_src: connected-UDP lookup succeeds");
    char b[32]; inet_ntop(AF_INET, &src, b, sizeof(b));
    CHECK(strcmp(b, "127.0.0.1") == 0, "learn_src: loopback source for loopback destination");
}

#define TFAKE_MAX 64
static struct { char ch[64]; char json[1024]; } g_tpub[TFAKE_MAX];
static int g_tpub_n, g_thandle;
static uint8_t g_last_pkt[64];
static int t_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t p) { (void)c; (void)af; (void)p; return g_thandle++; }
static int t_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                      const uint8_t *pkt, uint32_t len)
{ (void)c; (void)h; (void)ttl; (void)d; if (len <= sizeof(g_last_pkt)) memcpy(g_last_pkt, pkt, len); return 0; }
static int t_publish(ps_module_ctx_t *c, const char *ch, const char *json, uint32_t n)
{
    (void)c;
    if (g_tpub_n < TFAKE_MAX) {
        snprintf(g_tpub[g_tpub_n].ch, sizeof(g_tpub[0].ch), "%s", ch);
        size_t k = n < sizeof(g_tpub[0].json) - 1 ? n : sizeof(g_tpub[0].json) - 1;
        memcpy(g_tpub[g_tpub_n].json, json, k); g_tpub[g_tpub_n].json[k] = '\0';
        g_tpub_n++;
    }
    return 1;
}

static uint32_t mk_tcp_reply(uint8_t *pkt, const char *from, uint16_t our_port, uint8_t flags, uint32_t ack)
{
    memset(pkt, 0, 40);
    pkt[0] = 0x45; pkt[9] = IPPROTO_TCP;
    struct in_addr a; inet_pton(AF_INET, from, &a); memcpy(pkt + 12, &a, 4);
    uint16_t sp = htons(443), dp = htons(our_port);
    memcpy(pkt + 20, &sp, 2); memcpy(pkt + 22, &dp, 2);
    uint32_t ak = htonl(ack); memcpy(pkt + 28, &ak, 4);
    pkt[32] = 0x50; pkt[33] = flags;
    return 40;
}

static void test_synack_validation(void)
{
    printf("test_synack_validation:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;

    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "T");
    snprintf(r.destination, sizeof(r.destination), "127.0.0.1");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    CHECK(tcp_tr_on_job(&ctx, &r) == 0, "synack: job starts");
    struct tcp_trace_job *j = &st->jobs[0];
    CHECK(j->active && j->src4.s_addr != 0, "synack: source address learned");
    CHECK(verify_wire_tcp_checksum(g_last_pkt), "synack: SYN sent with valid checksum");
    uint16_t port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);

    uint8_t pkt[64];
    /* RST|ACK from a third party to our port: ignored. */
    uint32_t n = mk_tcp_reply(pkt, "198.51.100.9", port, TCP_FLAG_RST | TCP_FLAG_ACK, 2);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(j->active && !j->reached, "synack: RST from non-destination ignored");
    /* SYN-ACK from destination with wrong ack: ignored. */
    n = mk_tcp_reply(pkt, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 77);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(j->active && !j->reached, "synack: wrong ack ignored");
    /* SYN-ACK from destination acking seq (=hop 1) + 1: reached. */
    n = mk_tcp_reply(pkt, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 2);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(!st->jobs[0].active, "synack: valid SYN-ACK completes the job");
    int reached = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"reached_destination\":true")) reached = 1;
    CHECK(reached, "synack: reached_destination true");
    tcp_tr_shutdown(&ctx);
}

/* Review H12: ICMP admin-prohibited quoting our SYN ends the TCP trace. */
static void test_tcp_unreachable_ends_trace(void)
{
    printf("test_tcp_unreachable_ends_trace:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "TU");
    snprintf(r.destination, sizeof(r.destination), "127.0.0.2");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    tcp_tr_on_job(&ctx, &r);
    struct tcp_trace_job *j = &st->jobs[0];
    uint16_t port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);

    uint8_t pkt[56]; memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a; inet_pton(AF_INET, "10.7.7.7", &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = 3; pkt[21] = 13;
    pkt[28] = 0x45; pkt[37] = IPPROTO_TCP;
    inet_pton(AF_INET, "127.0.0.2", &a); memcpy(pkt + 44, &a, 4);
    uint16_t sp = htons(port), dp = htons(443); uint32_t sq = htonl(1);
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2); memcpy(pkt + 52, &sq, 4);
    tcp_tr_on_response(&ctx, pkt, sizeof(pkt), 0, st->icmp_sock4);

    CHECK(!st->jobs[0].active, "tcp unreach: job ends at the prohibiting hop");
    int kind = 0, reason = 0;
    for (int i = 0; i < g_tpub_n; i++) {
        if (strstr(g_tpub[i].json, "\"reply_kind\":\"unreachable\"")) kind = 1;
        if (strstr(g_tpub[i].json, "\"reason\":\"unreachable\"")) reason = 1;
    }
    CHECK(kind, "tcp unreach: hop annotated reply_kind=unreachable");
    CHECK(reason, "tcp unreach: complete reason=unreachable");
    tcp_tr_shutdown(&ctx);
}

/* A path that replied and then goes dark stops after 12 silent hops with
 * reason=dead_gap, same rule as icmp/paris and dublin. */
static void test_tcp_dead_gap_stops_trace(void)
{
    printf("test_tcp_dead_gap_stops_trace:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "TG");
    snprintf(r.destination, sizeof(r.destination), "127.0.0.2");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    tcp_tr_on_job(&ctx, &r);
    struct tcp_trace_job *j = &st->jobs[0];
    uint16_t port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);

    /* Hop 1 answers (time exceeded quoting our SYN, seq = hop). */
    uint8_t pkt[56]; memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a; inet_pton(AF_INET, "10.7.7.7", &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = 11; pkt[21] = 0;
    pkt[28] = 0x45; pkt[37] = IPPROTO_TCP;
    inet_pton(AF_INET, "127.0.0.2", &a); memcpy(pkt + 44, &a, 4);
    uint16_t sp = htons(port), dp = htons(443); uint32_t sq = htonl(1);
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2); memcpy(pkt + 52, &sq, 4);
    tcp_tr_on_response(&ctx, pkt, sizeof(pkt), 0, st->icmp_sock4);
    CHECK(st->jobs[0].active && st->jobs[0].cur_hop == 2, "tcp dead gap: hop 1 answered, now probing hop 2");

    /* 11 silent hops: still running. */
    for (int i = 0; i < 11; i++) tcp_tr_tick(&ctx, ps_platform_now_usec() + 4000000ULL);
    CHECK(st->jobs[0].active, "tcp dead gap: 11 silent hops do not stop the trace");
    /* The 12th silent hop ends it. */
    tcp_tr_tick(&ctx, ps_platform_now_usec() + 4000000ULL);
    CHECK(!st->jobs[0].active, "tcp dead gap: 12 silent hops stop the trace");
    int dead = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"reason\":\"dead_gap\"")) dead = 1;
    CHECK(dead, "tcp dead gap: complete reason=dead_gap");
    tcp_tr_shutdown(&ctx);
}


/* A job the module claims but cannot start must still end on
 * traceroute.complete (reason=error), or the client waits forever. */
static void test_tcp_failed_start_completes(void)
{
    printf("test_tcp_failed_start_completes:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "T6");
    snprintf(r.destination, sizeof(r.destination), "2001:db8::1");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 6; r.tcp_port = 443;
    CHECK(tcp_tr_on_job(&ctx, &r) == -1, "tcp fail: IPv6 returns -1");
    int done = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"job_id\":\"T6\"") &&
            strstr(g_tpub[i].json, "\"reason\":\"error\",\"error\":\"ipv6_unsupported\"")) done = 1;
    CHECK(done, "tcp fail: complete reason=error, error=ipv6_unsupported");
    tcp_tr_shutdown(&ctx);
}

/* ---- Receiving SYN-ACK/RST through pcap (BSD/macOS raw sockets never see TCP) ---- */

static void test_strip_link_header(void)
{
    printf("test_strip_link_header:\n");
    uint8_t ip[24]; memset(ip, 0, sizeof(ip)); ip[0] = 0x45; ip[9] = IPPROTO_TCP;
    uint8_t eth[14 + 24]; memset(eth, 0, sizeof(eth));
    eth[12] = 0x08; eth[13] = 0x00; memcpy(eth + 14, ip, sizeof(ip));
    uint8_t nul[4 + 24]; memset(nul, 0, sizeof(nul));
    nul[0] = 2; memcpy(nul + 4, ip, sizeof(ip));          /* DLT_NULL: AF_INET host order */
    uint32_t off = 99;
    CHECK(tcp_strip_link(eth, sizeof(eth), &off) == 1 && off == 14, "link: ethernet header is 14 bytes");
    CHECK(tcp_strip_link(nul, sizeof(nul), &off) == 1 && off == 4, "link: loopback header is 4 bytes");
    CHECK(tcp_strip_link(ip, sizeof(ip), &off) == 1 && off == 0, "link: bare IPv4 has no header");
    uint8_t junk[40]; memset(junk, 0xff, sizeof(junk));
    CHECK(tcp_strip_link(junk, sizeof(junk), &off) == 0, "link: garbage rejected");
    CHECK(tcp_strip_link(ip, 3, &off) == 0, "link: too short rejected");
}

static void test_iface_for_src4(void)
{
    printf("test_iface_for_src4:\n");
    struct in_addr lo; inet_pton(AF_INET, "127.0.0.1", &lo);
    char name[32] = {0};
    CHECK(tcp_iface_for_src4(&lo, name, sizeof(name)) == 0 && name[0] != '\0',
          "iface: loopback address maps to an interface");
    CHECK(if_nametoindex(name) != 0, "iface: the returned name is a real interface");
    struct in_addr none; inet_pton(AF_INET, "203.0.113.200", &none);
    CHECK(tcp_iface_for_src4(&none, name, sizeof(name)) != 0, "iface: unassigned address -> error");
}

#ifdef PS_TCP_RX_VIA_PCAP
static int g_open_n, g_close_n, g_open_handle = 41;
static char g_open_iface[32], g_open_filter[512];
static int t_open_pcap(ps_module_ctx_t *c, const char *iface, const char *f, uint32_t snap)
{
    (void)c; (void)snap;
    g_open_n++;
    snprintf(g_open_iface, sizeof(g_open_iface), "%s", iface);
    snprintf(g_open_filter, sizeof(g_open_filter), "%s", f);
    return g_open_handle;
}
static int t_close_pcap(ps_module_ctx_t *c, int h) { (void)c; (void)h; g_close_n++; return 0; }

static void test_pcap_receive_path(void)
{
    printf("test_pcap_receive_path:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    ctx.open_pcap = t_open_pcap; ctx.close_pcap = t_close_pcap;
    g_tpub_n = g_thandle = 0; g_open_n = g_close_n = 0;
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;

    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "P1");
    snprintf(r.destination, sizeof(r.destination), "127.0.0.1");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    tcp_tr_on_job(&ctx, &r);
    CHECK(g_open_n == 1, "pcap: first job opens one capture handle");
    CHECK(strncmp(g_open_filter, "tcp and ", 8) == 0 && strstr(g_open_filter, "tcp-syn") && strstr(g_open_filter, "tcp-rst"),
          "pcap: filter selects SYN/RST segments");
    char range[48]; snprintf(range, sizeof(range), "%d-%d", TCP_TR_BASE_SRC_PORT, TCP_TR_BASE_SRC_PORT + TCP_TR_MAX_JOBS - 1);
    CHECK(strstr(g_open_filter, range) != NULL, "pcap: filter limited to our source-port range");
    CHECK(g_open_iface[0] != '\0', "pcap: opened on the egress interface");

    snprintf(r.job_id, sizeof(r.job_id), "P2");
    tcp_tr_on_job(&ctx, &r);
    CHECK(g_open_n == 1, "pcap: a second job on the same interface shares the handle");

    /* A SYN-ACK for hop 1 (ack = 2) arriving as a loopback-framed pcap packet. */
    struct tcp_trace_job *j = &st->jobs[0];
    uint16_t port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);
    uint8_t ip[40]; uint32_t n = mk_tcp_reply(ip, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 2);
    uint8_t fr[64]; memset(fr, 0, sizeof(fr)); fr[0] = 2; memcpy(fr + 4, ip, n);

    tcp_tr_on_packet(&ctx, fr, 4 + n, 0, g_open_handle + 1);
    CHECK(st->jobs[0].active, "pcap: packet from another capture handle ignored");
    tcp_tr_on_packet(&ctx, fr, 4 + n, 0, g_open_handle);
    CHECK(!st->jobs[0].active, "pcap: SYN-ACK on our handle completes the job");
    int reached = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"job_id\":\"P1\"") &&
            strstr(g_tpub[i].json, "\"reached_destination\":true")) reached = 1;
    CHECK(reached, "pcap: reached_destination true");

    tcp_tr_shutdown(&ctx);
    CHECK(g_close_n == 1, "pcap: shutdown closes the capture handle");
}

/* Capture delay must not inflate the destination hop's RTT: the packet's own
 * timestamp says how stale it is by the time on_packet sees it. */
static double last_hop_rtt(const char *job)
{
    for (int i = g_tpub_n - 1; i >= 0; i--) {
        if (strcmp(g_tpub[i].ch, "traceroute.hop") != 0 || !strstr(g_tpub[i].json, job)) continue;
        const char *p = strstr(g_tpub[i].json, "\"rtts\":[");
        if (p) return strtod(p + 8, NULL);
    }
    return -1.0;
}

static void test_pcap_variants(void)
{
    printf("test_pcap_variants:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    ctx.open_pcap = t_open_pcap; ctx.close_pcap = t_close_pcap;
    g_tpub_n = g_thandle = 0; g_open_n = g_close_n = 0;
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.destination, sizeof(r.destination), "127.0.0.1");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;

    /* Ethernet-framed SYN-ACK with IP options (header length 24). */
    snprintf(r.job_id, sizeof(r.job_id), "V1");
    tcp_tr_on_job(&ctx, &r);
    struct tcp_trace_job *j = &st->jobs[0];
    uint16_t port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);
    uint8_t plain[40]; uint32_t n = mk_tcp_reply(plain, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 2);
    uint8_t opt[44]; memset(opt, 0, sizeof(opt));
    memcpy(opt, plain, 20); opt[0] = 0x46;               /* IHL 6: four option bytes */
    memcpy(opt + 24, plain + 20, n - 20);
    uint8_t eth[14 + 44]; memset(eth, 0, sizeof(eth));
    eth[12] = 0x08; eth[13] = 0x00; memcpy(eth + 14, opt, sizeof(opt));
    tcp_tr_on_packet(&ctx, eth, 14 + sizeof(opt), 0, g_open_handle);
    CHECK(!st->jobs[0].active, "variants: Ethernet frame with IP options completes the job");

    /* RTT excludes capture delay. */
    g_tpub_n = 0;
    snprintf(r.job_id, sizeof(r.job_id), "V2");
    tcp_tr_on_job(&ctx, &r);
    j = &st->jobs[0];
    port = (uint16_t)(TCP_TR_BASE_SRC_PORT + j->job_index);
    uint64_t wall_now;
    { struct timeval tv; gettimeofday(&tv, NULL); wall_now = (uint64_t)tv.tv_sec * 1000000ULL + tv.tv_usec; }
    for (int k = 0; k < TCP_TR_PROBES; k++) if (j->probes[k].sent_usec) j->probes[k].sent_usec -= 100000; /* sent 100 ms ago */
    n = mk_tcp_reply(plain, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 2);
    uint8_t fr[64]; memset(fr, 0, sizeof(fr)); fr[0] = 2; memcpy(fr + 4, plain, n);
    tcp_tr_on_packet(&ctx, fr, 4 + n, wall_now - 40000 /* captured 40 ms ago */, g_open_handle);
    double rtt = last_hop_rtt("V2");
    CHECK(rtt > 50.0 && rtt < 75.0, "variants: RTT is about 60 ms (100 ms since send minus 40 ms capture lag)");

    /* An open failure leaves the job running on the old behaviour. */
    tcp_tr_shutdown(&ctx);
    memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    ctx.open_pcap = t_open_pcap; ctx.close_pcap = t_close_pcap;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    st = ctx.userdata;
    g_open_handle = -1;
    snprintf(r.job_id, sizeof(r.job_id), "V3");
    CHECK(tcp_tr_on_job(&ctx, &r) == 0 && st->jobs[0].active, "variants: capture open failure does not fail the job");
    CHECK(st->ncaps == 0, "variants: a failed open records no handle");
    g_open_handle = 41;
    tcp_tr_shutdown(&ctx);
}
#endif


static int t_fail_raw(ps_module_ctx_t *c, uint8_t af, uint8_t p) { (void)c; (void)af; (void)p; return -1; }

static void test_tcp_failed_start_causes(void)
{
    printf("test_tcp_failed_start_causes:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "DNS");
    char longname[96]; memset(longname, 'a', 70); strcpy(longname + 70, ".example");
    snprintf(r.destination, sizeof(r.destination), "%s", longname);
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    CHECK(tcp_tr_on_job(&ctx, &r) == -1, "tcp dns: returns -1");
    int dns = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"error\":\"dns_failed\"")) dns = 1;
    CHECK(dns, "tcp dns: error=dns_failed");
    tcp_tr_shutdown(&ctx);

    memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_fail_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    snprintf(r.job_id, sizeof(r.job_id), "SOCK");
    snprintf(r.destination, sizeof(r.destination), "192.0.2.73");
    CHECK(tcp_tr_on_job(&ctx, &r) == -1, "tcp sock: returns -1");
    int sk = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, "traceroute.complete") == 0 &&
            strstr(g_tpub[i].json, "\"error\":\"no_socket\"")) sk = 1;
    CHECK(sk, "tcp sock: error=no_socket");
    tcp_tr_shutdown(&ctx);
}

/* Sequential methods (tcp, udp) wait one shared per-hop timeout of 1.5 s. */
static void test_tcp_hop_timeout(void)
{
    printf("test_tcp_hop_timeout:\n");
    ps_module_ctx_t ctx; memset(&ctx, 0, sizeof(ctx));
    ctx.create_raw_socket = t_create_raw; ctx.send_raw = t_send_raw; ctx.publish = t_publish;
    g_tpub_n = g_thandle = 0;
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "TO");
    snprintf(r.destination, sizeof(r.destination), "127.0.0.2");
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = 443;
    tcp_tr_on_job(&ctx, &r);
    struct tcp_trace_job *j = &st->jobs[0];
    uint64_t sent = 0;
    for (int k = 0; k < TCP_TR_PROBES; k++) if (j->probes[k].sent_usec > sent) sent = j->probes[k].sent_usec;
    CHECK(TCP_TR_TIMEOUT_USEC == 1500000ULL, "tcp: per-hop timeout is 1.5 s");
    tcp_tr_tick(&ctx, sent + 1400000ULL);
    CHECK(st->jobs[0].cur_hop == 1, "tcp: 1.4 s after the probes the hop is still waiting");
    tcp_tr_tick(&ctx, sent + 1600000ULL);
    CHECK(st->jobs[0].cur_hop == 2, "tcp: 1.6 s after the probes the hop times out");
    tcp_tr_shutdown(&ctx);
}

int main(void)
{
    printf("=== test_tcp_traceroute ===\n");
    test_tcp_failed_start_causes();
    test_tcp_failed_start_completes();

    test_tcp_checksum();
    test_parse_icmp_time_exceeded_with_tcp();
    test_parse_synack_response();
    test_parse_rst_response();
    test_truncated_icmp_rejected();
    test_wire_probe_checksum();
    test_learn_src_loopback();
    test_synack_validation();
    test_tcp_unreachable_ends_trace();
    test_tcp_dead_gap_stops_trace();
    test_tcp_hop_timeout();
    test_strip_link_header();
    test_iface_for_src4();
#ifdef PS_TCP_RX_VIA_PCAP
    test_pcap_receive_path();
    test_pcap_variants();
#endif

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);

    if (tests_passed != tests_run) {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    printf("All tests passed.\n");
    return 0;
}
