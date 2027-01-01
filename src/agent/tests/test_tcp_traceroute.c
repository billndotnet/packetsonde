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
#include "../src/modules/tcp_traceroute.c"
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
    const uint16_t SRC_PORT = TCP_TR_SRC_PORT_LO;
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
    const uint16_t SRC_PORT = (uint16_t)(TCP_TR_SRC_PORT_LO + JOB_IDX);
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
    const uint16_t OUR_PORT = (uint16_t)(TCP_TR_SRC_PORT_LO + JOB_IDX);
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
    const uint16_t OUR_PORT = (uint16_t)(TCP_TR_SRC_PORT_LO + JOB_IDX);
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
static struct { char ch[64]; char json[PS_TR_HOP_JSON_MAX]; } g_tpub[TFAKE_MAX];
static int g_tpub_n, g_thandle;
static uint8_t g_last_pkt[64];
static int t_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t p) { (void)c; (void)af; (void)p; return g_thandle++; }
#define TSENT_MAX 512
static struct { uint8_t ttl; uint16_t sport; uint32_t seq; } g_tsent[TSENT_MAX];
static int g_tsent_n;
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

static int t_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                      const uint8_t *pkt, uint32_t len)
{
    if (record_ping(h, ttl, d, pkt, len)) return 0;
    (void)c; (void)h; (void)d;
    if (len <= sizeof(g_last_pkt)) memcpy(g_last_pkt, pkt, len);
    if (len >= 40 && g_tsent_n < TSENT_MAX) {
        uint16_t sp; uint32_t sq;
        memcpy(&sp, pkt + 20, 2); memcpy(&sq, pkt + 24, 4);
        g_tsent[g_tsent_n].ttl = ttl;
        g_tsent[g_tsent_n].sport = ntohs(sp);
        g_tsent[g_tsent_n].seq = ntohl(sq);
        g_tsent_n++;
    }
    return 0;
}
/* Source port of the SYN last sent with this sequence number ((attempt << 8) | TTL). */
static uint16_t tport_seq(uint32_t seq)
{
    for (int i = g_tsent_n - 1; i >= 0; i--) if (g_tsent[i].seq == seq) return g_tsent[i].sport;
    return 0;
}
/* Source port of the first attempt for a TTL. */
static uint16_t tport(int ttl) { return tport_seq((uint32_t)ttl); }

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
    uint16_t port = tport(1);

    uint8_t pkt[64];
    /* RST|ACK from a third party to our port: ignored. */
    uint32_t n = mk_tcp_reply(pkt, "198.51.100.9", port, TCP_FLAG_RST | TCP_FLAG_ACK, 2);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(j->active && !j->tr.reached, "synack: RST from non-destination ignored");
    /* SYN-ACK from destination with wrong ack: ignored. */
    n = mk_tcp_reply(pkt, "127.0.0.1", port, TCP_FLAG_SYN | TCP_FLAG_ACK, 77);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(j->active && !j->tr.reached, "synack: wrong ack ignored");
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
    uint16_t port = tport(1);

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

/* ------------------------------------------------------------------ */
/* Engine port (review Goal 2 item 9) and stable flows (item 10)        */
/* ------------------------------------------------------------------ */

static uint64_t g_tnow;
static uint64_t t_clock(void) { return g_tnow; }
static void tctx_init(ps_module_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->create_raw_socket = t_create_raw; ctx->send_raw = t_send_raw; ctx->publish = t_publish;
    g_tpub_n = g_thandle = g_tsent_n = 0;
    g_ping_n = 0;
    ps_tr_ping_reset();
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    g_tnow = ps_platform_now_usec();
    ps_tr_set_clock(t_clock);
    ps_tr_pace_reset();
}
static void tadvance(ps_module_ctx_t *c, uint64_t ms)
{
    for (uint64_t t = 0; t < ms; t += 10) { g_tnow += 10000; tcp_tr_tick(c, g_tnow); }
}
static int tcount(const char *ch, const char *needle)
{
    int n = 0;
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, ch) == 0 && (!needle || strstr(g_tpub[i].json, needle))) n++;
    return n;
}
static int tsent_for_ttl(int ttl)
{
    int n = 0;
    for (int i = 0; i < g_tsent_n; i++) if (g_tsent[i].ttl == ttl) n++;
    return n;
}
static struct ps_job tjobreq(const char *id, const char *dst, int port)
{
    struct ps_job r; memset(&r, 0, sizeof(r));
    snprintf(r.job_id, sizeof(r.job_id), "%s", id);
    snprintf(r.destination, sizeof(r.destination), "%s", dst);
    snprintf(r.method, sizeof(r.method), "tcp");
    r.max_hops = 30; r.af = 4; r.tcp_port = port;
    return r;
}
static struct tcp_trace_job *tjob(struct tcp_tr_state *st, const char *id)
{
    for (int i = 0; i < TCP_TR_MAX_JOBS; i++)
        if (st->jobs[i].active && strcmp(st->jobs[i].job_id, id) == 0) return &st->jobs[i];
    return NULL;
}
/* ICMP error from `router` quoting our SYN (src port, seq) to `target`. */
static uint32_t mk_icmp_quote(uint8_t *pkt, const char *router, const char *target,
                              uint8_t type, uint8_t code, uint16_t sport, uint32_t seq)
{
    memset(pkt, 0, 56);
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a; inet_pton(AF_INET, router, &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = type; pkt[21] = code;
    pkt[28] = 0x45; pkt[37] = IPPROTO_TCP;
    inet_pton(AF_INET, target, &a); memcpy(pkt + 44, &a, 4);
    uint16_t sp = htons(sport), dp = htons(443); uint32_t sq = htonl(seq);
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2); memcpy(pkt + 52, &sq, 4);
    return 56;
}

/* TTLs 4 at a time, one SYN each; silent TTLs retried with the attempt in
 * the sequence number; a late reply becomes a correction. */
static void test_tcp_windowed_retry_late(void)
{
    printf("test_tcp_windowed_retry_late:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r = tjobreq("W", "192.0.2.40", 443);
    CHECK(tcp_tr_on_job(&ctx, &r) == 0, "tcp window: job starts");
    tadvance(&ctx, 100);
    struct tcp_trace_job *j = tjob(st, "W");
    int ok = g_tsent_n == 4;
    for (int k = 0; k < g_tsent_n; k++)
        if (g_tsent[k].seq != g_tsent[k].ttl || g_tsent[k].sport < TCP_TR_SRC_PORT_LO ||
            g_tsent[k].sport > TCP_TR_SRC_PORT_HI) ok = 0;
    CHECK(ok && j, "tcp window: one SYN per TTL 1-4, seq = TTL, source port in the module's range");

    uint8_t pkt[64];
    for (int t = 1; t <= 4; t++) {
        if (t == 3) continue;
        uint32_t n = mk_icmp_quote(pkt, "10.4.0.1", "192.0.2.40", ICMP_TYPE_TIME_EXCEEDED, 0, tport(t), (uint32_t)t);
        tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    }
    tadvance(&ctx, 500);
    uint32_t last3 = 0;
    for (int k = 0; k < g_tsent_n; k++) if (g_tsent[k].ttl == 3) last3 = g_tsent[k].seq;
    CHECK(tsent_for_ttl(3) == 2 && last3 == ((1u << 8) | 3u),
          "tcp retry: silent TTL 3 re-sent with attempt 1 in the sequence number");
    CHECK(tsent_for_ttl(1) == 1, "tcp retry: answered TTL not re-sent");
    tadvance(&ctx, 2500);
    CHECK(tcount("traceroute.hop", "\"hop_number\":4") == 1 &&
          tcount("traceroute.hop", "\"hop_number\":3,\"address\":\"\"") == 1,
          "tcp retry: hops up to 4 published, TTL 3 silent");
    uint32_t n = mk_icmp_quote(pkt, "10.4.0.3", "192.0.2.40", ICMP_TYPE_TIME_EXCEEDED, 0, tport(3), 3);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    CHECK(tcount("traceroute.hop", "\"hop_number\":3,\"address\":\"10.4.0.3\"") == 1 &&
          tcount("traceroute.hop", "\"correction\":true") == 1, "tcp late: correction published");

    tcp_tr_shutdown(&ctx);
}

/* A SYN-ACK acknowledging the SYN for TTL 6 means the destination is at 6;
 * the trace completes once TTL 5 in front of it has answered. */
static void test_tcp_synack_completes(void)
{
    printf("test_tcp_synack_completes:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r = tjobreq("R", "192.0.2.42", 443);
    tcp_tr_on_job(&ctx, &r);
    tadvance(&ctx, 100);
    struct tcp_trace_job *j = tjob(st, "R");
    uint8_t pkt[64];
    uint32_t n;
    for (int t = 1; t <= 4; t++) {
        n = mk_icmp_quote(pkt, "10.4.2.1", "192.0.2.42", ICMP_TYPE_TIME_EXCEEDED, 0, tport(t), (uint32_t)t);
        tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    }
    tadvance(&ctx, 150);                                  /* TTLs 5-8 out */
    uint32_t m = mk_tcp_reply(pkt, "192.0.2.42", tport(6), TCP_FLAG_SYN | TCP_FLAG_ACK, 6u + 1u);
    tcp_tr_on_response(&ctx, pkt, m, 0, st->tcp_sock4);
    CHECK(tcount("traceroute.complete", NULL) == 0, "tcp reach: waits for TTL 5 in front of the destination");
    n = mk_icmp_quote(pkt, "10.4.2.5", "192.0.2.42", ICMP_TYPE_TIME_EXCEEDED, 0, tport(5), 5);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    CHECK(tcount("traceroute.complete", "\"reached_destination\":true") == 1 &&
          tcount("traceroute.complete", "\"hop_count\":6") == 1, "tcp reach: SYN-ACK for TTL 6 completes at 6");
    CHECK(tcount("traceroute.hop", NULL) == 6, "tcp reach: nothing published past the destination");
    tcp_tr_shutdown(&ctx);
}

/* ------------------------------------------------------------------ */
/* Destination replies from a capture (macOS / BSD)                     */
/* ------------------------------------------------------------------ */

static int  g_pcap_opens;
static char g_pcap_iface[32], g_pcap_filter[256];
static int t_open_pcap(ps_module_ctx_t *c, const char *iface, const char *bpf, uint32_t snaplen)
{
    (void)c; (void)snaplen;
    g_pcap_opens++;
    snprintf(g_pcap_iface, sizeof(g_pcap_iface), "%s", iface);
    snprintf(g_pcap_filter, sizeof(g_pcap_filter), "%s", bpf);
    return 70 + g_pcap_opens;
}

/* BSD kernels (macOS) never hand inbound TCP segments to a raw socket, so
 * there the SYN-ACK / RST of the destination is read from a capture limited
 * to our source-port range. */
static void test_tcp_reply_from_capture(void)
{
    printf("test_tcp_reply_from_capture:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    ctx.open_pcap = t_open_pcap;
    g_pcap_opens = 0;
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;

    int h = tcp_tr_capture_for(&ctx, st, "test0");
    CHECK(h == 71 && g_pcap_opens == 1 && strcmp(g_pcap_iface, "test0") == 0, "capture: opened on the interface");
    CHECK(strstr(g_pcap_filter, "tcp") && strstr(g_pcap_filter, "24576-28671"),
          "capture: filter limited to TCP to our source-port range");
    CHECK(tcp_tr_capture_for(&ctx, st, "test0") == 71 && g_pcap_opens == 1, "capture: one handle per interface, reused");
    CHECK(tcp_tr_capture_for(&ctx, st, "") < 0 && g_pcap_opens == 1, "capture: no interface, no capture");

    struct ps_job r = tjobreq("C", "192.0.2.43", 443);
    tcp_tr_on_job(&ctx, &r);
    tadvance(&ctx, 100);
    struct tcp_trace_job *j = tjob(st, "C");
    uint8_t pkt[64], frame[96];
    uint32_t n;
    for (int t = 1; t <= 4; t++) {
        n = mk_icmp_quote(pkt, "10.4.3.1", "192.0.2.43", ICMP_TYPE_TIME_EXCEEDED, 0, tport(t), (uint32_t)t);
        tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    }
    tadvance(&ctx, 150);

    /* Ethernet frame carrying the SYN-ACK that acknowledges the SYN of TTL 5. */
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08; frame[13] = 0x00;
    n = mk_tcp_reply(frame + 14, "192.0.2.43", tport(5), TCP_FLAG_SYN | TCP_FLAG_ACK, 5u + 1u);
    tcp_tr_on_packet(&ctx, frame, 14 + n, 0, 99);
    CHECK(tcount("traceroute.complete", NULL) == 0, "capture: frames from someone else's capture ignored");
    tcp_tr_on_packet(&ctx, frame, 14 + n, 0, h);
    CHECK(tcount("traceroute.complete", "\"reached_destination\":true") == 1 &&
          tcount("traceroute.complete", "\"hop_count\":5") == 1, "capture: SYN-ACK from the capture completes the trace");
    CHECK(tcount("traceroute.hop", "\"hop_number\":5,\"address\":\"192.0.2.43\"") == 1 &&
          tcount("traceroute.hop", "\"reply_kind\":\"tcp_reply\"") == 1, "capture: destination hop published");
    tcp_tr_shutdown(&ctx);

    /* Loopback captures (DLT_NULL: 4-byte family header) work too; a
     * truncated or non-IPv4 frame is ignored. */
    tctx_init(&ctx); ctx.open_pcap = t_open_pcap; g_pcap_opens = 0;
    tcp_tr_init(&ctx); st = ctx.userdata;
    h = tcp_tr_capture_for(&ctx, st, "lo0");
    struct ps_job r2 = tjobreq("C2", "192.0.2.44", 443);
    tcp_tr_on_job(&ctx, &r2);
    tadvance(&ctx, 100);
    j = tjob(st, "C2");
    memset(frame, 0, sizeof(frame));
    uint32_t fam = AF_INET; memcpy(frame, &fam, 4);
    n = mk_tcp_reply(frame + 4, "192.0.2.44", tport(1), TCP_FLAG_RST | TCP_FLAG_ACK, 1u + 1u);
    tcp_tr_on_packet(&ctx, frame, 10, 0, h);
    uint8_t junk[40]; memset(junk, 0xff, sizeof(junk));
    tcp_tr_on_packet(&ctx, junk, sizeof(junk), 0, h);
    CHECK(tcount("traceroute.complete", NULL) == 0, "capture: truncated / foreign frames ignored");
    tcp_tr_on_packet(&ctx, frame, 4 + n, 0, h);
    CHECK(tcount("traceroute.complete", "\"hop_count\":1") == 1, "capture: RST in a loopback frame completes at TTL 1");
    tcp_tr_shutdown(&ctx);
}

/* A firewalled tail stops on the dead gap. */
static void test_tcp_dead_gap(void)
{
    printf("test_tcp_dead_gap:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r = tjobreq("G", "192.0.2.41", 443);
    tcp_tr_on_job(&ctx, &r);
    struct tcp_trace_job *j = tjob(st, "G");
    uint8_t pkt[64];
    uint32_t n = mk_icmp_quote(pkt, "10.4.1.1", "192.0.2.41", ICMP_TYPE_TIME_EXCEEDED, 0, tport(1), 1);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    tadvance(&ctx, 20000);
    CHECK(tcount("traceroute.complete", "\"reason\":\"dead_gap\"") == 1 &&
          tcount("traceroute.complete", "\"hop_count\":13") == 1, "tcp deadgap: stops after 12 silent hops");
    CHECK(tsent_for_ttl(20) == 0, "tcp deadgap: did not walk on to max_hops");
    tcp_tr_shutdown(&ctx);
}

/* Every SYN is its own flow: a stateful NAT or firewall treats one 4-tuple
 * as one connection and drops a trace's later SYNs (or their replies) when
 * they share it. The port names the probe; the sequence number must agree. */
static void test_tcp_port_per_probe(void)
{
    printf("test_tcp_port_per_probe:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job a = tjobreq("A", "192.0.2.42", 443);
    tcp_tr_on_job(&ctx, &a);
    tadvance(&ctx, 100);
    struct ps_job b = tjobreq("B", "192.0.2.42", 443);      /* same target, at the same time */
    tcp_tr_on_job(&ctx, &b);
    tadvance(&ctx, 1300);                                    /* retries of the silent TTLs too */
    int distinct = g_tsent_n >= 12, in_range = 1;
    for (int i = 0; i < g_tsent_n; i++) {
        if (g_tsent[i].sport < TCP_TR_SRC_PORT_LO || g_tsent[i].sport > TCP_TR_SRC_PORT_HI) in_range = 0;
        for (int k = 0; k < i; k++) if (g_tsent[k].sport == g_tsent[i].sport) distinct = 0;
    }
    CHECK(distinct, "tcp ports: no two SYNs share a source port (TTLs, retries, traces)");
    CHECK(in_range, "tcp ports: all in the module's range");

    /* First SYN of trace A (TTL 1) and first of trace B. */
    uint16_t pa = g_tsent[0].sport, pb = 0;
    for (int i = 4; i < g_tsent_n && !pb; i++) if (g_tsent[i].seq == 1) pb = g_tsent[i].sport;
    uint8_t pkt[64];
    uint32_t n = mk_icmp_quote(pkt, "10.9.0.1", "192.0.2.42", ICMP_TYPE_TIME_EXCEEDED, 0, pa, 2);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    CHECK(tcount("traceroute.hop", "10.9.0.1") == 0, "tcp ports: a quote whose sequence disagrees with the port is ignored");
    n = mk_icmp_quote(pkt, "10.9.0.1", "192.0.2.42", ICMP_TYPE_TIME_EXCEEDED, 0, pa, 1);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    CHECK(tcount("traceroute.hop", "\"job_id\":\"A\"") == 1 && tcount("traceroute.hop", "\"job_id\":\"B\"") == 0,
          "tcp ports: the port credits the reply to its own trace");
    n = mk_tcp_reply(pkt, "192.0.2.42", pb, TCP_FLAG_SYN | TCP_FLAG_ACK, 1u + 1u);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    CHECK(tcount("traceroute.complete", "\"job_id\":\"B\"") == 1 && tcount("traceroute.complete", "\"job_id\":\"A\"") == 0,
          "tcp ports: a SYN-ACK completes the trace that owns the port, not its twin");

    /* The rotation walks the whole range before a port comes back. */
    uint16_t first = tcp_tr_port_take(st, tjob(st, "A"), 9, 0);
    int reused = 0;
    for (int i = 1; i < TCP_TR_SRC_PORT_SPAN; i++)
        if (tcp_tr_port_take(st, tjob(st, "A"), 9, 0) == first) reused = 1;
    CHECK(!reused && tcp_tr_port_take(st, tjob(st, "A"), 9, 0) == first,
          "tcp ports: a port is reused only after every other port");

    /* A port whose trace is gone answers to nobody. */
    int ttl = 0, att = 0;
    st->ports[0].serial = 0x7fffffff;
    CHECK(tcp_tr_port_owner(st, TCP_TR_SRC_PORT_LO, &ttl, &att) == NULL &&
          tcp_tr_port_owner(st, (uint16_t)(TCP_TR_SRC_PORT_HI + 1), &ttl, &att) == NULL,
          "tcp ports: stale and foreign ports have no owner");
    tcp_tr_shutdown(&ctx);
}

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

static const char *tpub_find(const char *ch, const char *needle)
{
    for (int i = 0; i < g_tpub_n; i++)
        if (strcmp(g_tpub[i].ch, ch) == 0 && strstr(g_tpub[i].json, needle)) return g_tpub[i].json;
    return NULL;
}

/* A TCP trace hop carries the ICMP error's metadata; the destination hop
 * carries the SYN-ACK's TCP fields; a rewritten source in the quote shows. */
static void test_tcp_hop_metadata(void)
{
    printf("test_tcp_hop_metadata:\n");
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r = tjobreq("TM", "192.0.2.91", 443);
    tcp_tr_on_job(&ctx, &r);
    tadvance(&ctx, 100);
    struct tcp_trace_job *j = tjob(st, "TM");
    inet_pton(AF_INET, "198.51.100.2", &j->src4);          /* our source toward the target */
    uint8_t pkt[256];
    struct in_addr a;

    /* TTL 1: labelled hop; the quote still carries our source. */
    uint32_t n = mk_icmp_quote(pkt, "10.9.1.1", "192.0.2.91", ICMP_TYPE_TIME_EXCEEDED, 0, tport(1), 1);
    inet_pton(AF_INET, "198.51.100.2", &a); memcpy(pkt + 40, &a, 4);
    n = add_mpls_ext(pkt, 247, 1);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    const char *f = tpub_find("traceroute.hop", "\"hop_number\":1");
    CHECK(f && strstr(f, "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":true,\"ttl\":1}]") != NULL, "tcp meta: mpls label");
    CHECK(f && strstr(f, "\"reply\":{\"ttl\":247,\"init_ttl\":255,\"return_hops\":8,") != NULL, "tcp meta: reply object");
    CHECK(f && strstr(f, "\"src_changed\":false") != NULL, "tcp meta: source intact at hop 1");

    /* TTL 2: behind a NAT, the quote shows a different source. */
    n = mk_icmp_quote(pkt, "10.9.1.2", "192.0.2.91", ICMP_TYPE_TIME_EXCEEDED, 0, tport(2), 2);
    inet_pton(AF_INET, "100.64.7.7", &a); memcpy(pkt + 40, &a, 4);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    f = tpub_find("traceroute.hop", "\"hop_number\":2");
    CHECK(f && strstr(f, "\"src_changed\":true") != NULL, "tcp meta: rewritten source reported");

    /* TTL 3: the destination's SYN-ACK with MSS 1460, window scale 7, SACK. */
    memset(pkt, 0, sizeof(pkt));
    uint32_t m = mk_tcp_reply(pkt, "192.0.2.91", tport(3), TCP_FLAG_SYN | TCP_FLAG_ACK, 3u + 1u);
    pkt[8] = 52;
    pkt[32] = 0x80;                                           /* data offset 8 words: 12 bytes of options */
    pkt[34] = 0xff; pkt[35] = 0xff;                           /* window */
    const uint8_t opts[12] = { 2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 1, 1 };
    memcpy(pkt + 40, opts, sizeof(opts));
    m += sizeof(opts);
    tcp_tr_on_response(&ctx, pkt, m, 0, st->tcp_sock4);
    f = tpub_find("traceroute.hop", "\"hop_number\":3");
    CHECK(f && strstr(f, "\"reply_kind\":\"tcp_reply\",\"reply\":{\"ttl\":52,\"init_ttl\":64,\"return_hops\":12,") != NULL,
          "tcp meta: destination hop reply ttl");
    CHECK(f && strstr(f, "\"tcp\":{\"flags\":\"SA\",\"window\":65535,\"mss\":1460,\"wscale\":7,\"sack\":true,\"ts\":false}") != NULL,
          "tcp meta: SYN-ACK fields on the destination hop");
    CHECK(f && strstr(f, "\"quote\"") == NULL, "tcp meta: no quote on a TCP reply");
    tcp_tr_shutdown(&ctx);
}

static int count_chan(const char *channel)
{ int n = 0; for (int i = 0; i < g_tpub_n; i++) if (strcmp(g_tpub[i].ch, channel) == 0) n++; return n; }
static int chan_index(const char *channel)
{ for (int i = 0; i < g_tpub_n; i++) if (strcmp(g_tpub[i].ch, channel) == 0) return i; return -1; }

static void tcp_ping_trace(int hop_ping)
{
    ps_module_ctx_t ctx; tctx_init(&ctx);
    tcp_tr_init(&ctx);
    struct tcp_tr_state *st = ctx.userdata;
    struct ps_job r = tjobreq("TP", "192.0.2.96", 443);
    r.hop_ping = hop_ping;
    tcp_tr_on_job(&ctx, &r);
    tadvance(&ctx, 300);
    uint8_t pkt[256];
    uint32_t n = mk_icmp_quote(pkt, "10.9.6.1", "192.0.2.96", ICMP_TYPE_TIME_EXCEEDED, 0, tport(1), 1);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    n = mk_icmp_quote(pkt, "10.9.6.2", "192.0.2.96", ICMP_TYPE_TIME_EXCEEDED, 0, tport(2), 2);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
    tadvance(&ctx, 60);
    if (hop_ping) {
        CHECK(g_ping_n == 2 && strcmp(g_ping[0].dst, "10.9.6.1") == 0 && strcmp(g_ping[1].dst, "10.9.6.2") == 0,
              "tcp ping: one echo request to each responding hop");
        CHECK(g_ping[0].handle == st->icmp_sock4 && g_ping[0].ttl == 64, "tcp ping: on the ICMP socket, TTL 64");
    } else {
        CHECK(g_ping_n == 0, "tcp hop_ping off: no echo requests");
    }
    memset(pkt, 0, sizeof(pkt));
    n = mk_tcp_reply(pkt, "192.0.2.96", tport(3), TCP_FLAG_SYN | TCP_FLAG_ACK, 3u + 1u);
    tcp_tr_on_response(&ctx, pkt, n, 0, st->tcp_sock4);
    tadvance(&ctx, 20);
    CHECK(count_chan("traceroute.complete") == 1, "tcp ping: trace completed");
    if (hop_ping) {
        CHECK(count_chan("traceroute.analysis") == 0, "tcp analysis: not before the pings settle");
        const int hops = count_chan("traceroute.hop");
        n = mk_ping_reply(pkt, "10.9.6.1", 250); tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
        n = mk_ping_reply(pkt, "10.9.6.2", 249); tcp_tr_on_response(&ctx, pkt, n, 0, st->icmp_sock4);
        tadvance(&ctx, 20);
        CHECK(count_chan("traceroute.hop") == hops, "tcp ping: replies produce no hop frames");
    }
    CHECK(count_chan("traceroute.analysis") == 1 && chan_index("traceroute.complete") < chan_index("traceroute.analysis"),
          "tcp analysis: one frame, after traceroute.complete");
    const char *f = tpub_find("traceroute.analysis", "\"job_id\":\"TP\"");
    if (hop_ping)
        CHECK(f && strstr(f, "{\"address\":\"10.9.6.1\",\"hop_numbers\":[1],\"replied\":true,\"ttl\":250,") &&
              strstr(f, "{\"address\":\"10.9.6.2\",\"hop_numbers\":[2],\"replied\":true,\"ttl\":249,"), "tcp analysis: ping results");
    else
        CHECK(f && strstr(f, "\"pings\":[]") != NULL, "tcp hop_ping off: pings is empty");
    tadvance(&ctx, 4000);
    CHECK(count_chan("traceroute.analysis") == 1, "tcp analysis: exactly one");
    tcp_tr_shutdown(&ctx);
}
static void test_tcp_hop_pings(void)
{
    printf("test_tcp_hop_pings:\n");
    tcp_ping_trace(1);
    tcp_ping_trace(0);
}

int main(void)
{
    printf("=== test_tcp_traceroute ===\n");

    test_tcp_checksum();
    test_parse_icmp_time_exceeded_with_tcp();
    test_parse_synack_response();
    test_parse_rst_response();
    test_truncated_icmp_rejected();
    test_wire_probe_checksum();
    test_learn_src_loopback();
    test_synack_validation();
    test_tcp_unreachable_ends_trace();
    test_tcp_windowed_retry_late();
    test_tcp_synack_completes();
    test_tcp_reply_from_capture();
    test_tcp_dead_gap();
    test_tcp_port_per_probe();
    test_tcp_hop_metadata();
    test_tcp_hop_pings();

    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);

    if (tests_passed != tests_run) {
        printf("SOME TESTS FAILED\n");
        return 1;
    }

    printf("All tests passed.\n");
    return 0;
}
