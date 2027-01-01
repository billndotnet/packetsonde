/*
 * test_reply_meta.c -- unit tests for the shared traceroute reply parser.
 * Packets are built by hand; no sockets, no root.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "reply_meta.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(cond, msg) do { \
    tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else      { printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } \
} while (0)

/* ---- packet builders ------------------------------------------------ */

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }

static void put_ip4(uint8_t *p, const char *s) { struct in_addr a; inet_pton(AF_INET, s, &a); memcpy(p, &a, 4); }
static void put_ip6(uint8_t *p, const char *s) { struct in6_addr a; inet_pton(AF_INET6, s, &a); memcpy(p, &a, 16); }

/* 20-byte IPv4 header. */
static uint32_t mk_ip4(uint8_t *p, uint8_t proto, uint8_t ttl, uint8_t tos, uint16_t id, int df,
                       uint16_t total_len, const char *src, const char *dst)
{
    memset(p, 0, 20);
    p[0] = 0x45; p[1] = tos; put16(p + 2, total_len); put16(p + 4, id);
    p[6] = df ? 0x40 : 0; p[8] = ttl; p[9] = proto;
    put_ip4(p + 12, src); put_ip4(p + 16, dst);
    return 20;
}

/* IPv4 ICMP error (type/code) quoting a 20-byte IP header + 8 bytes of UDP.
 * Returns the total length (56). */
static uint32_t mk_v4_err(uint8_t *p, uint8_t type, uint8_t code, uint8_t reply_ttl, uint16_t ip_id,
                          uint8_t q_ttl, uint8_t q_tos, uint16_t q_len,
                          const char *q_src, const char *q_dst)
{
    uint32_t n = mk_ip4(p, 1, reply_ttl, 0, ip_id, 0, 56, "192.0.2.9", "198.51.100.2");
    memset(p + n, 0, 8);
    p[n] = type; p[n + 1] = code;
    n += 8;
    n += mk_ip4(p + n, 17, q_ttl, q_tos, 0x1234, 0, q_len, q_src, q_dst);
    memset(p + n, 0, 8);
    put16(p + n, 33000); put16(p + n + 2, 33434); put16(p + n + 4, 32);
    return n + 8;
}

/* IPv6: synthetic header (hop limit in byte 7) + ICMPv6 error quoting a
 * 40-byte IPv6 header + 8 bytes. Returns total length (96). */
static uint32_t mk_v6_err(uint8_t *p, uint8_t type, uint8_t hop_limit, uint8_t q_hlim)
{
    memset(p, 0, 96);
    p[0] = 0x60; put16(p + 4, 56); p[6] = 58; p[7] = hop_limit;
    put_ip6(p + 8, "2001:db8::9");
    uint8_t *icmp = p + 40;
    icmp[0] = type;
    uint8_t *q = icmp + 8;
    q[0] = 0x60; put16(q + 4, 8); q[6] = 17; q[7] = q_hlim;
    put_ip6(q + 8, "2001:db8::2"); put_ip6(q + 24, "2001:db8:ffff::5");
    put16(q + 40, 33000); put16(q + 42, 33434);
    return 96;
}

/* IPv4 + TCP segment with the given flags / window / raw options. */
static uint32_t mk_v4_tcp(uint8_t *p, uint8_t flags, uint16_t window,
                          const uint8_t *opts, uint32_t opts_len)
{
    uint32_t n = mk_ip4(p, 6, 52, 0, 7, 1, (uint16_t)(40 + opts_len), "203.0.113.5", "198.51.100.2");
    uint8_t *t = p + n;
    memset(t, 0, 20);
    put16(t, 443); put16(t + 2, 0x5053); put32(t + 4, 1000); put32(t + 8, 258);
    t[12] = (uint8_t)(((20 + opts_len) / 4) << 4);
    t[13] = flags; put16(t + 14, window);
    if (opts_len) memcpy(t + 20, opts, opts_len);
    return n + 20 + opts_len;
}

/* ---- truncation harness: every test packet is also parsed at every
 * shorter length, from an exactly-sized heap block (ASan sees overreads). */

#define MAX_SAVED 32
static struct { int af; uint8_t pkt[512]; uint32_t len; } g_saved[MAX_SAVED];
static int g_saved_n;

static void save_pkt(int af, const uint8_t *p, uint32_t len)
{
    if (g_saved_n >= MAX_SAVED || len > sizeof(g_saved[0].pkt)) return;
    g_saved[g_saved_n].af = af;
    memcpy(g_saved[g_saved_n].pkt, p, len);
    g_saved[g_saved_n].len = len;
    g_saved_n++;
}

static void test_truncation(void)
{
    printf("test_truncation (%d packets)\n", g_saved_n);
    int ok = 1;
    struct ps_probe_sent sent = { 0, 1, 60, "198.51.100.2", "203.0.113.5" };
    for (int i = 0; i < g_saved_n; i++) {
        for (uint32_t n = 0; n < g_saved[i].len; n++) {
            uint8_t *blk = malloc(n ? n : 1);
            if (n) memcpy(blk, g_saved[i].pkt, n);
            struct ps_reply_meta m;
            if (ps_reply_meta_parse(g_saved[i].af, blk, n, &sent, &m) != 0) ok = 0;
            free(blk);
        }
    }
    CHECK(g_saved_n > 0 && ok, "every truncated packet parses without error");
}

/* ---- tests ---------------------------------------------------------- */

static void test_init_ttl(void)
{
    printf("test_init_ttl\n");
    CHECK(ps_rm_init_ttl(247) == 255, "247 -> 255");
    CHECK(ps_rm_init_ttl(56)  == 64,  "56 -> 64");
    CHECK(ps_rm_init_ttl(64)  == 64,  "64 -> 64");
    CHECK(ps_rm_init_ttl(120) == 128, "120 -> 128");
    CHECK(ps_rm_init_ttl(30)  == 32,  "30 -> 32");
}

static void test_v4_te_outer(void)
{
    printf("test_v4_te_outer\n");
    uint8_t p[128];
    uint32_t n = mk_v4_err(p, 11, 0, 247, 4411, 1, 0, 60, "198.51.100.2", "203.0.113.5");
    save_pkt(AF_INET, p, n);
    struct ps_reply_meta m;
    CHECK(ps_reply_meta_parse(AF_INET, p, n, NULL, &m) == 0, "returns 0");
    CHECK((m.have & (PS_RM_OUTER | PS_RM_TOS | PS_RM_QUOTE)) == (PS_RM_OUTER | PS_RM_TOS | PS_RM_QUOTE),
          "outer, tos and quote present");
    CHECK(m.reply_ttl == 247 && m.init_ttl == 255 && m.return_hops == 8, "reply ttl 247 -> init 255, 8 hops back");
    CHECK(m.ip_id == 4411 && m.df == 0, "ip id and df");
    CHECK(m.size == 56, "size is the received length");
    CHECK(m.q_ttl == 1 && m.q_bytes == 28, "quoted ttl 1, 28 bytes quoted");
    CHECK(!(m.have & (PS_RM_MPLS | PS_RM_IFACE | PS_RM_EXT | PS_RM_MTU | PS_RM_TCP)), "nothing else present");
}

static void test_v4_rewrites(void)
{
    printf("test_v4_rewrites\n");
    uint8_t p[128];
    uint32_t n = mk_v4_err(p, 11, 0, 250, 1, 1, 0x28, 60, "198.51.100.2", "10.1.1.1");
    save_pkt(AF_INET, p, n);
    struct ps_probe_sent sent = { 0, 1, 60, "198.51.100.2", "203.0.113.5" };
    struct ps_reply_meta m;
    ps_reply_meta_parse(AF_INET, p, n, &sent, &m);
    CHECK(m.tos_changed == 1, "tos rewritten");
    CHECK(m.dst_changed == 1, "destination rewritten");
    CHECK(m.src_changed == 0, "source intact");
    CHECK(m.len_changed == 0, "length intact");

    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_QUOTE) && !m.tos_changed && !m.dst_changed && !m.src_changed && !m.len_changed,
          "sent == NULL: quote present, no comparisons");

    struct ps_probe_sent unknown;
    memset(&unknown, 0, sizeof(unknown));
    ps_reply_meta_parse(AF_INET, p, n, &unknown, &m);
    CHECK(!m.tos_changed && !m.dst_changed && !m.src_changed && !m.len_changed,
          "unknown sent fields are not compared");

    struct ps_probe_sent other = { 0, 1, 64, "198.51.100.77", "10.1.1.1" };
    ps_reply_meta_parse(AF_INET, p, n, &other, &m);
    CHECK(m.src_changed == 1 && m.len_changed == 1 && m.dst_changed == 0, "source and length differences");
}

static void test_v6_te(void)
{
    printf("test_v6_te\n");
    uint8_t p[128];
    uint32_t n = mk_v6_err(p, 3, 58, 1);
    save_pkt(AF_INET6, p, n);
    struct ps_probe_sent sent = { 0, 0, 0, "", "2001:db8:ffff::5" };
    struct ps_reply_meta m;
    ps_reply_meta_parse(AF_INET6, p, n, &sent, &m);
    CHECK(m.have & PS_RM_OUTER, "outer present");
    CHECK(m.reply_ttl == 58 && m.init_ttl == 64 && m.return_hops == 6, "hop limit 58 -> init 64, 6 hops back");
    CHECK(!(m.have & PS_RM_TOS), "no tos section on IPv6");
    CHECK((m.have & PS_RM_QUOTE) && m.q_ttl == 1, "quoted hop limit");
    CHECK(m.q_bytes == 48, "48 bytes quoted");
    CHECK(m.dst_changed == 0, "destination intact");
    CHECK(m.size == 96, "size");

    p[7] = 0;   /* hop limit unknown */
    ps_reply_meta_parse(AF_INET6, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_OUTER), "hop limit 0: outer absent");
    CHECK(m.have & PS_RM_QUOTE, "quote still present");
}

static void test_frag_needed(void)
{
    printf("test_frag_needed\n");
    uint8_t p[128];
    uint32_t n = mk_v4_err(p, 3, 4, 60, 9, 3, 0, 1500, "198.51.100.2", "203.0.113.5");
    put16(p + 20 + 6, 1480);
    save_pkt(AF_INET, p, n);
    struct ps_reply_meta m;
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_MTU) && m.mtu == 1480, "next-hop mtu 1480");

    n = mk_v4_err(p, 3, 1, 60, 9, 3, 0, 60, "198.51.100.2", "203.0.113.5");
    put16(p + 20 + 6, 1480);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MTU), "no mtu for other unreachable codes");
}

static void test_tcp(void)
{
    printf("test_tcp\n");
    uint8_t p[128];
    const uint8_t opts[] = { 2, 4, 0x05, 0xb4,   4, 2,   8, 10, 0,0,0,1, 0,0,0,2,   1,   3, 3, 7 };
    uint32_t n = mk_v4_tcp(p, 0x12, 65535, opts, sizeof(opts));
    save_pkt(AF_INET, p, n);
    struct ps_reply_meta m;
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.have & PS_RM_TCP, "tcp present");
    CHECK(m.tcp_flags == 0x12 && m.tcp_window == 65535, "SYN-ACK, window");
    CHECK(m.tcp_mss == 1460 && m.tcp_wscale == 7 && m.tcp_sack == 1 && m.tcp_ts == 1, "options");
    CHECK((m.have & PS_RM_OUTER) && m.reply_ttl == 52 && m.init_ttl == 64 && m.df == 1, "outer header of a TCP reply");
    CHECK(!(m.have & PS_RM_QUOTE), "no quote in a TCP reply");

    n = mk_v4_tcp(p, 0x04, 0, NULL, 0);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_TCP) && m.tcp_flags == 0x04, "RST");
    CHECK(m.tcp_wscale == -1 && m.tcp_mss == 0 && !m.tcp_sack && !m.tcp_ts, "no options");

    const uint8_t bad[] = { 2, 0, 0x05, 0xb4 };       /* option length 0: must not loop */
    n = mk_v4_tcp(p, 0x12, 100, bad, sizeof(bad));
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_TCP) && m.tcp_mss == 0, "zero-length option stops the walk");
}

static void test_garbage(void)
{
    printf("test_garbage\n");
    struct ps_reply_meta m;
    memset(&m, 0xff, sizeof(m));
    CHECK(ps_reply_meta_parse(AF_INET, NULL, 0, NULL, &m) == 0 && m.have == 0, "NULL packet: nothing present");
    uint8_t p[64];
    memset(p, 0xff, sizeof(p));
    CHECK(ps_reply_meta_parse(AF_INET, p, sizeof(p), NULL, &m) == 0, "all-ones packet parses");
    CHECK(ps_reply_meta_parse(99, p, sizeof(p), NULL, &m) == 0 && m.have == 0, "unknown family: nothing present");
}

int main(void)
{
    test_init_ttl();
    test_v4_te_outer();
    test_v4_rewrites();
    test_v6_te();
    test_frag_needed();
    test_tcp();
    test_garbage();
    test_truncation();

    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
