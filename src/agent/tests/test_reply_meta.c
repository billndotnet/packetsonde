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
#include "trace_engine.h"   /* PS_TR_HOP_JSON_MAX */
#include "json.h"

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

#define MAX_SAVED 48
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

/* ---- ICMP extensions (RFC 4884 / 4950 / 5837) ------------------------ */

static uint16_t inet_cksum(const uint8_t *p, uint32_t len)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i + 1 < len; i += 2) sum += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (len & 1) sum += (uint32_t)(p[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

enum { CK_VALID, CK_ZERO, CK_BAD };

/* Extension structure: 4-byte header (version 2) + objects. Returns length. */
static uint32_t mk_ext(uint8_t *e, const uint8_t *objs, uint32_t objs_len, int ck)
{
    e[0] = 0x20; e[1] = 0; e[2] = 0; e[3] = 0;
    memcpy(e + 4, objs, objs_len);
    const uint32_t n = 4 + objs_len;
    if (ck != CK_ZERO) {
        uint16_t c = inet_cksum(e, n);
        if (c == 0) c = 0xffff;
        if (ck == CK_BAD) c = (uint16_t)(c + 1);
        put16(e + 2, c);
    }
    return n;
}

static uint32_t obj_mpls(uint8_t *o, const uint32_t (*lse)[4], int n)
{
    put16(o, (uint16_t)(4 + 4 * n)); o[2] = 1; o[3] = 1;
    for (int i = 0; i < n; i++)
        put32(o + 4 + 4 * i, (lse[i][0] << 12) | (lse[i][1] << 9) | (lse[i][2] << 8) | lse[i][3]);
    return (uint32_t)(4 + 4 * n);
}

/* IPv4 time-exceeded with the quote padded to `quote_bytes`, the RFC 4884
 * length field set to `len_words`, then `ext` appended. */
static uint32_t mk_v4_te_ext(uint8_t *p, uint32_t quote_bytes, uint8_t len_words,
                             const uint8_t *ext, uint32_t ext_len)
{
    uint32_t n = mk_v4_err(p, 11, 0, 247, 4411, 1, 0, 60, "198.51.100.2", "203.0.113.5");
    memset(p + n, 0, quote_bytes - 28);
    n += quote_bytes - 28;
    p[20 + 5] = len_words;
    if (ext_len) memcpy(p + n, ext, ext_len);
    return n + ext_len;
}

static uint32_t mk_v6_te_ext(uint8_t *p, const uint8_t *ext, uint32_t ext_len)
{
    uint32_t n = mk_v6_err(p, 3, 58, 1);
    memset(p + n, 0, 128 - 48);
    n += 128 - 48;
    p[40 + 4] = 16;                       /* 16 x 8 bytes of quote */
    memcpy(p + n, ext, ext_len);
    return n + ext_len;
}

static void test_mpls(void)
{
    printf("test_mpls\n");
    uint8_t p[512], o[128], e[160];
    struct ps_reply_meta m;

    const uint32_t one[1][4] = { { 24015, 0, 1, 1 } };
    uint32_t en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    uint32_t n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_MPLS) && m.n_labels == 1, "compliant: one label");
    CHECK(m.labels[0].label == 24015 && m.labels[0].tc == 0 && m.labels[0].s == 1 && m.labels[0].ttl == 1,
          "label 24015 tc 0 s 1 ttl 1");
    CHECK(m.q_bytes == 128, "quote length from the RFC 4884 field");
    CHECK((m.have & PS_RM_OUTER) && m.reply_ttl == 247 && m.q_ttl == 1, "outer and quote still parsed");

    const uint32_t two[2][4] = { { 16001, 0, 0, 253 }, { 24, 0, 1, 253 } };
    en = mk_ext(e, o, obj_mpls(o, two, 2), CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_labels == 2 && m.labels[0].label == 16001 && m.labels[0].s == 0 && m.labels[0].ttl == 253 &&
          m.labels[1].label == 24 && m.labels[1].s == 1 && m.labels[1].ttl == 253, "two-entry stack");

    uint32_t twelve[12][4];
    for (int i = 0; i < 12; i++) { twelve[i][0] = 100 + (uint32_t)i; twelve[i][1] = 0; twelve[i][2] = (i == 11); twelve[i][3] = 1; }
    en = mk_ext(e, o, obj_mpls(o, (const uint32_t (*)[4])twelve, 12), CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_labels == PS_RM_MAX_LABELS && m.labels[7].label == 107, "stack capped at 8 entries");

    /* Legacy: no length field, extension at the fixed offset 128. */
    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    n = mk_v4_te_ext(p, 128, 0, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_labels == 1 && m.labels[0].label == 24015, "legacy offset 128: label found");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_ZERO);
    n = mk_v4_te_ext(p, 128, 0, e, en);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MPLS), "legacy with zero checksum: rejected");

    n = mk_v4_te_ext(p, 228, 0, NULL, 0);                 /* 200 bytes of zero padding */
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & (PS_RM_MPLS | PS_RM_EXT | PS_RM_IFACE)), "zero padding after the quote: no extensions");
    CHECK(m.have & PS_RM_QUOTE, "zero padding: quote still parsed");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_BAD);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MPLS), "compliant with a bad checksum: rejected");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_ZERO);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_labels == 1, "compliant with a zero checksum: accepted");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    e[0] = 0x10;                                            /* version 1 */
    n = mk_v4_te_ext(p, 128, 32, e, en);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MPLS), "extension version 1: rejected");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    n = mk_v4_te_ext(p, 128, 200, e, en);                   /* length field points past the packet */
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MPLS), "length field past the end: no extension");

    en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    n = mk_v6_te_ext(p, e, en);
    save_pkt(AF_INET6, p, n);
    ps_reply_meta_parse(AF_INET6, p, n, NULL, &m);
    CHECK(m.n_labels == 1 && m.labels[0].label == 24015, "ICMPv6: label found (length in 8-byte units)");
}

static void test_iface_and_others(void)
{
    printf("test_iface_and_others\n");
    uint8_t p[512], o[200], e[220];
    struct ps_reply_meta m;

    /* Class 2: role incoming (0), ifIndex + IPv4 address + name + MTU. */
    uint32_t k = 4;
    o[2] = 2; o[3] = 0x0f;
    put32(o + k, 12); k += 4;                                   /* ifIndex */
    put16(o + k, 1); put16(o + k + 2, 0); put_ip4(o + k + 4, "10.0.0.1"); k += 8;
    memset(o + k, 0, 12); o[k] = 12; memcpy(o + k + 1, "xe-0/0/1", 8); k += 12;   /* name, padded to 4 */
    put32(o + k, 9192); k += 4;                                 /* MTU */
    put16(o, (uint16_t)k);
    const uint32_t iface_len = k;

    uint32_t en = mk_ext(e, o, iface_len, CK_VALID);
    uint32_t n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.have & PS_RM_IFACE, "interface info present");
    CHECK(m.if_role == 0 && m.if_has_index && m.if_index == 12, "role incoming, ifIndex 12");
    CHECK(strcmp(m.if_addr, "10.0.0.1") == 0, "interface address");
    CHECK(strcmp(m.if_name, "xe-0/0/1") == 0, "interface name");
    CHECK(m.if_has_mtu && m.if_mtu == 9192, "interface mtu");

    /* MPLS + interface info in one message. */
    const uint32_t one[1][4] = { { 24015, 0, 1, 1 } };
    uint8_t both[220];
    uint32_t bl = obj_mpls(both, one, 1);
    memcpy(both + bl, o, iface_len); bl += iface_len;
    en = mk_ext(e, both, bl, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_MPLS) && (m.have & PS_RM_IFACE) && m.n_labels == 1 && m.if_index == 12,
          "label stack and interface info together");

    /* Interface name with control bytes: only printable ASCII is kept. */
    uint8_t o2[32];
    o2[2] = 2; o2[3] = 0x82;                                    /* role outgoing, name only */
    memset(o2 + 4, 0, 8); o2[4] = 8; memcpy(o2 + 5, "ge\"\x01\n0", 6);
    put16(o2, 12);
    en = mk_ext(e, o2, 12, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_IFACE) && m.if_role == 2 && strcmp(m.if_name, "ge0") == 0,
          "name keeps printable, JSON-safe characters only");

    /* Unknown class is kept raw. */
    uint8_t o3[16] = { 0, 10, 9, 1,  0xde, 0xad, 0xbe, 0xef, 0x01, 0x02 };
    en = mk_ext(e, o3, 10, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK((m.have & PS_RM_EXT) && m.n_ext == 1, "unknown class kept");
    CHECK(m.ext[0].cls == 9 && m.ext[0].ctype == 1 && m.ext[0].len == 10 && m.ext[0].data_len == 6 &&
          m.ext[0].data[0] == 0xde && m.ext[0].data[5] == 0x02, "class, c-type and payload bytes");

    /* Second object with a length below 4: first kept, walk stops. */
    uint8_t o4[32];
    uint32_t l4 = obj_mpls(o4, one, 1);
    o4[l4] = 0; o4[l4 + 1] = 2; o4[l4 + 2] = 9; o4[l4 + 3] = 1; l4 += 4;
    memcpy(o4 + l4, o3, 10); l4 += 10;
    en = mk_ext(e, o4, l4, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_labels == 1 && m.n_ext == 0, "short object length: earlier objects kept, walk stops");

    /* Object length past the end of the packet. */
    uint8_t o5[16] = { 0, 200, 1, 1,  0, 0, 0x10, 0x01 };
    en = mk_ext(e, o5, 8, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(!(m.have & PS_RM_MPLS), "object longer than the packet: ignored");

    /* More unknown objects than fit. */
    uint8_t many[80]; uint32_t ml = 0;
    for (int i = 0; i < 6; i++) { many[ml] = 0; many[ml + 1] = 8; many[ml + 2] = (uint8_t)(20 + i); many[ml + 3] = 0;
                                  memset(many + ml + 4, i, 4); ml += 8; }
    en = mk_ext(e, many, ml, CK_VALID);
    n = mk_v4_te_ext(p, 128, 32, e, en);
    save_pkt(AF_INET, p, n);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(m.n_ext == PS_RM_MAX_EXT && m.ext[3].cls == 23, "unknown objects capped at 4");
}

/* ---- hop JSON --------------------------------------------------------- */

static int meta_json(const struct ps_reply_meta *m, char *buf, size_t cap)
{
    struct ps_json j;
    ps_json_init(&j, buf, cap);
    ps_json_object_begin(&j);
    ps_json_key_int(&j, "hop_number", 3);
    ps_reply_meta_json(&j, m);
    ps_json_object_end(&j);
    return ps_json_finish(&j);
}

static void test_json(void)
{
    printf("test_json\n");
    char buf[PS_TR_HOP_JSON_MAX];
    struct ps_reply_meta m;

    memset(&m, 0, sizeof(m));
    CHECK(meta_json(&m, buf, sizeof(buf)) > 0 && strcmp(buf, "{\"hop_number\":3}") == 0,
          "no metadata: nothing appended");

    uint8_t p[512], o[128], e[160];
    const uint32_t one[1][4] = { { 24015, 0, 1, 1 } };
    uint32_t en = mk_ext(e, o, obj_mpls(o, one, 1), CK_VALID);
    uint32_t n = mk_v4_te_ext(p, 128, 32, e, en);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    CHECK(meta_json(&m, buf, sizeof(buf)) > 0, "mpls hop serialises");
    CHECK(strstr(buf, "\"reply\":{\"ttl\":247,\"init_ttl\":255,\"return_hops\":8,\"size\":168,\"tos\":0,\"ip_id\":4411,\"df\":false}") != NULL,
          "reply object");
    CHECK(strstr(buf, "\"quote\":{\"ttl\":1,\"bytes\":128,\"tos_changed\":false,\"dst_changed\":false,\"src_changed\":false,\"len_changed\":false}") != NULL,
          "quote object");
    CHECK(strstr(buf, "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":true,\"ttl\":1}]") != NULL, "mpls array");
    CHECK(strstr(buf, "\"iface\"") == NULL && strstr(buf, "\"ext\"") == NULL &&
          strstr(buf, "\"tcp\"") == NULL && strstr(buf, "\"mtu\"") == NULL, "absent sections are not emitted");

    const uint8_t opts[] = { 2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 1, 1 };   /* padded to 12 bytes */
    n = mk_v4_tcp(p, 0x12, 65535, opts, sizeof(opts));
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    meta_json(&m, buf, sizeof(buf));
    CHECK(strstr(buf, "\"tcp\":{\"flags\":\"SA\",\"window\":65535,\"mss\":1460,\"wscale\":7,\"sack\":true,\"ts\":false}") != NULL,
          "tcp object");
    n = mk_v4_tcp(p, 0x14, 0, NULL, 0);
    ps_reply_meta_parse(AF_INET, p, n, NULL, &m);
    meta_json(&m, buf, sizeof(buf));
    CHECK(strstr(buf, "\"tcp\":{\"flags\":\"RA\",\"window\":0,\"sack\":false,\"ts\":false}") != NULL,
          "tcp RST: no mss / wscale keys");

    /* Everything at once, at its largest, behind a 600-byte prefix. */
    memset(&m, 0, sizeof(m));
    m.have = PS_RM_OUTER | PS_RM_TOS | PS_RM_QUOTE | PS_RM_MPLS | PS_RM_IFACE | PS_RM_EXT | PS_RM_MTU | PS_RM_TCP;
    m.reply_ttl = 255; m.init_ttl = 255; m.return_hops = 255; m.size = 65535; m.tos = 255; m.ip_id = 65535; m.df = 1;
    m.q_ttl = 255; m.q_bytes = 65535; m.tos_changed = m.dst_changed = m.src_changed = m.len_changed = 1;
    m.n_labels = PS_RM_MAX_LABELS;
    for (int i = 0; i < PS_RM_MAX_LABELS; i++) { m.labels[i].label = 1048575; m.labels[i].tc = 7; m.labels[i].s = 1; m.labels[i].ttl = 255; }
    m.if_role = 3; m.if_has_index = 1; m.if_index = 4294967295u; m.if_has_mtu = 1; m.if_mtu = 4294967295u;
    snprintf(m.if_addr, sizeof(m.if_addr), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    memset(m.if_name, 'n', 63); m.if_name[63] = '\0';
    m.n_ext = PS_RM_MAX_EXT;
    for (int i = 0; i < PS_RM_MAX_EXT; i++) { m.ext[i].cls = 255; m.ext[i].ctype = 255; m.ext[i].len = 65535;
                                               m.ext[i].data_len = PS_RM_EXT_BYTES; memset(m.ext[i].data, 0xff, PS_RM_EXT_BYTES); }
    m.mtu = 65535; m.tcp_flags = 0xff; m.tcp_window = 65535; m.tcp_mss = 65535; m.tcp_wscale = 14; m.tcp_sack = m.tcp_ts = 1;
    struct ps_json j;
    char prefix[601]; memset(prefix, 'x', 600); prefix[600] = '\0';
    ps_json_init(&j, buf, sizeof(buf));
    ps_json_object_begin(&j);
    ps_json_key_string(&j, "prefix", prefix);
    ps_reply_meta_json(&j, &m);
    ps_json_object_end(&j);
    int len = ps_json_finish(&j);
    CHECK(len > 0 && len < PS_TR_HOP_JSON_MAX, "largest metadata fits the hop buffer");
    CHECK(strstr(buf, "\"iface\":{\"role\":\"next_hop\",\"ifindex\":4294967295,") != NULL, "iface object");
    CHECK(strstr(buf, "\"ext\":[{\"class\":255,\"ctype\":255,\"hex\":\"ffffffff") != NULL, "ext array with hex payload");
    CHECK(strstr(buf, "\"mtu\":65535") != NULL, "mtu key");
}

static void test_code_names(void)
{
    printf("test_code_names\n");
    const char *n = ps_rm_icmp_code_name(AF_INET, 3, 13);
    CHECK(n && strcmp(n, "admin_prohibited") == 0, "v4 3/13 admin_prohibited");
    n = ps_rm_icmp_code_name(AF_INET, 3, 3);
    CHECK(n && strcmp(n, "port_unreachable") == 0, "v4 3/3 port_unreachable");
    n = ps_rm_icmp_code_name(AF_INET6, 1, 4);
    CHECK(n && strcmp(n, "port_unreachable") == 0, "v6 1/4 port_unreachable");
    n = ps_rm_icmp_code_name(AF_INET6, 1, 1);
    CHECK(n && strcmp(n, "admin_prohibited") == 0, "v6 1/1 admin_prohibited");
    CHECK(ps_rm_icmp_code_name(AF_INET, 11, 0) == NULL, "time exceeded has no code name");
    CHECK(ps_rm_icmp_code_name(AF_INET, 3, 99) == NULL, "unknown code has no name");
    CHECK(ps_rm_icmp_code_name(AF_INET, -1, -1) == NULL, "non-ICMP reply has no name");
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
    test_mpls();
    test_iface_and_others();
    test_json();
    test_code_names();
    test_garbage();
    test_truncation();

    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
