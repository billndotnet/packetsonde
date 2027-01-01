/*
 * reply_meta.c -- shared traceroute reply parser. See reply_meta.h.
 *
 * Every read goes through a (pointer, remaining length) pair; nothing is
 * read before its length is checked.
 */

#include "reply_meta.h"

#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define IPPROTO_ICMP_V  1
#define IPPROTO_TCP_V   6
#define IPPROTO_ICMP6_V 58

#define ICMP4_UNREACH        3
#define ICMP4_TIME_EXCEEDED  11
#define ICMP4_CODE_FRAG      4
#define ICMP6_UNREACH        1
#define ICMP6_TIME_EXCEEDED  3

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

uint8_t ps_rm_init_ttl(uint8_t ttl)
{
    if (ttl <= 32)  return 32;
    if (ttl <= 64)  return 64;
    if (ttl <= 128) return 128;
    return 255;
}

static void set_outer(struct ps_reply_meta *m, uint8_t ttl, uint32_t len)
{
    m->reply_ttl   = ttl;
    m->init_ttl    = ps_rm_init_ttl(ttl);
    m->return_hops = (uint8_t)(m->init_ttl - ttl);
    m->size        = len > 0xffff ? 0xffff : (uint16_t)len;
    m->have       |= PS_RM_OUTER;
}

static int addr_differs(int af, const uint8_t *raw, const char *sent)
{
    char buf[64];
    if (!sent || !sent[0]) return 0;
    if (!inet_ntop(af, raw, buf, sizeof(buf))) return 0;
    /* Compare in binary so two spellings of one IPv6 address are equal. */
    uint8_t want[16];
    if (inet_pton(af, sent, want) != 1) return 0;
    return memcmp(raw, want, af == AF_INET ? 4 : 16) != 0;
}

/* TCP segment from the destination (SYN-ACK / RST). */
static void parse_tcp(const uint8_t *t, uint32_t len, struct ps_reply_meta *m)
{
    if (len < 20) return;
    m->tcp_flags  = t[13];
    m->tcp_window = rd16(t + 14);
    m->tcp_wscale = -1;
    m->have      |= PS_RM_TCP;

    uint32_t doff = (uint32_t)(t[12] >> 4) * 4;
    if (doff > len) doff = len;
    uint32_t i = 20;
    while (i < doff) {
        const uint8_t kind = t[i];
        if (kind == 0) break;                       /* end of options */
        if (kind == 1) { i++; continue; }           /* no-op */
        if (i + 1 >= doff) break;
        const uint32_t olen = t[i + 1];
        if (olen < 2 || i + olen > doff) break;
        if      (kind == 2 && olen == 4) m->tcp_mss    = rd16(t + i + 2);
        else if (kind == 3 && olen == 3) m->tcp_wscale = (int8_t)(t[i + 2] > 14 ? 14 : t[i + 2]);
        else if (kind == 4 && olen == 2) m->tcp_sack   = 1;
        else if (kind == 8 && olen == 10) m->tcp_ts    = 1;
        i += olen;
    }
}

/* The quoted original datagram of an IPv4 ICMP error. `q_len` is what is
 * left of the ICMP message after its 8-byte header. */
static void parse_quote4(const uint8_t *q, uint32_t q_len, uint8_t rfc4884_words,
                         const struct ps_probe_sent *sent, struct ps_reply_meta *m)
{
    if (q_len < 20 || (q[0] >> 4) != 4) return;
    m->q_ttl   = q[8];
    m->q_bytes = rfc4884_words ? (uint16_t)(rfc4884_words * 4)
                               : (uint16_t)(q_len > 0xffff ? 0xffff : q_len);
    if (m->q_bytes > q_len) m->q_bytes = (uint16_t)q_len;
    m->have   |= PS_RM_QUOTE;
    if (!sent) return;
    if (sent->tos_known && q[1] != sent->tos)            m->tos_changed = 1;
    if (sent->ip_len && rd16(q + 2) != sent->ip_len)     m->len_changed = 1;
    if (addr_differs(AF_INET, q + 12, sent->src))        m->src_changed = 1;
    if (addr_differs(AF_INET, q + 16, sent->dst))        m->dst_changed = 1;
}

static void parse_quote6(const uint8_t *q, uint32_t q_len, uint8_t rfc4884_units,
                         const struct ps_probe_sent *sent, struct ps_reply_meta *m)
{
    if (q_len < 40 || (q[0] >> 4) != 6) return;
    m->q_ttl   = q[7];
    m->q_bytes = rfc4884_units ? (uint16_t)(rfc4884_units * 8)
                               : (uint16_t)(q_len > 0xffff ? 0xffff : q_len);
    if (m->q_bytes > q_len) m->q_bytes = (uint16_t)q_len;
    m->have   |= PS_RM_QUOTE;
    if (!sent) return;
    const uint8_t tclass = (uint8_t)(((q[0] & 0x0f) << 4) | (q[1] >> 4));
    if (sent->tos_known && tclass != sent->tos)                          m->tos_changed = 1;
    if (sent->ip_len && (uint32_t)rd16(q + 4) + 40 != sent->ip_len)      m->len_changed = 1;
    if (addr_differs(AF_INET6, q + 8,  sent->src))                       m->src_changed = 1;
    if (addr_differs(AF_INET6, q + 24, sent->dst))                       m->dst_changed = 1;
}

static void parse_icmp4(const uint8_t *icmp, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *m)
{
    if (len < 8) return;
    const uint8_t type = icmp[0], code = icmp[1];
    if (type != ICMP4_TIME_EXCEEDED && type != ICMP4_UNREACH) return;
    if (type == ICMP4_UNREACH && code == ICMP4_CODE_FRAG) {
        m->mtu   = rd16(icmp + 6);
        m->have |= PS_RM_MTU;
    }
    parse_quote4(icmp + 8, len - 8, icmp[5], sent, m);
}

static void parse_icmp6(const uint8_t *icmp, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *m)
{
    if (len < 8) return;
    const uint8_t type = icmp[0];
    if (type != ICMP6_TIME_EXCEEDED && type != ICMP6_UNREACH) return;
    parse_quote6(icmp + 8, len - 8, icmp[4], sent, m);
}

int ps_reply_meta_parse(int af, const uint8_t *pkt, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *out)
{
    memset(out, 0, sizeof(*out));
    out->tcp_wscale = -1;
    if (!pkt) return 0;

    if (af == AF_INET) {
        if (len < 20 || (pkt[0] >> 4) != 4) return 0;
        const uint32_t ihl = (uint32_t)(pkt[0] & 0x0f) * 4;
        if (ihl < 20 || ihl > len) return 0;
        set_outer(out, pkt[8], len);
        out->tos   = pkt[1];
        out->ip_id = rd16(pkt + 4);
        out->df    = (pkt[6] & 0x40) ? 1 : 0;
        out->have |= PS_RM_TOS;
        const uint8_t proto = pkt[9];
        if (proto == IPPROTO_ICMP_V)     parse_icmp4(pkt + ihl, len - ihl, sent, out);
        else if (proto == IPPROTO_TCP_V) parse_tcp(pkt + ihl, len - ihl, out);
        return 0;
    }

    if (af == AF_INET6) {
        if (len < 40 || (pkt[0] >> 4) != 6) return 0;
        if (pkt[7] != 0) set_outer(out, pkt[7], len);
        const uint8_t next = pkt[6];
        if (next == IPPROTO_ICMP6_V)     parse_icmp6(pkt + 40, len - 40, sent, out);
        else if (next == IPPROTO_TCP_V)  parse_tcp(pkt + 40, len - 40, out);
        return 0;
    }

    return 0;
}
