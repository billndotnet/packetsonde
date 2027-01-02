/*
 * reply_meta.c -- shared traceroute reply parser. See reply_meta.h.
 *
 * Every read goes through a (pointer, remaining length) pair; nothing is
 * read before its length is checked.
 */

#include "reply_meta.h"
#include "json.h"

#include <stdio.h>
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

/* ---- ICMP extension structure (RFC 4884) ----------------------------- */

static uint32_t rd32(const uint8_t *p) { return ((uint32_t)rd16(p) << 16) | rd16(p + 2); }

/* Internet checksum of the whole structure, checksum field included:
 * 0 when it verifies. */
static uint16_t cksum_fold(const uint8_t *p, uint32_t len)
{
    uint32_t sum = 0;
    uint32_t i = 0;
    for (; i + 1 < len; i += 2) sum += (uint32_t)((p[i] << 8) | p[i + 1]);
    if (len & 1) sum += (uint32_t)(p[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* Class 1, c-type 1: MPLS label stack (RFC 4950). */
static void ext_mpls(const uint8_t *d, uint32_t len, struct ps_reply_meta *m)
{
    if (m->have & PS_RM_MPLS) return;               /* first stack wins */
    uint8_t n = 0;
    for (uint32_t i = 0; i + 4 <= len && n < PS_RM_MAX_LABELS; i += 4, n++) {
        const uint32_t lse = rd32(d + i);
        m->labels[n].label = lse >> 12;
        m->labels[n].tc    = (uint8_t)((lse >> 9) & 0x7);
        m->labels[n].s     = (uint8_t)((lse >> 8) & 0x1);
        m->labels[n].ttl   = (uint8_t)(lse & 0xff);
    }
    if (n == 0) return;
    m->n_labels = n;
    m->have    |= PS_RM_MPLS;
}

/* Class 2: interface information (RFC 5837). The c-type says which
 * sub-objects follow, in this order: ifIndex, address, name, MTU. */
static void ext_iface(uint8_t ctype, const uint8_t *d, uint32_t len, struct ps_reply_meta *m)
{
    if (m->have & PS_RM_IFACE) return;              /* first interface object wins */
    uint32_t i = 0;
    uint8_t  has_index = 0, has_mtu = 0;
    uint32_t index = 0, mtu = 0;
    char     addr[64] = "", name[64] = "";

    if (ctype & 0x08) {
        if (i + 4 > len) return;
        index = rd32(d + i); has_index = 1; i += 4;
    }
    if (ctype & 0x04) {
        if (i + 4 > len) return;
        const uint16_t afi = rd16(d + i);
        i += 4;
        const uint32_t alen = afi == 1 ? 4 : afi == 2 ? 16 : 0;
        if (alen == 0 || i + alen > len) return;
        if (!inet_ntop(afi == 1 ? AF_INET : AF_INET6, d + i, addr, sizeof(addr))) addr[0] = '\0';
        i += alen;
    }
    if (ctype & 0x02) {
        if (i + 1 > len) return;
        const uint32_t nlen = d[i];                  /* includes the length byte; multiple of 4 */
        if (nlen < 1 || i + nlen > len) return;
        size_t k = 0;
        for (uint32_t j = 1; j < nlen && k + 1 < sizeof(name); j++) {
            const uint8_t c = d[i + j];
            if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') name[k++] = (char)c;
        }
        name[k] = '\0';
        i += nlen;
    }
    if (ctype & 0x01) {
        if (i + 4 > len) return;
        mtu = rd32(d + i); has_mtu = 1;
    }

    m->if_role      = (uint8_t)(ctype >> 6);
    m->if_has_index = has_index; m->if_index = index;
    m->if_has_mtu   = has_mtu;   m->if_mtu   = mtu;
    memcpy(m->if_addr, addr, sizeof(m->if_addr));
    memcpy(m->if_name, name, sizeof(m->if_name));
    m->have |= PS_RM_IFACE;
}

static void ext_other(uint8_t cls, uint8_t ctype, uint16_t obj_len,
                      const uint8_t *d, uint32_t len, struct ps_reply_meta *m)
{
    if (m->n_ext >= PS_RM_MAX_EXT) return;
    struct ps_rm_ext *x = &m->ext[m->n_ext++];
    x->cls = cls; x->ctype = ctype; x->len = obj_len;
    x->data_len = (uint8_t)(len > PS_RM_EXT_BYTES ? PS_RM_EXT_BYTES : len);
    memcpy(x->data, d, x->data_len);
    m->have |= PS_RM_EXT;
}

/* `e` is where an extension structure would start; it runs to the end of
 * the packet. need_cksum: a zero checksum field is not acceptable (the
 * legacy fixed-offset case, where nothing else says an extension exists). */
static void parse_ext(const uint8_t *e, uint32_t len, int need_cksum, struct ps_reply_meta *m)
{
    if (len < 4 || (e[0] >> 4) != 2) return;
    const uint16_t field = rd16(e + 2);
    if (field == 0) { if (need_cksum) return; }
    else if (cksum_fold(e, len) != 0) return;

    uint32_t i = 4;
    while (i + 4 <= len) {
        const uint16_t obj_len = rd16(e + i);
        if (obj_len < 4 || i + obj_len > len) break;
        const uint8_t cls = e[i + 2], ctype = e[i + 3];
        const uint8_t *d = e + i + 4;
        const uint32_t dlen = (uint32_t)obj_len - 4;
        if      (cls == 1 && ctype == 1) ext_mpls(d, dlen, m);
        else if (cls == 2)               ext_iface(ctype, d, dlen, m);
        else                             ext_other(cls, ctype, obj_len, d, dlen, m);
        i += obj_len;
    }
}

/* Find the extension structure behind a quote of `q_len` bytes.
 * `declared` is the RFC 4884 length in bytes (0 = field not set). */
static void find_ext(const uint8_t *q, uint32_t q_len, uint32_t declared, struct ps_reply_meta *m)
{
    if (declared) {
        if (declared < q_len) parse_ext(q + declared, q_len - declared, 0, m);
    } else if (q_len > 128) {
        parse_ext(q + 128, q_len - 128, 1, m);       /* pre-RFC 4884 routers: fixed offset */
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
    find_ext(icmp + 8, len - 8, (uint32_t)icmp[5] * 4, m);
}

static void parse_icmp6(const uint8_t *icmp, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *m)
{
    if (len < 8) return;
    const uint8_t type = icmp[0];
    if (type != ICMP6_TIME_EXCEEDED && type != ICMP6_UNREACH) return;
    parse_quote6(icmp + 8, len - 8, icmp[4], sent, m);
    find_ext(icmp + 8, len - 8, (uint32_t)icmp[4] * 8, m);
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

/* ---- names and JSON --------------------------------------------------- */

const char *ps_rm_icmp_code_name(int af, int icmp_type, int icmp_code)
{
    if (af == AF_INET && icmp_type == ICMP4_UNREACH) {
        switch (icmp_code) {
        case 0:  return "net_unreachable";
        case 1:  return "host_unreachable";
        case 2:  return "protocol_unreachable";
        case 3:  return "port_unreachable";
        case 4:  return "frag_needed";
        case 9:  return "net_prohibited";
        case 10: return "host_prohibited";
        case 13: return "admin_prohibited";
        default: return NULL;
        }
    }
    if (af == AF_INET6 && icmp_type == ICMP6_UNREACH) {
        switch (icmp_code) {
        case 0:  return "no_route";
        case 1:  return "admin_prohibited";
        case 3:  return "addr_unreachable";
        case 4:  return "port_unreachable";
        case 5:  return "policy_failed";
        case 6:  return "reject_route";
        default: return NULL;
        }
    }
    return NULL;
}

void ps_reply_meta_json(struct ps_json *j, const struct ps_reply_meta *m)
{
    if (!m || m->have == 0) return;

    if (m->have & PS_RM_OUTER) {
        ps_json_key_object_begin(j, "reply");
        ps_json_key_int(j, "ttl",         m->reply_ttl);
        ps_json_key_int(j, "init_ttl",    m->init_ttl);
        ps_json_key_int(j, "return_hops", m->return_hops);
        ps_json_key_int(j, "size",        m->size);
        if (m->have & PS_RM_TOS) {
            ps_json_key_int (j, "tos",   m->tos);
            ps_json_key_int (j, "ip_id", m->ip_id);
            ps_json_key_bool(j, "df",    m->df);
        }
        ps_json_object_end(j);
    }
    if (m->have & PS_RM_QUOTE) {
        ps_json_key_object_begin(j, "quote");
        ps_json_key_int (j, "ttl",         m->q_ttl);
        ps_json_key_int (j, "bytes",       m->q_bytes);
        ps_json_key_bool(j, "tos_changed", m->tos_changed);
        ps_json_key_bool(j, "dst_changed", m->dst_changed);
        ps_json_key_bool(j, "src_changed", m->src_changed);
        ps_json_key_bool(j, "len_changed", m->len_changed);
        ps_json_object_end(j);
    }
    if (m->have & PS_RM_MPLS) {
        ps_json_array_begin(j, "mpls");
        for (int i = 0; i < m->n_labels && i < PS_RM_MAX_LABELS; i++) {
            ps_json_object_begin(j);
            ps_json_key_int (j, "label", m->labels[i].label);
            ps_json_key_int (j, "tc",    m->labels[i].tc);
            ps_json_key_bool(j, "s",     m->labels[i].s);
            ps_json_key_int (j, "ttl",   m->labels[i].ttl);
            ps_json_object_end(j);
        }
        ps_json_array_end(j);
    }
    if (m->have & PS_RM_IFACE) {
        static const char *const roles[4] = { "incoming", "sub_ip", "outgoing", "next_hop" };
        ps_json_key_object_begin(j, "iface");
        ps_json_key_string(j, "role", roles[m->if_role & 3]);
        if (m->if_has_index) ps_json_key_int(j, "ifindex", m->if_index);
        if (m->if_name[0])   ps_json_key_string(j, "name", m->if_name);
        if (m->if_addr[0])   ps_json_key_string(j, "addr", m->if_addr);
        if (m->if_has_mtu)   ps_json_key_int(j, "mtu", m->if_mtu);
        ps_json_object_end(j);
    }
    if (m->have & PS_RM_EXT) {
        ps_json_array_begin(j, "ext");
        for (int i = 0; i < m->n_ext && i < PS_RM_MAX_EXT; i++) {
            char hex[PS_RM_EXT_BYTES * 2 + 1];
            int n = m->ext[i].data_len > PS_RM_EXT_BYTES ? PS_RM_EXT_BYTES : m->ext[i].data_len;
            for (int k = 0; k < n; k++) snprintf(hex + 2 * k, 3, "%02x", m->ext[i].data[k]);
            hex[2 * n] = '\0';
            ps_json_object_begin(j);
            ps_json_key_int   (j, "class", m->ext[i].cls);
            ps_json_key_int   (j, "ctype", m->ext[i].ctype);
            ps_json_key_string(j, "hex",   hex);
            ps_json_object_end(j);
        }
        ps_json_array_end(j);
    }
    if (m->have & PS_RM_MTU) ps_json_key_int(j, "mtu", m->mtu);
    if (m->have & PS_RM_TCP) {
        char flags[8]; int k = 0;
        if (m->tcp_flags & 0x02) flags[k++] = 'S';
        if (m->tcp_flags & 0x04) flags[k++] = 'R';
        if (m->tcp_flags & 0x01) flags[k++] = 'F';
        if (m->tcp_flags & 0x10) flags[k++] = 'A';
        flags[k] = '\0';
        ps_json_key_object_begin(j, "tcp");
        ps_json_key_string(j, "flags",  flags);
        ps_json_key_int   (j, "window", m->tcp_window);
        if (m->tcp_mss)         ps_json_key_int(j, "mss",    m->tcp_mss);
        if (m->tcp_wscale >= 0) ps_json_key_int(j, "wscale", m->tcp_wscale);
        ps_json_key_bool  (j, "sack",   m->tcp_sack);
        ps_json_key_bool  (j, "ts",     m->tcp_ts);
        ps_json_object_end(j);
    }
}
