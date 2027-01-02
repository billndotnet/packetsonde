#ifndef PS_REPLY_META_H
#define PS_REPLY_META_H

/*
 * reply_meta.h -- everything a traceroute reply says beyond "who answered".
 *
 * One pure parser shared by the traceroute modules (ICMP / Paris, UDP, TCP,
 * Dublin). A module matches a reply to its job with its own code, then hands
 * the same bytes here. The result rides on the hop and is published as
 * optional keys of traceroute.hop.
 *
 * Reply bytes are untrusted: every read is bounds-checked against `len`, and
 * a section that does not parse is left absent (its PS_RM_* bit is clear)
 * without affecting the others.
 */

#include <stdint.h>

#define PS_RM_OUTER 0x01   /* reply_ttl, init_ttl, return_hops, size */
#define PS_RM_TOS   0x02   /* tos, ip_id, df (IPv4 only) */
#define PS_RM_QUOTE 0x04   /* q_ttl, q_bytes, *_changed */
#define PS_RM_MPLS  0x08   /* labels[] (RFC 4950) */
#define PS_RM_IFACE 0x10   /* if_* (RFC 5837) */
#define PS_RM_EXT   0x20   /* ext[]: extension objects of any other class */
#define PS_RM_MTU   0x40   /* mtu (fragmentation needed) */
#define PS_RM_TCP   0x80   /* tcp_* (SYN-ACK / RST from the destination) */

#define PS_RM_MAX_LABELS 8
#define PS_RM_MAX_EXT    4
#define PS_RM_EXT_BYTES  32

struct ps_rm_label { uint32_t label; uint8_t tc, s, ttl; };
struct ps_rm_ext   { uint8_t cls, ctype; uint16_t len; uint8_t data[PS_RM_EXT_BYTES]; uint8_t data_len; };

struct ps_reply_meta {
    uint32_t have;                       /* PS_RM_* */
    uint8_t  reply_ttl, init_ttl, return_hops;
    uint16_t size;                       /* bytes of the reply as received (IP header included) */
    uint8_t  tos, df; uint16_t ip_id;
    uint8_t  q_ttl; uint16_t q_bytes;    /* quoted TTL; bytes of the original datagram quoted */
    uint8_t  tos_changed, dst_changed, src_changed, len_changed;
    uint8_t  n_labels; struct ps_rm_label labels[PS_RM_MAX_LABELS];
    uint8_t  if_role;                    /* 0 incoming, 1 sub-ip, 2 outgoing, 3 next-hop */
    uint8_t  if_has_index, if_has_mtu; uint32_t if_index, if_mtu;
    char     if_addr[64], if_name[64];
    uint8_t  n_ext; struct ps_rm_ext ext[PS_RM_MAX_EXT];
    uint16_t mtu;
    uint8_t  tcp_flags; uint16_t tcp_window, tcp_mss; int8_t tcp_wscale; /* -1 absent */
    uint8_t  tcp_sack, tcp_ts;
};

/* The probe as sent. A zero / "" field is unknown: that comparison is skipped. */
struct ps_probe_sent {
    uint8_t  tos; uint8_t tos_known;
    uint16_t ip_len;
    char     src[64], dst[64];
};

/* pkt: IPv4 = outer IP header first; IPv6 = the priv worker's 40-byte
 * synthetic header first (byte 7 = hop limit, 0 = unknown). Always returns
 * 0; `out` is zeroed first and sections that do not parse stay absent. */
int ps_reply_meta_parse(int af, const uint8_t *pkt, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *out);

/* Smallest of 32, 64, 128, 255 that is >= ttl. */
uint8_t ps_rm_init_ttl(uint8_t ttl);

/* Name of an ICMP destination-unreachable code ("admin_prohibited", ...),
 * or NULL when there is none (other types, unknown codes, non-ICMP). */
const char *ps_rm_icmp_code_name(int af, int icmp_type, int icmp_code);

/* Append the optional traceroute.hop keys ("reply", "quote", "mpls",
 * "iface", "ext", "mtu", "tcp") for whatever m->have says is present, into
 * an open JSON object. Writes nothing when m->have == 0. */
struct ps_json;
void ps_reply_meta_json(struct ps_json *j, const struct ps_reply_meta *m);

#endif /* PS_REPLY_META_H */
