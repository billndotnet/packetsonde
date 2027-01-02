#ifndef PS_PRIV_PROTOCOL_H
#define PS_PRIV_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* Commands (brain → priv) */
#define PS_OP_OPEN_PCAP           0x01
#define PS_OP_CLOSE_PCAP          0x02
#define PS_OP_CREATE_RAW_SOCKET   0x03
#define PS_OP_CLOSE_RAW_SOCKET    0x04
#define PS_OP_SEND_RAW            0x05

/* Responses (priv → brain) */
#define PS_OP_PACKET_DATA         0x81
#define PS_OP_RAW_RESPONSE        0x82
#define PS_OP_ERROR               0x83
#define PS_OP_ACTIVITY_DATA       0x84   /* async priv -> brain: one activity record JSON */

/* Status codes */
#define PS_STATUS_OK              0x00
#define PS_STATUS_BAD_IFACE       0x01
#define PS_STATUS_BAD_FILTER      0x02
#define PS_STATUS_HANDLE_LIMIT    0x03
#define PS_STATUS_BAD_HANDLE      0x04
#define PS_STATUS_SEND_FAILED     0x05
#define PS_STATUS_INTERNAL        0xFF

/* Limits */
#define PS_MAX_PCAP_HANDLES       16
#define PS_MAX_RAW_HANDLES        32
#define PS_MAX_MSG_PAYLOAD        65536
/* Largest payload of any priv -> brain frame. PACKET_DATA carries an 8-byte
 * timestamp ahead of up to PS_MAX_MSG_PAYLOAD captured bytes, so a receive
 * buffer of PS_MAX_MSG_PAYLOAD rejects legal frames. Size readers from this. */
#define PS_MAX_FRAME_PAYLOAD      (PS_MAX_MSG_PAYLOAD + 8)

#pragma pack(push, 1)
struct ps_priv_msg {
    uint8_t  opcode;
    uint8_t  status;
    uint16_t handle_id;
    uint32_t payload_len;
};
#pragma pack(pop)

/* All encode functions return total bytes written (header + payload), or 0 on overflow. */

static inline size_t ps_priv_encode_open_pcap(uint8_t *buf, size_t bufsz,
                                               const char *iface, const char *bpf_filter,
                                               uint32_t snaplen)
{
    size_t iface_len = strlen(iface) + 1;
    size_t filter_len = strlen(bpf_filter) + 1;
    size_t payload_len = iface_len + filter_len + 4;
    size_t total = sizeof(struct ps_priv_msg) + payload_len;
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_OPEN_PCAP;
    hdr.payload_len = (uint32_t)payload_len;
    memcpy(buf, &hdr, sizeof(hdr));

    uint8_t *p = buf + sizeof(hdr);
    memcpy(p, iface, iface_len); p += iface_len;
    memcpy(p, bpf_filter, filter_len); p += filter_len;
    memcpy(p, &snaplen, 4);
    return total;
}

static inline size_t ps_priv_encode_close_handle(uint8_t *buf, size_t bufsz,
                                                  uint8_t opcode, uint16_t handle_id)
{
    size_t total = sizeof(struct ps_priv_msg);
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = opcode;
    hdr.handle_id = handle_id;
    hdr.payload_len = 0;
    memcpy(buf, &hdr, sizeof(hdr));
    return total;
}

static inline size_t ps_priv_encode_create_raw_socket(uint8_t *buf, size_t bufsz,
                                                       uint8_t af, uint8_t proto)
{
    size_t total = sizeof(struct ps_priv_msg) + 2;
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_CREATE_RAW_SOCKET;
    hdr.payload_len = 2;
    memcpy(buf, &hdr, sizeof(hdr));

    buf[sizeof(hdr)]     = af;
    buf[sizeof(hdr) + 1] = proto;
    return total;
}

/*
 * CREATE_RAW_SOCKET options. The payload is either the legacy 2 bytes
 * (af, proto) or PS_RAW_REQ_LEN bytes:
 *   af(1) proto(1) flags(1) reserved(1) dport_lo(2) dport_hi(2)
 * (ports in host byte order, like every other multi-byte field here).
 *
 *   PS_RAW_F_SEND_ONLY     the socket is only used to send: the worker does
 *                          not read it (and on Linux drops inbound in-kernel).
 *                          Raw UDP/TCP sockets otherwise get a copy of every
 *                          inbound UDP/TCP packet on Linux.
 *   PS_RAW_F_DPORT_FILTER  deliver only inbound TCP/UDP segments whose
 *                          destination port is in [dport_lo, dport_hi]
 *                          (Linux: classic BPF; elsewhere raw TCP/UDP sockets
 *                          receive no such traffic anyway).
 *
 * ICMP / ICMPv6 sockets without options are shared: every request returns
 * the same handle, so each reply crosses the pipe once, not once per module.
 */
#define PS_RAW_F_SEND_ONLY     0x01
#define PS_RAW_F_DPORT_FILTER  0x02
#define PS_RAW_REQ_LEN         8

struct ps_raw_socket_req {
    uint8_t  af;
    uint8_t  proto;
    uint8_t  flags;
    uint16_t dport_lo;
    uint16_t dport_hi;
};

static inline size_t ps_priv_encode_create_raw_socket_ex(uint8_t *buf, size_t bufsz,
                                                          uint8_t af, uint8_t proto,
                                                          uint8_t flags,
                                                          uint16_t dport_lo, uint16_t dport_hi)
{
    size_t total = sizeof(struct ps_priv_msg) + PS_RAW_REQ_LEN;
    if (total > bufsz) return 0;
    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_CREATE_RAW_SOCKET;
    hdr.payload_len = PS_RAW_REQ_LEN;
    memcpy(buf, &hdr, sizeof(hdr));
    uint8_t *p = buf + sizeof(hdr);
    p[0] = af;
    p[1] = proto;
    p[2] = flags;
    p[3] = 0;
    memcpy(p + 4, &dport_lo, 2);
    memcpy(p + 6, &dport_hi, 2);
    return total;
}

/* 0 on success, -1 if the payload is too short. */
static inline int ps_priv_decode_create_raw_socket(const uint8_t *p, uint32_t len,
                                                   struct ps_raw_socket_req *req)
{
    memset(req, 0, sizeof(*req));
    if (len < 2) return -1;
    req->af    = p[0];
    req->proto = p[1];
    if (len >= PS_RAW_REQ_LEN) {
        req->flags = p[2];
        memcpy(&req->dport_lo, p + 4, 2);
        memcpy(&req->dport_hi, p + 6, 2);
    }
    return 0;
}

/*
 * Classic BPF, portable spelling (same layout and opcode values as Linux
 * struct sock_filter / BSD struct bpf_insn), so the program is unit-tested
 * everywhere and attached with SO_ATTACH_FILTER on Linux.
 */
struct ps_bpf_insn {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

#define PS_BPF_LDX_B_MSH  0xb1   /* X <- 4 * (pkt[k] & 0xf)  (IP header length) */
#define PS_BPF_LD_H_IND   0x48   /* A <- ntohs(pkt[X + k])                      */
#define PS_BPF_JGE_K      0x35
#define PS_BPF_JGT_K      0x25
#define PS_BPF_RET_K      0x06
#define PS_BPF_DPORT_FILTER_LEN 6

/* For an IPv4 raw TCP/UDP socket (packets start at the IP header): accept a
 * segment iff its destination port is in [lo, hi]. Returns the length. */
static inline int ps_bpf_dport_filter(struct ps_bpf_insn *prog, uint16_t lo, uint16_t hi)
{
    const struct ps_bpf_insn p[PS_BPF_DPORT_FILTER_LEN] = {
        { PS_BPF_LDX_B_MSH, 0, 0, 0 },
        { PS_BPF_LD_H_IND,  0, 0, 2 },        /* TCP/UDP destination port */
        { PS_BPF_JGE_K,     0, 2, lo },       /* < lo -> drop */
        { PS_BPF_JGT_K,     1, 0, hi },       /* > hi -> drop */
        { PS_BPF_RET_K,     0, 0, 0x40000 },  /* accept (whole packet) */
        { PS_BPF_RET_K,     0, 0, 0 },        /* drop */
    };
    memcpy(prog, p, sizeof(p));
    return PS_BPF_DPORT_FILTER_LEN;
}

static inline size_t ps_priv_encode_send_raw(uint8_t *buf, size_t bufsz,
                                              uint16_t handle_id, uint8_t ttl,
                                              const struct sockaddr *dest, socklen_t dest_len,
                                              const uint8_t *pkt, uint32_t pkt_len)
{
    size_t payload_len = 1 + 2 + dest_len + pkt_len;
    size_t total = sizeof(struct ps_priv_msg) + payload_len;
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_SEND_RAW;
    hdr.handle_id = handle_id;
    hdr.payload_len = (uint32_t)payload_len;
    memcpy(buf, &hdr, sizeof(hdr));

    uint8_t *p = buf + sizeof(hdr);
    *p++ = ttl;
    uint16_t dl = (uint16_t)dest_len;
    memcpy(p, &dl, 2); p += 2;
    memcpy(p, dest, dest_len); p += dest_len;
    memcpy(p, pkt, pkt_len);
    return total;
}

static inline size_t ps_priv_encode_response(uint8_t *buf, size_t bufsz,
                                              uint8_t opcode, uint8_t status,
                                              uint16_t handle_id,
                                              const uint8_t *data, uint32_t data_len)
{
    size_t total = sizeof(struct ps_priv_msg) + data_len;
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = opcode;
    hdr.status = status;
    hdr.handle_id = handle_id;
    hdr.payload_len = data_len;
    memcpy(buf, &hdr, sizeof(hdr));
    if (data_len > 0 && data) memcpy(buf + sizeof(hdr), data, data_len);
    return total;
}

static inline size_t ps_priv_encode_packet_data(uint8_t *buf, size_t bufsz,
                                                  uint16_t handle_id,
                                                  uint64_t ts_usec,
                                                  const uint8_t *pkt, uint32_t pkt_len)
{
    uint32_t data_len = 8 + pkt_len;
    size_t total = sizeof(struct ps_priv_msg) + data_len;
    if (total > bufsz) return 0;

    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_PACKET_DATA;
    hdr.handle_id = handle_id;
    hdr.payload_len = data_len;
    memcpy(buf, &hdr, sizeof(hdr));

    uint8_t *p = buf + sizeof(hdr);
    memcpy(p, &ts_usec, 8); p += 8;
    memcpy(p, pkt, pkt_len);
    return total;
}

/* RAW_RESPONSE: 8-byte receive time (wall clock, usec since the epoch; 0 =
 * unknown) ahead of the packet, the same layout as PACKET_DATA. The worker
 * takes it from the kernel (SO_TIMESTAMPNS / SO_TIMESTAMP) when it can. */
static inline size_t ps_priv_encode_raw_response(uint8_t *buf, size_t bufsz,
                                                  uint16_t handle_id,
                                                  uint64_t ts_usec,
                                                  const uint8_t *pkt, uint32_t pkt_len)
{
    size_t n = ps_priv_encode_packet_data(buf, bufsz, handle_id, ts_usec, pkt, pkt_len);
    if (n) buf[0] = PS_OP_RAW_RESPONSE;   /* opcode is the first header byte */
    return n;
}

/* The SEND_RAW acknowledgement carries an 8-byte payload: the worker's
 * wall-clock time (usec) right after sendto(). */
#define PS_SEND_RAW_ACK_LEN 8

/* Map a worker wall-clock stamp onto the agent's monotonic clock by its age.
 * 0 stays 0 (unknown); a stamp from the future maps to now; one older than
 * 30 s is treated as unknown (clock stepped). */
static inline uint64_t ps_priv_wall_to_mono(uint64_t wall_usec, uint64_t wall_now, uint64_t mono_now)
{
    if (wall_usec == 0) return 0;
    if (wall_usec >= wall_now) return mono_now;
    uint64_t age = wall_now - wall_usec;
    if (age > 30ULL * 1000000ULL || age > mono_now) return 0;
    return mono_now - age;
}

static inline size_t ps_priv_encode_activity(uint8_t *buf, size_t bufsz,
                                             const char *json, size_t json_len)
{
    size_t total = sizeof(struct ps_priv_msg) + json_len;
    if (total > bufsz) return 0;
    struct ps_priv_msg hdr = {0};
    hdr.opcode = PS_OP_ACTIVITY_DATA;
    hdr.payload_len = (uint32_t)json_len;
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + sizeof(hdr), json, json_len);
    return total;
}

/*
 * IPv6 raw sockets never deliver the IPv6 header (RFC 3542), so the source
 * address of an ICMPv6 reply is only available from recvfrom(). The worker
 * therefore prefixes every RAW_RESPONSE from an AF_INET6 raw socket with this
 * 40-byte synthetic IPv6 header: version 6, payload length, next header =
 * the socket protocol, hop limit 0, src = the sender, dst = ::. Modules detect
 * it by version nibble 6 on a v6 socket and take the source from bytes 8..23
 * (review H9). Byte 7 carries the hop limit the reply arrived with (0 =
 * unknown). Returns 40, or 0 if out is NULL.
 */
#define PS_PRIV_V6_SYNTH_HDR_LEN 40
static inline size_t ps_priv_build_v6_synth_hdr(uint8_t *out,
                                                const struct in6_addr *src,
                                                uint8_t next_hdr,
                                                uint16_t payload_len,
                                                uint8_t hop_limit)
{
    if (!out) return 0;
    memset(out, 0, PS_PRIV_V6_SYNTH_HDR_LEN);
    out[0] = 0x60;
    out[4] = (uint8_t)(payload_len >> 8);
    out[5] = (uint8_t)(payload_len & 0xFF);
    out[6] = next_hdr;
    out[7] = hop_limit;      /* the reply's hop limit on arrival; 0 = unknown */
    memcpy(out + 8, src, 16);
    return PS_PRIV_V6_SYNTH_HDR_LEN;
}

/* Control message type that carries the received hop limit once
 * IPV6_RECVHOPLIMIT is set (RFC 3542). Spelled out because macOS only
 * exposes the RFC 3542 names behind __APPLE_USE_RFC_3542. */
#if defined(__linux__)
#  define PS_PRIV_IPV6_HOPLIMIT 52
#else
#  define PS_PRIV_IPV6_HOPLIMIT 47   /* macOS, FreeBSD */
#endif

/* The received hop limit from a recvmsg() control buffer, or 0 if absent. */
static inline uint8_t ps_priv_hop_limit_from_cmsg(struct msghdr *msg)
{
    if (!msg->msg_control || msg->msg_controllen < sizeof(struct cmsghdr)) return 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if (c->cmsg_level != IPPROTO_IPV6 || c->cmsg_type != PS_PRIV_IPV6_HOPLIMIT) continue;
        if (c->cmsg_len < CMSG_LEN(sizeof(int))) return 0;
        int hl;
        memcpy(&hl, CMSG_DATA(c), sizeof(hl));
        return (hl >= 1 && hl <= 255) ? (uint8_t)hl : 0;
    }
    return 0;
}

#endif /* PS_PRIV_PROTOCOL_H */
