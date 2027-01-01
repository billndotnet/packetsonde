/*
 * tcp_traceroute.c — Dual-stack TCP SYN traceroute module for PacketSonde Agent
 *
 * Sends TCP SYN packets with incrementing TTL. Intermediate routers return
 * ICMP Time Exceeded. The destination returns TCP SYN-ACK (or RST) → reached.
 *
 * Probe identification:
 *   Source port = one per probe, taken in rotation from
 *                 TCP_TR_SRC_PORT_LO..HI; the port names the trace, TTL and
 *                 attempt. Every SYN is its own flow on purpose: see
 *                 tcp_tr_port_take().
 *   TCP sequence number = (attempt << 8) | TTL; a SYN-ACK / RST acks seq + 1.
 *                 Checked against the port's record.
 *
 * TTL scheduling, retries, the dead gap and late-reply corrections are the
 * shared trace engine's (trace_engine.h).
 *
 * Sockets (per address family):
 *   One IPPROTO_TCP raw socket  — sending SYN probes (IP_HDRINCL)
 *   One IPPROTO_ICMP raw socket — receiving ICMP Time Exceeded replies
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "packetsonde/module_api.h"
#include "json.h"
#include "rdns.h"
#include "log.h"
#include "platform/platform.h"
#include "trace_engine.h"
#include "trace_analysis.h"
#include "priv_protocol.h"   /* ps_priv_wall_to_mono */
#include "tcp_reply_capture.h"

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */

#define TCP_TR_MAX_JOBS       64
/* Source ports: below the Linux (32768) and macOS (49152) ephemeral ranges
 * and clear of tcp_probe's 0x5070.. range (the old 0x5053 + slot overlapped it). */
#define TCP_TR_SRC_PORT_LO    0x6000
#define TCP_TR_SRC_PORT_SPAN  4096
#define TCP_TR_SRC_PORT_HI    (TCP_TR_SRC_PORT_LO + TCP_TR_SRC_PORT_SPAN - 1)
#define TCP_TR_DEFAULT_PORT   443
#define TCP_TR_DEFAULT_HOPS   30

/* ICMP type constants */
#define ICMP_TYPE_TIME_EXCEEDED   11
#define ICMP_TYPE_DEST_UNREACH    3

/* TCP flag bits */
#define TCP_FLAG_SYN  0x02
#define TCP_FLAG_RST  0x04
#define TCP_FLAG_ACK  0x10

/* ------------------------------------------------------------------ */
/* Structures                                                           */
/* ------------------------------------------------------------------ */

struct tcp_tr_state;

struct tcp_trace_job {
    int      active;
    int      lingering;              /* finished; slot kept for late replies */
    int      job_index;
    char     job_id[64];
    char     destination[256];       /* original destination string */
    char     dest_addr_str[64];      /* resolved numeric address */
    int      max_hops;
    int      tcp_port;               /* destination port for SYN probes */
    int      af;                     /* AF_INET or AF_INET6 */

    struct sockaddr_storage dest_sa;
    socklen_t               dest_sa_len;

    uint32_t serial;                 /* names this trace in the port table (never 0) */
    struct in_addr src4;             /* our source address toward dest (0 = unknown) */
    ps_module_ctx_t     *ctx;
    struct tcp_tr_state *st;
    struct ps_tr tr;
};

/* Who a source port was last used for. */
struct tcp_tr_port {
    uint32_t serial;            /* trace (tcp_trace_job.serial); 0 = never used */
    uint8_t  ttl, attempt;
};

struct tcp_tr_state {
    struct tcp_tr_port ports[TCP_TR_SRC_PORT_SPAN];
    uint32_t       next_port;   /* rotation cursor into ports[] */
    uint32_t       next_serial;
    struct ps_tcpcap cap;       /* destination replies from a capture (macOS / BSD):
                                 * see tcp_reply_capture.h */
    int            tcp_sock4;   /* TCP raw socket for IPv4 sending, -1 if unavailable */
    int            tcp_sock6;   /* TCP raw socket for IPv6 sending, -1 if unavailable */
    int            icmp_sock4;  /* ICMP raw socket for IPv4 receiving */
    int            icmp_sock6;  /* ICMPv6 raw socket for IPv6 receiving */
    struct tcp_trace_job jobs[TCP_TR_MAX_JOBS];
};

/* ------------------------------------------------------------------ */
/* TCP Pseudo-header checksum                                           */
/* ------------------------------------------------------------------ */

/*
 * Standard one's-complement 16-bit checksum.
 */
static uint16_t tcp_tr_checksum(const uint8_t *data, size_t len)
{
    uint32_t sum = 0;
    size_t i;

    for (i = 0; i + 1 < len; i += 2) {
        uint16_t w;
        memcpy(&w, data + i, 2);
        sum += w;
    }
    if (len & 1) {
        uint16_t w = (uint16_t)data[len - 1];
        sum += w;
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)(~sum);
}

/*
 * Compute TCP checksum over a pseudo-header + TCP segment.
 *
 * IPv4 pseudo-header layout (12 bytes):
 *   [0..3]   src IP
 *   [4..7]   dst IP
 *   [8]      zero
 *   [9]      protocol (6)
 *   [10..11] TCP segment length (big-endian)
 *
 * Returns the checksum value (network byte order already set by caller).
 */
static uint16_t tcp_checksum_v4(const struct in_addr *src,
                                 const struct in_addr *dst,
                                 const uint8_t *tcp_seg, uint16_t tcp_len)
{
    /* Build pseudo-header + TCP segment in a contiguous buffer */
    uint8_t pseudo[12 + 20];  /* pseudo (12) + max TCP header (20) */
    if (tcp_len > 20) {
        /* Shouldn't happen — we only send 20-byte TCP headers */
        tcp_len = 20;
    }

    memcpy(pseudo,      &src->s_addr, 4);
    memcpy(pseudo + 4,  &dst->s_addr, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    uint16_t tlen_be = htons(tcp_len);
    memcpy(pseudo + 10, &tlen_be, 2);
    memcpy(pseudo + 12, tcp_seg, tcp_len);

    return tcp_tr_checksum(pseudo, 12 + tcp_len);
}

/* ------------------------------------------------------------------ */
/* IPv4 probe building (IP_HDRINCL)                                     */
/* ------------------------------------------------------------------ */

/*
 * Build a complete IP + TCP SYN packet for an IPv4 hop probe.
 *
 * Layout:
 *   [0..19]   IPv4 header (ttl=hop, proto=TCP, dst=target, src=0)
 *   [20..39]  TCP header  (src_port=0x5053+idx, dst_port=job.tcp_port,
 *                          seq=hop, SYN, checksum over pseudo-header)
 *
 * buf must be at least 40 bytes.
 * Returns 40 on success, 0 on error.
 */
static uint32_t build_tcpv4_probe(uint8_t *buf, size_t bufsz,
                                   uint8_t ttl,
                                   const struct sockaddr_in *dst,
                                   const struct in_addr *src,
                                   uint16_t src_port,
                                   uint16_t dst_port,
                                   uint32_t seq_num)
{
    if (bufsz < 40) return 0;

    memset(buf, 0, 40);

    /* ---- IPv4 header (20 bytes) ---- */
    struct ip *iph = (struct ip *)buf;
    iph->ip_v   = 4;
    iph->ip_hl  = 5;
#ifdef __APPLE__
    iph->ip_len = 40;
#else
    iph->ip_len = htons(40);
#endif
    iph->ip_ttl = ttl;
    iph->ip_p   = IPPROTO_TCP;
    iph->ip_dst = dst->sin_addr;
    /* With IP_HDRINCL the kernel fills ip_src only when it is 0, and it never
     * recomputes the TCP checksum. So put our real source address in the
     * header and checksum over the same address (review H10). If src is
     * unknown (0) we fall back to the old behaviour. */
    if (src) iph->ip_src = *src;
    /* ip_sum left 0 — kernel fills it when IP_HDRINCL is set */

    /* ---- TCP header (20 bytes) ---- */
    uint8_t *tcp = buf + 20;

    uint16_t sp = htons(src_port);
    uint16_t dp = htons(dst_port);
    uint32_t sq = htonl(seq_num);

    memcpy(tcp + 0, &sp, 2);   /* source port */
    memcpy(tcp + 2, &dp, 2);   /* destination port */
    memcpy(tcp + 4, &sq, 4);   /* sequence number */
    /* ack number = 0 */
    tcp[12] = 0x50;             /* data offset = 5 (20 bytes), reserved = 0 */
    tcp[13] = TCP_FLAG_SYN;     /* flags: SYN */
    uint16_t win = htons(1024);
    memcpy(tcp + 14, &win, 2);  /* window size */
    /* checksum and urgent pointer left 0 for now */

    /* TCP checksum over the pseudo-header with the source we put in ip_src. */
    struct in_addr src_used;
    src_used.s_addr = src ? src->s_addr : 0;
    uint16_t cksum = tcp_checksum_v4(&src_used, &dst->sin_addr, tcp, 20);
    memcpy(tcp + 16, &cksum, 2);

    return 40;
}

/* ------------------------------------------------------------------ */
/* Parse helpers                                                        */
/* ------------------------------------------------------------------ */

/*
 * Result from parsing a TCP traceroute response packet.
 */
struct tcp_parse_result {
    int      valid;
    int      is_time_exceeded;   /* 1 = ICMP TTL expired, 0 = TCP reply */
    int      is_rst;             /* 1 = RST (also counts as reached) */
    int      is_unreach;         /* 1 = ICMP destination unreachable quoting our SYN */
    uint8_t  icmp_type, icmp_code;
    uint16_t job_src_port;       /* TCP src port identifying the job */
    char     inner_dst[64];      /* ICMP: destination of the quoted SYN */
    uint32_t hop_seq;            /* TCP seq number identifying hop */
    uint32_t ack;                /* TCP reply: acknowledgement number */
    int      has_ack;            /* TCP reply: ACK flag set */
    char     src_addr[64];       /* responder's address */
};

/*
 * Parse an ICMP Time Exceeded packet that contains an embedded TCP segment.
 * Delivered as a full raw IPv4 packet (includes outer IP header).
 *
 * Structure:
 *   [outer IP header (ip_hl*4 bytes)]
 *   [ICMP Time Exceeded: type=11, code=0, cksum(2), unused(4)]   8 bytes
 *   [inner IP header (20 bytes min)]
 *   [inner TCP header (8+ bytes, we only need first 8)]
 *
 * We extract:
 *   src_addr       = outer IP src (the router that replied)
 *   job_src_port   = inner TCP src port (identifies job)
 *   hop_seq        = inner TCP seq number (identifies hop)
 */
static struct tcp_parse_result parse_icmp_time_exceeded_v4(const uint8_t *pkt,
                                                             uint32_t len)
{
    struct tcp_parse_result res;
    memset(&res, 0, sizeof(res));

    if (len < 20) return res;

    /* Outer IP header length */
    int ip_hl = (pkt[0] & 0x0f) * 4;
    if ((uint32_t)ip_hl > len) return res;

    /* Source address of the outer IP header (the router) */
    struct in_addr src_ip;
    memcpy(&src_ip, pkt + 12, 4);
    inet_ntop(AF_INET, &src_ip, res.src_addr, sizeof(res.src_addr));

    const uint8_t *icmp = pkt + ip_hl;
    uint32_t icmp_len = len - (uint32_t)ip_hl;

    if (icmp_len < 8) return res;

    uint8_t type = icmp[0];
    uint8_t code = icmp[1];

    /* Destination unreachable (admin-prohibited, host/net/port unreach)
     * quotes the SYN like time-exceeded does and ends the path (H12). */
    int is_te = (type == ICMP_TYPE_TIME_EXCEEDED && code == 0);
    int is_un = (type == ICMP_TYPE_DEST_UNREACH);
    if (!is_te && !is_un) return res;
    res.is_unreach = is_un;
    res.icmp_type  = type;
    res.icmp_code  = code;

    /*
     * ICMP Time Exceeded body:
     *   8 bytes ICMP header (type+code+cksum+unused)
     *   inner IP header (min 20 bytes)
     *   first 8 bytes of inner TCP header (src_port, dst_port, seq[4])
     */
    if (icmp_len < 8 + 20 + 8) return res;

    const uint8_t *inner_ip = icmp + 8;
    int inner_hl = (inner_ip[0] & 0x0f) * 4;

    /* Verify we have enough data for inner IP + 8 bytes TCP */
    if ((uint32_t)(8 + inner_hl + 8) > icmp_len) return res;

    /* Inner IP protocol must be TCP */
    if (inner_ip[9] != IPPROTO_TCP) return res;

    struct in_addr idst;
    memcpy(&idst, inner_ip + 16, 4);
    inet_ntop(AF_INET, &idst, res.inner_dst, sizeof(res.inner_dst));

    const uint8_t *inner_tcp = inner_ip + inner_hl;

    /* TCP src_port (2 bytes) + dst_port (2 bytes) + seq (4 bytes) */
    uint16_t src_port;
    uint32_t seq;
    memcpy(&src_port, inner_tcp + 0, 2);
    memcpy(&seq,      inner_tcp + 4, 4);

    res.job_src_port   = ntohs(src_port);
    res.hop_seq        = ntohl(seq);
    res.is_time_exceeded = 1;
    res.valid          = 1;
    return res;
}

/*
 * Parse a TCP SYN-ACK or RST reply received on the raw TCP socket.
 * Delivered as a full raw IPv4 packet (includes IP header).
 *
 * We extract:
 *   src_addr       = IP src (the destination host)
 *   job_src_port   = TCP dst port (identifies the job by its source port)
 *   hop_seq        = not meaningful for SYN-ACK; set to 0
 *   is_rst         = 1 if RST flag set
 */
static struct tcp_parse_result parse_tcp_reply_v4(const uint8_t *pkt,
                                                    uint32_t len)
{
    struct tcp_parse_result res;
    memset(&res, 0, sizeof(res));

    if (len < 20) return res;

    int ip_hl = (pkt[0] & 0x0f) * 4;
    if ((uint32_t)ip_hl + 20 > len) return res;

    /* Must be TCP */
    if (pkt[9] != IPPROTO_TCP) return res;

    /* Source address of the IP header */
    struct in_addr src_ip;
    memcpy(&src_ip, pkt + 12, 4);
    inet_ntop(AF_INET, &src_ip, res.src_addr, sizeof(res.src_addr));

    const uint8_t *tcp = pkt + ip_hl;

    /* TCP dst_port identifies which job this reply belongs to */
    uint16_t dst_port;
    memcpy(&dst_port, tcp + 2, 2);
    res.job_src_port = ntohs(dst_port);

    /* TCP src_port (should match the job's tcp_port target) */
    /* uint16_t tcp_src_port; memcpy(&tcp_src_port, tcp + 0, 2); — not needed here */

    /* Check flags byte (offset 13) */
    uint8_t flags = tcp[13];
    int is_syn_ack = ((flags & TCP_FLAG_SYN) && (flags & TCP_FLAG_ACK));
    int is_rst     = !!(flags & TCP_FLAG_RST);

    if (!is_syn_ack && !is_rst) return res;  /* not a response we care about */

    uint32_t ack;
    memcpy(&ack, tcp + 8, 4);
    res.ack      = ntohl(ack);
    res.has_ack  = !!(flags & TCP_FLAG_ACK);
    res.is_rst   = is_rst;
    res.hop_seq  = 0;  /* Not encoded in seq for SYN-ACK; use job's cur_hop */
    res.valid    = 1;
    return res;
}

/* ------------------------------------------------------------------ */
/* Publishing                                                           */
/* ------------------------------------------------------------------ */

static void tcp_publish_hop(ps_module_ctx_t *ctx,
                             const struct tcp_trace_job *job,
                             int hop_number, const struct ps_tr_hop *hop,
                             const char *hostname, int correction)
{
    char buf[PS_TR_HOP_JSON_MAX];
    int n = ps_tr_hop_json(buf, sizeof(buf), job->job_id, job->destination, job->dest_addr_str,
                           job->af, hop_number, hop, hostname, "tcp_reply", correction);
    if (n > 0) ctx->publish(ctx, "traceroute.hop", buf, (uint32_t)n);
    else       ps_warn("tcp_traceroute: JSON build failed for hop %d", hop_number);
}

static void tcp_publish_complete(ps_module_ctx_t *ctx,
                                  const struct tcp_trace_job *job,
                                  int reached, int hop_count, const char *reason)
{
    char buf[512];
    struct ps_json j;
    ps_json_init(&j, buf, sizeof(buf));

    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",              job->job_id);
    ps_json_key_string(&j, "destination",         job->destination);
    ps_json_key_string(&j, "dest_ip",             job->dest_addr_str);
    ps_json_key_bool  (&j, "reached_destination", reached);
    ps_json_key_int   (&j, "hop_count",            hop_count);
    if (reason) ps_json_key_string(&j, "reason",   reason);   /* additive */
    ps_json_object_end(&j);

    if (ps_json_finish(&j) > 0) {
        ctx->publish(ctx, "traceroute.complete", buf, (uint32_t)j.len);
    }
}

/* ------------------------------------------------------------------ */
/* Reverse DNS                                                          */
/* ------------------------------------------------------------------ */

static void tcp_resolve_hostname(int af, const char *addr_str,
                         char *hostname_out, size_t hostname_len)
{
    /* Non-blocking: cached PTR name or the numeric address (review H4). */
    ps_rdns_lookup(af, addr_str, hostname_out, hostname_len);
}

/* ------------------------------------------------------------------ */
/* Source address discovery                                             */
/* ------------------------------------------------------------------ */

/* Which local address would the kernel use to reach dst? A connected UDP
 * socket does the route lookup without sending anything and needs no
 * privileges. Returns 0 and fills *src, or -1 (src set to 0.0.0.0). */
static int tcp_tr_learn_src4(const struct sockaddr_in *dst, uint16_t port,
                             struct in_addr *src)
{
    src->s_addr = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in d = *dst;
    d.sin_family = AF_INET;
    d.sin_port   = htons(port ? port : 9);
    int rc = -1;
    if (connect(fd, (struct sockaddr *)&d, sizeof(d)) == 0) {
        struct sockaddr_in me;
        socklen_t ml = sizeof(me);
        if (getsockname(fd, (struct sockaddr *)&me, &ml) == 0 && me.sin_addr.s_addr != 0) {
            *src = me.sin_addr;
            rc = 0;
        }
    }
    close(fd);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Destination replies from a capture                                   */
/* ------------------------------------------------------------------ */

/* The capture handle for `iface` (opened on first use), or -1. */
static int tcp_tr_capture_for(ps_module_ctx_t *ctx, struct tcp_tr_state *st, const char *iface)
{
    return ps_tcpcap_for(ctx, &st->cap, "tcp_traceroute", iface, TCP_TR_SRC_PORT_LO, TCP_TR_SRC_PORT_HI);
}

/* ------------------------------------------------------------------ */
/* Job management                                                       */
/* ------------------------------------------------------------------ */

/* A free slot, else the lingering slot closest to expiry. */
static struct tcp_trace_job *tcp_find_free_job(struct tcp_tr_state *st)
{
    struct tcp_trace_job *linger = NULL;
    for (int i = 0; i < TCP_TR_MAX_JOBS; i++) {
        struct tcp_trace_job *j = &st->jobs[i];
        if (!j->active && !j->lingering) return j;
        if (j->lingering && (!linger || j->tr.linger_until < linger->tr.linger_until)) linger = j;
    }
    return linger;
}

/* A source port for one probe: the next in rotation, recorded as belonging
 * to (trace, ttl, attempt).
 *
 * Every SYN gets its own port, so every SYN is its own flow. Sending a
 * trace's SYNs on one flow (same ports, a different sequence number per
 * probe) keeps per-flow load balancers on one path, but it does not survive
 * the stateful devices most traces start behind: a NAT or firewall tracks the
 * 4-tuple as one connection, and after the first SYN, the first ICMP error or
 * the first reset on it, it drops the later SYNs or their replies -- seen
 * live as "two hops, then silence" on every other trace, and as a
 * destination credited to the wrong TTL. A SYN on a fresh 4-tuple is an
 * ordinary connection attempt and passes. The rotation keeps a port out of
 * use for as long as possible (4096 ports is ~80 traces), because such a
 * device goes on blocking a 4-tuple for a minute or more. */
static uint16_t tcp_tr_port_take(struct tcp_tr_state *st, const struct tcp_trace_job *job,
                                 int ttl, int attempt)
{
    uint32_t i = st->next_port++ % TCP_TR_SRC_PORT_SPAN;
    st->ports[i].serial  = job->serial;
    st->ports[i].ttl     = (uint8_t)ttl;
    st->ports[i].attempt = (uint8_t)attempt;
    return (uint16_t)(TCP_TR_SRC_PORT_LO + i);
}

/* The live (or lingering) trace a source port was last used for, with the
 * probe's TTL and attempt; NULL for a port that is not ours or whose trace
 * is gone. */
static struct tcp_trace_job *tcp_tr_port_owner(struct tcp_tr_state *st, uint16_t port,
                                               int *ttl, int *attempt)
{
    if (port < TCP_TR_SRC_PORT_LO || port > TCP_TR_SRC_PORT_HI) return NULL;
    const struct tcp_tr_port *e = &st->ports[port - TCP_TR_SRC_PORT_LO];
    if (e->serial == 0) return NULL;
    for (int i = 0; i < TCP_TR_MAX_JOBS; i++) {
        struct tcp_trace_job *j = &st->jobs[i];
        if ((j->active || j->lingering) && j->serial == e->serial) {
            *ttl = e->ttl; *attempt = e->attempt;
            return j;
        }
    }
    return NULL;
}

/* Engine op: send attempt `attempt` of the SYN for `ttl`. */
static uint64_t tcp_tr_send(struct ps_tr *t, int ttl, int attempt, uint64_t now)
{
    (void)now;
    struct tcp_trace_job *job = (struct tcp_trace_job *)t->owner;
    uint8_t  buf[64];
    uint64_t sent = 0;
    if (job->af != AF_INET) return 0;   /* IPv6 TCP traceroute: not implemented */
    const uint16_t src_port = tcp_tr_port_take(job->st, job, ttl, attempt);
    uint32_t pkt_len = build_tcpv4_probe(buf, sizeof(buf), (uint8_t)ttl,
                                         (const struct sockaddr_in *)&job->dest_sa,
                                         &job->src4, src_port, (uint16_t)job->tcp_port,
                                         ((uint32_t)attempt << 8) | (uint32_t)ttl);
    if (pkt_len == 0) { ps_warn("tcp_traceroute: failed to build TCPv4 probe"); return 0; }
    ps_ctx_send_raw_ts(job->ctx, job->st->tcp_sock4, (uint8_t)ttl,
                       (const struct sockaddr *)&job->dest_sa, buf, pkt_len, &sent);
    ps_debug("tcp_traceroute: sent ttl=%d attempt=%d for job '%s' (src_port=%u)",
             ttl, attempt, job->job_id, src_port);
    return sent;
}

static void tcp_tr_publish_hop_op(struct ps_tr *t, int ttl, const struct ps_tr_hop *hop, int correction)
{
    struct tcp_trace_job *job = (struct tcp_trace_job *)t->owner;
    char hostname[NI_MAXHOST];
    if (hop->replied && hop->addr[0] != '\0') tcp_resolve_hostname(job->af, hop->addr, hostname, sizeof(hostname));
    else                                       hostname[0] = '\0';
    tcp_publish_hop(job->ctx, job, ttl, hop, hostname, correction);
}

static void tcp_tr_publish_complete_op(struct ps_tr *t, int reached, int hop_count, const char *reason)
{
    struct tcp_trace_job *job = (struct tcp_trace_job *)t->owner;
    tcp_publish_complete(job->ctx, job, reached, hop_count, reason);
}

/* Engine op: one echo ping to a hop that answered, on our ICMP socket. */
static uint64_t tcp_tr_send_ping(struct ps_tr *t, const char *addr, uint64_t now)
{
    (void)now;
    struct tcp_trace_job *job = (struct tcp_trace_job *)t->owner;
    struct tcp_tr_state *st = (struct tcp_tr_state *)job->ctx->userdata;
    return ps_trace_ping_send(job->ctx, job->af == AF_INET ? st->icmp_sock4 : st->icmp_sock6, job->af, addr);
}

/* Engine op: ping results and MPLS segments, after the trace ended. */
static void tcp_tr_publish_analysis(struct ps_tr *t)
{
    struct tcp_trace_job *job = (struct tcp_trace_job *)t->owner;
    ps_trace_analysis_publish(job->ctx, t, job->job_id, job->destination, job->dest_addr_str);
}

static const struct ps_tr_ops tcp_tr_ops = {
    .send             = tcp_tr_send,
    .publish_hop      = tcp_tr_publish_hop_op,
    .publish_complete = tcp_tr_publish_complete_op,
    .send_ping        = tcp_tr_send_ping,
    .publish_analysis = tcp_tr_publish_analysis,
};

static void tcp_tr_reap(struct tcp_trace_job *tj, uint64_t now)
{
    if (tj->active && tj->tr.done) { tj->active = 0; tj->lingering = 1; }
    if (tj->lingering && !ps_tr_alive(&tj->tr, now)) memset(tj, 0, sizeof(*tj));
}

/* ------------------------------------------------------------------ */
/* Module callbacks                                                     */
/* ------------------------------------------------------------------ */

static int tcp_tr_init(ps_module_ctx_t *ctx)
{
    struct tcp_tr_state *st = calloc(1, sizeof(*st));
    if (!st) {
        ps_error("tcp_traceroute: out of memory");
        return -1;
    }

    /* Start the rotation somewhere new each run: a restarted agent must not
     * go straight back to the ports it used a minute ago. */
    st->next_port  = (uint32_t)(ps_platform_wall_usec() ^ ((uint64_t)getpid() << 7)) % TCP_TR_SRC_PORT_SPAN;
    st->tcp_sock4  = -1;
    st->tcp_sock6  = -1;
    st->icmp_sock4 = -1;
    st->icmp_sock6 = -1;

    /* TCP raw socket for sending SYN probes (IPv4) */
    /* Only our source-port range: on Linux a raw TCP socket otherwise gets a
     * copy of every inbound TCP segment (the SSH tunnel included). */
    st->tcp_sock4 = ps_ctx_create_raw_socket_ex(ctx, AF_INET, IPPROTO_TCP, PS_RAW_SOCK_DPORT_FILTER,
                                                TCP_TR_SRC_PORT_LO, TCP_TR_SRC_PORT_HI);
    if (st->tcp_sock4 < 0) {
        ps_warn("tcp_traceroute: could not create IPv4 TCP raw socket (handle=%d)",
                st->tcp_sock4);
    } else {
        ps_info("tcp_traceroute: IPv4 TCP raw socket handle=%d", st->tcp_sock4);
    }

    /* ICMP raw socket for receiving Time Exceeded replies (IPv4) */
    st->icmp_sock4 = ctx->create_raw_socket(ctx, AF_INET, IPPROTO_ICMP);
    if (st->icmp_sock4 < 0) {
        ps_warn("tcp_traceroute: could not create IPv4 ICMP raw socket (handle=%d)",
                st->icmp_sock4);
    } else {
        ps_info("tcp_traceroute: IPv4 ICMP raw socket handle=%d", st->icmp_sock4);
    }

    /* ICMPv6 raw socket for receiving replies (IPv6) */
    st->icmp_sock6 = ctx->create_raw_socket(ctx, AF_INET6, 58 /* IPPROTO_ICMPV6 */);
    if (st->icmp_sock6 < 0) {
        ps_warn("tcp_traceroute: could not create IPv6 ICMPv6 raw socket (handle=%d)",
                st->icmp_sock6);
    } else {
        ps_info("tcp_traceroute: IPv6 ICMPv6 raw socket handle=%d", st->icmp_sock6);
    }

    ctx->userdata = st;
    ps_info("tcp_traceroute: initialized");
    return 0;
}

static void tcp_tr_shutdown(ps_module_ctx_t *ctx)
{
    struct tcp_tr_state *st = (struct tcp_tr_state *)ctx->userdata;
    if (st) ps_tcpcap_close(ctx, &st->cap);
    free(ctx->userdata);
    ctx->userdata = NULL;
    ps_info("tcp_traceroute: shutdown");
}

static int tcp_tr_on_job(ps_module_ctx_t *ctx, const struct ps_job *job)
{
    struct tcp_tr_state *st = (struct tcp_tr_state *)ctx->userdata;
    if (!st) return -1;

    /* Only handle tcp method */
    if (job->method[0] == '\0' || strcmp(job->method, "tcp") != 0) {
        return 0;  /* not for us */
    }

    struct tcp_trace_job *tj = tcp_find_free_job(st);
    if (!tj) {
        ps_warn("tcp_traceroute: all %d job slots busy, dropping job '%s'",
                TCP_TR_MAX_JOBS, job->job_id);
        return -1;
    }

    /* Determine job index (needed for src port) */
    int job_index = (int)(tj - st->jobs);

    /* Resolve destination */
    int af_hint = AF_UNSPEC;
    if (job->af == 6) af_hint = AF_INET6;
    else if (job->af == 4) af_hint = AF_INET;

    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = af_hint;
    hints.ai_socktype = SOCK_RAW;

    int rc = getaddrinfo(job->destination, NULL, &hints, &res);
    if (rc != 0) {
        ps_warn("tcp_traceroute: getaddrinfo('%s') failed: %s",
                job->destination, gai_strerror(rc));
        return -1;
    }

    memset(tj, 0, sizeof(*tj));
    tj->job_index = job_index;
    tj->af = res->ai_family;
    memcpy(&tj->dest_sa, res->ai_addr, res->ai_addrlen);
    tj->dest_sa_len = res->ai_addrlen;

    if (tj->af == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&tj->dest_sa;
        inet_ntop(AF_INET, &sin->sin_addr, tj->dest_addr_str, sizeof(tj->dest_addr_str));
    } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&tj->dest_sa;
        inet_ntop(AF_INET6, &sin6->sin6_addr, tj->dest_addr_str, sizeof(tj->dest_addr_str));
    }

    freeaddrinfo(res);

    /* Check we have the right send socket */
    if (tj->af == AF_INET && st->tcp_sock4 < 0) {
        ps_warn("tcp_traceroute: no IPv4 TCP socket for job '%s'", job->job_id);
        return -1;
    }
    if (tj->af == AF_INET6) {
        ps_warn("tcp_traceroute: IPv6 TCP traceroute not yet supported for job '%s'",
                job->job_id);
        return -1;
    }

    strncpy(tj->job_id,     job->job_id,     sizeof(tj->job_id) - 1);
    strncpy(tj->destination, job->destination, sizeof(tj->destination) - 1);
    tj->max_hops = job->max_hops > 0 ? job->max_hops : TCP_TR_DEFAULT_HOPS;
    tj->tcp_port = job->tcp_port > 0 ? job->tcp_port : TCP_TR_DEFAULT_PORT;
    if (tj->max_hops > PS_TR_MAX_TTL) tj->max_hops = PS_TR_MAX_TTL;
    if (tcp_tr_learn_src4((const struct sockaddr_in *)&tj->dest_sa,
                          (uint16_t)tj->tcp_port, &tj->src4) != 0)
        ps_warn("tcp_traceroute: could not learn source address toward %s; "
                "SYN checksum will be wrong and the destination may not answer",
                tj->dest_addr_str);
    else
        ps_tcpcap_open_for_src(ctx, &st->cap, "tcp_traceroute", tj->src4.s_addr,
                               TCP_TR_SRC_PORT_LO, TCP_TR_SRC_PORT_HI);
    tj->ctx      = ctx;
    tj->st       = st;
    if (++st->next_serial == 0) st->next_serial = 1;
    tj->serial   = st->next_serial;
    tj->active   = 1;

    ps_info("tcp_traceroute: starting job '%s' -> '%s' (%s) max_hops=%d tcp_port=%d af=%s",
            tj->job_id, tj->destination, tj->dest_addr_str, tj->max_hops, tj->tcp_port,
            tj->af == AF_INET ? "IPv4" : "IPv6");

    ps_tr_start(&tj->tr, &tcp_tr_ops, tj, tj->af, tj->dest_addr_str, tj->max_hops, ps_tr_now());
    ps_tr_set_hop_wait(&tj->tr, job->hop_wait_ms);
    ps_tr_set_hop_ping(&tj->tr, job->hop_ping);
    tcp_tr_reap(tj, ps_tr_now());
    return 0;
}

/* One reply packet (starting at its IPv4 header): an ICMP error quoting our
 * SYN (from_tcp = 0) or a TCP segment from the destination (from_tcp = 1). */
static void tcp_tr_handle_reply(struct tcp_tr_state *st, const uint8_t *pkt, uint32_t len,
                                int from_tcp, uint64_t rx, uint64_t now)
{
    struct tcp_parse_result pr;
    uint32_t seq;
    enum ps_tr_kind kind;
    if (!from_tcp) {
        /* ICMP error quoting our SYN: TTL and attempt from its sequence. */
        pr = parse_icmp_time_exceeded_v4(pkt, len);
        if (!pr.valid) return;
        seq  = pr.hop_seq;
        kind = pr.is_unreach ? PS_TR_KIND_UNREACH : PS_TR_KIND_TIME_EXCEEDED;
    } else {
        /* SYN-ACK / RST from the destination acknowledging seq + 1. Any
         * other RST/SYN-ACK to our ports is ignored. */
        pr = parse_tcp_reply_v4(pkt, len);
        if (!pr.valid || !pr.has_ack) return;
        seq  = pr.ack - 1u;
        kind = PS_TR_KIND_DEST;
    }
    /* The port names the probe; the sequence number must agree with it (a
     * stray segment, or a reply to a probe whose port has since been reused). */
    int ttl = 0, attempt = 0;
    struct tcp_trace_job *tj = tcp_tr_port_owner(st, pr.job_src_port, &ttl, &attempt);
    if (!tj || tj->af != AF_INET) return;
    if (seq != (((uint32_t)attempt << 8) | (uint32_t)ttl)) return;
    if (ttl < 1 || attempt >= PS_TR_MAX_ATTEMPTS) return;
    if (kind == PS_TR_KIND_DEST && strcmp(pr.src_addr, tj->dest_addr_str) != 0) return;
    if (kind != PS_TR_KIND_DEST && pr.inner_dst[0] && strcmp(pr.inner_dst, tj->dest_addr_str) != 0) return;

    /* Everything else the reply says rides on the hop: reply TTL, quoted
     * TTL and ICMP extensions of an error; flags, window and options of the
     * destination's SYN-ACK / RST. The source address is known here, so a
     * rewritten source in the quote (NAT) shows too. */
    struct ps_probe_sent sent;
    memset(&sent, 0, sizeof(sent));
    sent.tos_known = 1;
    snprintf(sent.dst, sizeof(sent.dst), "%s", tj->dest_addr_str);
    if (tj->src4.s_addr != 0) inet_ntop(AF_INET, &tj->src4, sent.src, sizeof(sent.src));
    struct ps_reply_meta meta;
    ps_reply_meta_parse(AF_INET, pkt, len, &sent, &meta);

    if (ps_tr_on_reply_meta(&tj->tr, ttl, attempt, kind, pr.src_addr,
                            kind == PS_TR_KIND_DEST ? -1 : pr.icmp_type,
                            kind == PS_TR_KIND_DEST ? 0 : pr.icmp_code, &meta, rx, now))
        tcp_tr_reap(tj, now);
}

static void tcp_tr_on_response(ps_module_ctx_t *ctx, const uint8_t *pkt,
                                uint32_t len, uint64_t ts_usec, int socket_id)
{
    struct tcp_tr_state *st = (struct tcp_tr_state *)ctx->userdata;
    if (!st) return;
    const uint64_t now = ps_tr_now();
    const uint64_t rx  = ts_usec ? ts_usec : now;
    /* An answer to a hop ping belongs to the ping cache, not to a trace. */
    if (socket_id == st->icmp_sock4 && ps_trace_ping_on_packet(AF_INET, pkt, len, rx)) return;
    if (socket_id == st->icmp_sock6 && st->icmp_sock6 >= 0) { (void)ps_trace_ping_on_packet(AF_INET6, pkt, len, rx); return; }
    if (socket_id == st->icmp_sock4)     tcp_tr_handle_reply(st, pkt, len, 0, rx, now);
    else if (socket_id == st->tcp_sock4) tcp_tr_handle_reply(st, pkt, len, 1, rx, now);
}

/* A frame from one of our captures: strip the link header and treat the TCP
 * segment like one read from the raw socket. ts_usec is the worker's wall
 * clock (PACKET_DATA), mapped onto the engine's clock by its age. */
static void tcp_tr_on_packet(ps_module_ctx_t *ctx, const uint8_t *pkt,
                             uint32_t len, uint64_t ts_usec, int handle_id)
{
    struct tcp_tr_state *st = (struct tcp_tr_state *)ctx->userdata;
    if (!st) return;
    uint32_t ip_len = 0;
    const uint8_t *ip = ps_tcpcap_ipv4(&st->cap, handle_id, pkt, len, &ip_len);
    if (!ip) return;

    const uint64_t now = ps_tr_now();
    uint64_t rx = ps_priv_wall_to_mono(ts_usec, ps_platform_wall_usec(), now);
    tcp_tr_handle_reply(st, ip, ip_len, 1, rx ? rx : now, now);
}

static void tcp_tr_tick(ps_module_ctx_t *ctx, uint64_t now_usec)
{
    struct tcp_tr_state *st = (struct tcp_tr_state *)ctx->userdata;
    if (!st) return;
    (void)now_usec;
    const uint64_t now = ps_tr_now();
    for (int i = 0; i < TCP_TR_MAX_JOBS; i++) {
        struct tcp_trace_job *tj = &st->jobs[i];
        if (!tj->active && !tj->lingering) continue;
        ps_tr_tick(&tj->tr, now);
        tcp_tr_reap(tj, now);
    }
}

/* ------------------------------------------------------------------ */
/* Module definition                                                    */
/* ------------------------------------------------------------------ */

#ifndef PS_TCP_TRACEROUTE_TESTING

const ps_module_t ps_tcp_traceroute_module = {
    .name        = "tcp_traceroute",
    .description = "Dual-stack TCP SYN traceroute",
    .version     = "1.0",
    .flags       = PS_MOD_ACTIVE | PS_MOD_NEEDS_RAW | PS_MOD_NEEDS_PCAP,

    .init        = tcp_tr_init,
    .shutdown    = tcp_tr_shutdown,
    .on_packet   = tcp_tr_on_packet,
    .on_job      = tcp_tr_on_job,
    .on_response = tcp_tr_on_response,
    .tick        = tcp_tr_tick,
};

#endif /* PS_TCP_TRACEROUTE_TESTING */
