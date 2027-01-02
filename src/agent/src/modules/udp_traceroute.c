/*
 * udp_traceroute.c — Dual-stack UDP traceroute module for PacketSonde Agent
 *
 * UDP probes to a high port with incrementing TTL. Intermediate routers
 * return ICMP Time Exceeded. The destination returns ICMP Port Unreachable.
 *
 * One flow per trace (Paris style): every probe of a trace has the same
 * 5-tuple -- source port 0x5053 ("PS") + job slot, destination port 33434 --
 * so per-flow load balancers (ECMP) send all TTLs down one path. The classic
 * scheme (destination port = 33434 + hop) makes each TTL its own flow: where
 * two branches differ in length, alternate TTLs land on different branches
 * and the trace shows a router twice and skips its neighbour.
 *
 * Probe identification: the TTL and the attempt are coded in the UDP length
 * (udp_tr_len). The length is not part of the ECMP hash, is inside the 8
 * bytes of transport header every ICMP error quotes, and comes back intact
 * through NAT and NAT64 (464XLAT) -- the IP id does not survive NAT64, and a
 * NAT may rewrite the checksum.
 * Payload: 2-byte job_index + 2-byte attempt, then zero padding.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "packetsonde/module_api.h"
#include "json.h"
#include "rdns.h"
#include "log.h"
#include "platform/platform.h"
#include "trace_engine.h"
#include "trace_analysis.h"

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */

#define UDP_TR_MAX_JOBS      64
#define UDP_TR_SRC_PORT      0x5053              /* "PS": base source port; job slot i uses
                                                  * UDP_TR_SRC_PORT + i so replies identify
                                                  * the job (review H7) */
#define UDP_TR_MAX_HOPS      PS_TR_MAX_TTL       /* engine history depth */
#define UDP_TR_PAYLOAD       4                   /* + padding that codes TTL and attempt */
#define UDP_TR_DST_PORT      33434               /* every probe: one flow per trace */
#define UDP_TR_MAX_UDP_LEN   (8 + UDP_TR_PAYLOAD + UDP_TR_MAX_HOPS * PS_TR_MAX_ATTEMPTS)
#define UDP_TR_DEFAULT_HOPS  30

/* ICMP type/code values */
#define ICMP_TYPE_TIME_EXCEEDED      11
#define ICMP_TYPE_DEST_UNREACHABLE   3
#define ICMP_CODE_PORT_UNREACHABLE   3

#define ICMPV6_TYPE_TIME_EXCEEDED    3
#define ICMPV6_TYPE_DEST_UNREACHABLE 1
#define ICMPV6_CODE_PORT_UNREACHABLE 4

/* ------------------------------------------------------------------ */
/* Structures                                                           */
/* ------------------------------------------------------------------ */

/* One trace. All probes go to dst port 33434 from the job's own source port;
 * the TTL and the attempt number are carried in the UDP length (udp_tr_len),
 * which ICMP errors quote back. TTL scheduling,
 * retries, the dead gap and late-reply corrections are the shared trace
 * engine's (trace_engine.h). */
struct udp_trace_job {
    int      active;
    int      lingering;             /* finished; slot kept for late replies */
    int      job_index;             /* slot index — embedded in probe payload */
    char     job_id[64];
    char     destination[256];      /* original destination string */
    char     dest_addr_str[64];     /* resolved numeric address */
    int      max_hops;
    int      af;                    /* AF_INET or AF_INET6 */

    struct sockaddr_storage dest_sa;
    socklen_t               dest_sa_len;

    uint16_t src_port;              /* per-job source port: UDP_TR_SRC_PORT + slot */
    ps_module_ctx_t *ctx;
    struct udp_tr_state *st;
    struct ps_tr tr;
};

struct udp_tr_state {
    int            send_sock4;   /* IPv4 UDP raw send socket (IP_HDRINCL) */
    int            recv_sock4;   /* IPv4 ICMP raw recv socket */
    int            send_sock6;   /* IPv6 UDP raw send socket */
    int            recv_sock6;   /* IPv6 ICMPv6 raw recv socket */
    struct udp_trace_job jobs[UDP_TR_MAX_JOBS];
};

/* ------------------------------------------------------------------ */
/* Probe identity in the UDP length                                     */
/* ------------------------------------------------------------------ */

/* UDP length (header + payload) of attempt `attempt` (0-based) for `ttl`. */
static uint16_t udp_tr_len(int ttl, int attempt)
{
    return (uint16_t)(8 + UDP_TR_PAYLOAD + (ttl - 1) * PS_TR_MAX_ATTEMPTS + attempt);
}

/* Inverse of udp_tr_len. Returns 0 if `len` is not a length we send. */
static int udp_tr_decode(uint16_t len, int *ttl, int *attempt)
{
    if (len < 8 + UDP_TR_PAYLOAD || len >= UDP_TR_MAX_UDP_LEN) return 0;
    const int code = len - 8 - UDP_TR_PAYLOAD;
    *ttl     = code / PS_TR_MAX_ATTEMPTS + 1;
    *attempt = code % PS_TR_MAX_ATTEMPTS;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Checksum                                                             */
/* ------------------------------------------------------------------ */

static uint16_t udp_checksum_generic(const uint8_t *data, size_t len)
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
 * Compute UDP checksum over IPv4 pseudo-header + UDP header + payload.
 * Pseudo-header: src_ip(4) + dst_ip(4) + zero(1) + proto=17(1) + udp_len(2)
 */
static uint16_t udp_checksum_v4(const struct in_addr *src,
                                  const struct in_addr *dst,
                                  const uint8_t *udp_hdr, uint16_t udp_len)
{
    uint32_t sum = 0;
    size_t i;

    /* Pseudo-header: src address */
    const uint8_t *src_b = (const uint8_t *)src;
    for (i = 0; i < 4; i += 2) {
        uint16_t w;
        memcpy(&w, src_b + i, 2);
        sum += w;
    }
    /* Pseudo-header: dst address */
    const uint8_t *dst_b = (const uint8_t *)dst;
    for (i = 0; i < 4; i += 2) {
        uint16_t w;
        memcpy(&w, dst_b + i, 2);
        sum += w;
    }
    /* Pseudo-header: zero + proto(17) + udp_len */
    sum += htons(17);
    sum += htons(udp_len);

    /* UDP header + data */
    for (i = 0; i + 1 < (size_t)udp_len; i += 2) {
        uint16_t w;
        memcpy(&w, udp_hdr + i, 2);
        sum += w;
    }
    if (udp_len & 1)
        sum += (uint16_t)udp_hdr[udp_len - 1];

    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)(~sum);
}

/* ------------------------------------------------------------------ */
/* Probe building                                                        */
/* ------------------------------------------------------------------ */

/*
 * Build an IPv4 UDP probe with IP_HDRINCL:
 *   [20-byte IP header][8-byte UDP header][payload: 4 bytes + padding]
 *
 * Returns the total length (20 + udp_tr_len(ttl, attempt)), or 0 on error.
 */
static uint32_t build_udpv4_probe(uint8_t *buf, size_t bufsz,
                                   uint8_t ttl,
                                   const struct sockaddr_in *dst,
                                   uint16_t job_index,
                                   uint16_t probe_index,
                                   uint16_t src_port)
{
    /* probe_index = attempt. The payload is padded so the quoted UDP length
     * identifies the TTL and the attempt. */
    const uint16_t udp_total = udp_tr_len(ttl, probe_index);
    if (bufsz < (size_t)(20 + udp_total)) return 0;
    const uint16_t ip_total  = 20 + udp_total;
    const uint16_t dst_port  = UDP_TR_DST_PORT;

    /* IP header (20 bytes) */
    struct ip *iph = (struct ip *)buf;
    memset(iph, 0, 20);
    iph->ip_v   = 4;
    iph->ip_hl  = 5;
#ifdef __APPLE__
    iph->ip_len = ip_total;
#else
    iph->ip_len = htons(ip_total);
#endif
    iph->ip_ttl = ttl;
    iph->ip_p   = IPPROTO_UDP;
    iph->ip_dst = dst->sin_addr;
    /* ip_src left 0 — kernel fills */
    /* ip_sum left 0 — kernel fills when IP_HDRINCL set */

    /* UDP header (8 bytes) at offset 20 */
    uint8_t *udp = buf + 20;
    uint16_t sp = htons(src_port);
    uint16_t dp = htons(dst_port);
    uint16_t ul = htons(udp_total);
    memcpy(udp + 0, &sp, 2);
    memcpy(udp + 2, &dp, 2);
    memcpy(udp + 4, &ul, 2);
    udp[6] = 0;  /* checksum placeholder hi */
    udp[7] = 0;  /* checksum placeholder lo */

    /* 4-byte payload at offset 28 */
    uint8_t *payload = buf + 28;
    uint16_t ji = htons(job_index);
    uint16_t pi = htons(probe_index);
    memcpy(payload + 0, &ji, 2);
    memcpy(payload + 2, &pi, 2);
    memset(payload + UDP_TR_PAYLOAD, 0, (size_t)(udp_total - 8 - UDP_TR_PAYLOAD));

    /*
     * UDP checksum: we don't know the outgoing address here (the kernel
     * fills ip_src), so the checksum is left 0 = "not computed", which
     * RFC 768 permits over IPv4. Replies are matched on the quoted ports
     * and UDP length, not the checksum.
     */
    /* Leave checksum at 0 (disabled) */

    return ip_total;
}

/*
 * Build an IPv6 UDP probe.
 * For IPv6 raw sockets (IPPROTO_UDP) without IP_HDRINCL, we send only the
 * UDP header + payload. The kernel adds the IPv6 header and
 * handles TTL via IPV6_UNICAST_HOPS (set in send_raw via the ttl parameter).
 *
 * Returns udp_tr_len(hop, attempt) on success, 0 on error.
 */
static uint32_t build_udpv6_probe(uint8_t *buf, size_t bufsz,
                                   int hop,
                                   uint16_t job_index,
                                   uint16_t probe_index,
                                   uint16_t src_port)
{
    const uint16_t udp_total = udp_tr_len(hop, probe_index);   /* TTL + attempt padding */
    if (bufsz < udp_total) return 0;
    const uint16_t dst_port  = UDP_TR_DST_PORT;

    uint16_t sp = htons(src_port);
    uint16_t dp = htons(dst_port);
    uint16_t ul = htons(udp_total);
    memcpy(buf + 0, &sp, 2);
    memcpy(buf + 2, &dp, 2);
    memcpy(buf + 4, &ul, 2);
    buf[6] = 0;   /* checksum hi */
    buf[7] = 0;   /* checksum lo: zero here; RFC 8200 forbids a zero UDP checksum over IPv6, so
                   * the priv worker sets IPV6_CHECKSUM (offset 6) on v6 UDP raw sockets and the
                   * kernel fills it in. */

    /* 4-byte payload */
    uint16_t ji = htons(job_index);
    uint16_t pi = htons(probe_index);
    memcpy(buf + 8,  &ji, 2);
    memcpy(buf + 10, &pi, 2);
    memset(buf + 12, 0, (size_t)(udp_total - 12));

    return udp_total;
}

/* ------------------------------------------------------------------ */
/* Parse helpers                                                        */
/* ------------------------------------------------------------------ */

struct udp_parse_result {
    int      valid;
    int      is_time_exceeded;    /* 1 = TTL expired, 0 = port unreachable (dest reached) */
    int      is_unreach_other;    /* 1 = dest-unreachable other than port-unreachable
                                   *     (net/host/admin-prohibited): path ends here */
    uint8_t  icmp_type;
    uint8_t  icmp_code;
    char     inner_dst[64];       /* original probe destination from the quoted header */
    uint16_t src_port;            /* from embedded inner UDP header */
    uint16_t dst_port;            /* from embedded inner UDP header */
    uint16_t udp_len;             /* from embedded inner UDP header (TTL + attempt) */
    char     src_addr[64];        /* source address of the ICMP response */
};

/*
 * Parse a raw IPv4 ICMP Time Exceeded or Destination Unreachable (Port Unreach)
 * response. pkt points to the outer IP header.
 *
 * Structure:
 *   [outer IP hdr][ICMP hdr (8)][inner IP hdr][inner UDP hdr (8)][inner payload]
 */
static struct udp_parse_result parse_udpv4_icmp_response(const uint8_t *pkt,
                                                          uint32_t len)
{
    struct udp_parse_result res;
    memset(&res, 0, sizeof(res));

    if (len < 20) return res;

    /* Outer IP header */
    int ip_hl = (pkt[0] & 0x0f) * 4;
    if ((uint32_t)ip_hl > len) return res;

    /* Source address of the outer IP header (the router/dest responding) */
    struct in_addr src_ip;
    memcpy(&src_ip, pkt + 12, 4);
    inet_ntop(AF_INET, &src_ip, res.src_addr, sizeof(res.src_addr));

    const uint8_t *icmp = pkt + ip_hl;
    uint32_t icmp_len = len - (uint32_t)ip_hl;

    if (icmp_len < 8) return res;

    uint8_t type = icmp[0];
    uint8_t code = icmp[1];

    int is_time_exceeded   = (type == ICMP_TYPE_TIME_EXCEEDED && code == 0);
    int is_port_unreachable = (type == ICMP_TYPE_DEST_UNREACHABLE &&
                               code == ICMP_CODE_PORT_UNREACHABLE);
    int is_unreach_other    = (type == ICMP_TYPE_DEST_UNREACHABLE && !is_port_unreachable);

    if (!is_time_exceeded && !is_port_unreachable && !is_unreach_other) return res;

    /*
     * Embedded original packet starts at icmp+8.
     * Need: inner IP header (>= 20) + inner UDP header (8)
     */
    if (icmp_len < 8 + 20 + 8) return res;

    const uint8_t *inner_ip = icmp + 8;
    int inner_hl = (inner_ip[0] & 0x0f) * 4;
    if ((uint32_t)(8 + inner_hl + 8) > icmp_len) return res;

    /* Inner protocol must be UDP */
    if (inner_ip[9] != IPPROTO_UDP) return res;

    struct in_addr inner_dst;
    memcpy(&inner_dst, inner_ip + 16, 4);
    inet_ntop(AF_INET, &inner_dst, res.inner_dst, sizeof(res.inner_dst));

    const uint8_t *inner_udp = inner_ip + inner_hl;

    uint16_t sp, dp;
    memcpy(&sp, inner_udp + 0, 2);
    memcpy(&dp, inner_udp + 2, 2);
    res.src_port = ntohs(sp);
    res.dst_port = ntohs(dp);
    uint16_t ul;
    memcpy(&ul, inner_udp + 4, 2);
    res.udp_len = ntohs(ul);

    res.is_time_exceeded  = is_time_exceeded ? 1 : 0;
    res.is_unreach_other = is_unreach_other;
    res.icmp_type = type;
    res.icmp_code = code;
    res.valid = 1;
    return res;
}

/*
 * Parse a raw ICMPv6 Time Exceeded or Destination Unreachable (Port Unreach)
 * response. On ICMPv6 raw sockets the kernel strips the outer IPv6 header on
 * Linux; on macOS the full IPv6 packet may be present.
 *
 * We attempt both: if the first byte looks like an IPv6 header (version == 6),
 * we skip the 40-byte header first.
 *
 * src_addr is set to "unknown" — the caller fills it from socket ancillary data.
 */
static struct udp_parse_result parse_udpv6_icmp_response(const uint8_t *pkt,
                                                          uint32_t len)
{
    struct udp_parse_result res;
    memset(&res, 0, sizeof(res));
    snprintf(res.src_addr, sizeof(res.src_addr), "unknown");

    const uint8_t *icmp6 = pkt;
    uint32_t icmp6_len   = len;

    /* If the packet starts with an IPv6 header (version=6), skip it */
    if (len >= 40 && (pkt[0] >> 4) == 6) {
        /* Extract source address from IPv6 header bytes 8..23 */
        struct in6_addr src6;
        memcpy(&src6, pkt + 8, 16);
        inet_ntop(AF_INET6, &src6, res.src_addr, sizeof(res.src_addr));
        icmp6     = pkt + 40;
        icmp6_len = len - 40;
    }

    if (icmp6_len < 8) return res;

    uint8_t type = icmp6[0];
    uint8_t code = icmp6[1];

    int is_time_exceeded    = (type == ICMPV6_TYPE_TIME_EXCEEDED && code == 0);
    int is_port_unreachable = (type == ICMPV6_TYPE_DEST_UNREACHABLE &&
                               code == ICMPV6_CODE_PORT_UNREACHABLE);
    int is_unreach_other    = (type == ICMPV6_TYPE_DEST_UNREACHABLE && !is_port_unreachable);

    if (!is_time_exceeded && !is_port_unreachable && !is_unreach_other) return res;

    /*
     * Embedded original packet: 4-byte ICMPv6 header + 4 unused +
     * 40-byte inner IPv6 header + 8-byte inner UDP header
     */
    if (icmp6_len < 8 + 40 + 8) return res;

    const uint8_t *inner_ip6 = icmp6 + 8;

    /* Inner next-header must be UDP (17) — at IPv6 header offset 6 */
    if (inner_ip6[6] != IPPROTO_UDP) return res;

    struct in6_addr inner_dst6;
    memcpy(&inner_dst6, inner_ip6 + 24, 16);
    inet_ntop(AF_INET6, &inner_dst6, res.inner_dst, sizeof(res.inner_dst));

    const uint8_t *inner_udp = inner_ip6 + 40;

    uint16_t sp, dp;
    memcpy(&sp, inner_udp + 0, 2);
    memcpy(&dp, inner_udp + 2, 2);
    res.src_port = ntohs(sp);
    res.dst_port = ntohs(dp);
    uint16_t ul;
    memcpy(&ul, inner_udp + 4, 2);
    res.udp_len = ntohs(ul);

    res.is_time_exceeded  = is_time_exceeded ? 1 : 0;
    res.is_unreach_other = is_unreach_other;
    res.icmp_type = type;
    res.icmp_code = code;
    res.valid = 1;
    return res;
}

/* ------------------------------------------------------------------ */
/* Publishing                                                           */
/* ------------------------------------------------------------------ */

static void udp_publish_hop(ps_module_ctx_t *ctx,
                             const struct udp_trace_job *job,
                             int hop_number, const struct ps_tr_hop *hop,
                             const char *hostname, int correction)
{
    char buf[PS_TR_HOP_JSON_MAX];
    int n = ps_tr_hop_json(buf, sizeof(buf), job->job_id, job->destination, job->dest_addr_str,
                           job->af, hop_number, hop, hostname, "port_unreachable", correction);
    if (n > 0) ctx->publish(ctx, "traceroute.hop", buf, (uint32_t)n);
    else       ps_warn("udp_traceroute: JSON build failed for hop %d", hop_number);
}

static void udp_publish_complete(ps_module_ctx_t *ctx,
                                  const struct udp_trace_job *job,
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

static void udp_resolve_hostname(int af, const char *addr_str,
                         char *hostname_out, size_t hostname_len)
{
    /* Non-blocking: cached PTR name or the numeric address (review H4). */
    ps_rdns_lookup(af, addr_str, hostname_out, hostname_len);
}

/* ------------------------------------------------------------------ */
/* Job management and engine ops                                        */
/* ------------------------------------------------------------------ */

/* A free slot, else the lingering slot closest to expiry. */
static struct udp_trace_job *find_free_udp_job(struct udp_tr_state *st)
{
    struct udp_trace_job *linger = NULL;
    for (int i = 0; i < UDP_TR_MAX_JOBS; i++) {
        struct udp_trace_job *j = &st->jobs[i];
        if (!j->active && !j->lingering) return j;
        if (j->lingering && (!linger || j->tr.linger_until < linger->tr.linger_until)) linger = j;
    }
    return linger;
}

/* Engine op: send attempt `attempt` of the probe for `ttl`. */
static uint64_t udp_tr_send(struct ps_tr *t, int ttl, int attempt, uint64_t now)
{
    (void)now;
    struct udp_trace_job *job = (struct udp_trace_job *)t->owner;
    ps_module_ctx_t *ctx = job->ctx;
    struct udp_tr_state *st = job->st;
    uint8_t  buf[20 + UDP_TR_MAX_UDP_LEN];
    uint32_t pkt_len;
    uint64_t sent = 0;

    if (job->af == AF_INET) {
        pkt_len = build_udpv4_probe(buf, sizeof(buf), (uint8_t)ttl,
                                    (const struct sockaddr_in *)&job->dest_sa,
                                    (uint16_t)job->job_index, (uint16_t)attempt, job->src_port);
        if (pkt_len == 0) { ps_warn("udp_traceroute: failed to build UDPv4 probe"); return 0; }
        ps_ctx_send_raw_ts(ctx, st->send_sock4, (uint8_t)ttl,
                           (const struct sockaddr *)&job->dest_sa, buf, pkt_len, &sent);
    } else {
        pkt_len = build_udpv6_probe(buf, sizeof(buf), ttl,
                                    (uint16_t)job->job_index, (uint16_t)attempt, job->src_port);
        if (pkt_len == 0) { ps_warn("udp_traceroute: failed to build UDPv6 probe"); return 0; }
        ps_ctx_send_raw_ts(ctx, st->send_sock6, (uint8_t)ttl,
                           (const struct sockaddr *)&job->dest_sa, buf, pkt_len, &sent);
    }
    ps_debug("udp_traceroute: sent ttl=%d attempt=%d for job '%s' (udp_len=%d)",
             ttl, attempt, job->job_id, udp_tr_len(ttl, attempt));
    return sent;
}

/* Engine op: publish one hop. */
static void udp_tr_publish_hop_op(struct ps_tr *t, int ttl, const struct ps_tr_hop *hop, int correction)
{
    struct udp_trace_job *job = (struct udp_trace_job *)t->owner;
    char hostname[NI_MAXHOST];
    if (hop->replied && hop->addr[0] != '\0') udp_resolve_hostname(job->af, hop->addr, hostname, sizeof(hostname));
    else                                       hostname[0] = '\0';
    udp_publish_hop(job->ctx, job, ttl, hop, hostname, correction);
}

/* Engine op: the trace ended. */
static void udp_tr_publish_complete_op(struct ps_tr *t, int reached, int hop_count, const char *reason)
{
    struct udp_trace_job *job = (struct udp_trace_job *)t->owner;
    udp_publish_complete(job->ctx, job, reached, hop_count, reason);
}

/* Engine op: one echo ping to a hop that answered, on our ICMP socket. */
static uint64_t udp_tr_send_ping(struct ps_tr *t, const char *addr, uint64_t now)
{
    (void)now;
    struct udp_trace_job *job = (struct udp_trace_job *)t->owner;
    struct udp_tr_state *st = (struct udp_tr_state *)job->ctx->userdata;
    return ps_trace_ping_send(job->ctx, job->af == AF_INET ? st->recv_sock4 : st->recv_sock6, job->af, addr);
}

/* Engine op: ping results and MPLS segments, after the trace ended. */
static void udp_tr_publish_analysis(struct ps_tr *t)
{
    struct udp_trace_job *job = (struct udp_trace_job *)t->owner;
    ps_trace_analysis_publish(job->ctx, t, job->job_id, job->destination, job->dest_addr_str);
}

static const struct ps_tr_ops udp_tr_ops = {
    .send             = udp_tr_send,
    .publish_hop      = udp_tr_publish_hop_op,
    .publish_complete = udp_tr_publish_complete_op,
    .send_ping        = udp_tr_send_ping,
    .publish_analysis = udp_tr_publish_analysis,
};

/* A finished trace stops being `active` but keeps its slot (`lingering`)
 * while it can still take late replies; then the slot is freed. */
static void udp_tr_reap(struct udp_trace_job *tj, uint64_t now)
{
    if (tj->active && tj->tr.done) { tj->active = 0; tj->lingering = 1; }
    if (tj->lingering && !ps_tr_alive(&tj->tr, now)) memset(tj, 0, sizeof(*tj));
}

/* ------------------------------------------------------------------ */
/* Module callbacks                                                     */
/* ------------------------------------------------------------------ */

static int udp_tr_init(ps_module_ctx_t *ctx)
{
    struct udp_tr_state *st = calloc(1, sizeof(*st));
    if (!st) {
        ps_error("udp_traceroute: out of memory");
        return -1;
    }

    st->send_sock4 = -1;
    st->recv_sock4 = -1;
    st->send_sock6 = -1;
    st->recv_sock6 = -1;

    /* IPv4: raw UDP send socket (IP_HDRINCL) + raw ICMP recv socket */
    st->send_sock4 = ps_ctx_create_raw_socket_ex(ctx, AF_INET, IPPROTO_UDP, PS_RAW_SOCK_SEND_ONLY, 0, 0);
    if (st->send_sock4 < 0) {
        ps_warn("udp_traceroute: could not create IPv4 UDP send socket (handle=%d)",
                st->send_sock4);
    } else {
        ps_info("udp_traceroute: IPv4 UDP send socket handle=%d", st->send_sock4);
    }

    st->recv_sock4 = ctx->create_raw_socket(ctx, AF_INET, IPPROTO_ICMP);
    if (st->recv_sock4 < 0) {
        ps_warn("udp_traceroute: could not create IPv4 ICMP recv socket (handle=%d)",
                st->recv_sock4);
    } else {
        ps_info("udp_traceroute: IPv4 ICMP recv socket handle=%d", st->recv_sock4);
    }

    /* IPv6: raw UDP send socket + raw ICMPv6 recv socket */
    st->send_sock6 = ps_ctx_create_raw_socket_ex(ctx, AF_INET6, IPPROTO_UDP, PS_RAW_SOCK_SEND_ONLY, 0, 0);
    if (st->send_sock6 < 0) {
        ps_warn("udp_traceroute: could not create IPv6 UDP send socket (handle=%d)",
                st->send_sock6);
    } else {
        ps_info("udp_traceroute: IPv6 UDP send socket handle=%d", st->send_sock6);
    }

    st->recv_sock6 = ctx->create_raw_socket(ctx, AF_INET6, 58 /* IPPROTO_ICMPV6 */);
    if (st->recv_sock6 < 0) {
        ps_warn("udp_traceroute: could not create IPv6 ICMPv6 recv socket (handle=%d)",
                st->recv_sock6);
    } else {
        ps_info("udp_traceroute: IPv6 ICMPv6 recv socket handle=%d", st->recv_sock6);
    }

    ctx->userdata = st;
    ps_info("udp_traceroute: initialized");
    return 0;
}

static void udp_tr_shutdown(ps_module_ctx_t *ctx)
{
    free(ctx->userdata);
    ctx->userdata = NULL;
    ps_info("udp_traceroute: shutdown");
}

static int udp_tr_on_job(ps_module_ctx_t *ctx, const struct ps_job *job)
{
    struct udp_tr_state *st = (struct udp_tr_state *)ctx->userdata;
    if (!st) return -1;

    /* Only handle udp method */
    if (strcmp(job->method, "udp") != 0)
        return 0;  /* not for us */

    struct udp_trace_job *tj = find_free_udp_job(st);
    if (!tj) {
        ps_warn("udp_traceroute: all %d job slots busy, dropping job '%s'",
                UDP_TR_MAX_JOBS, job->job_id);
        return -1;
    }

    /* Resolve destination */
    int af_hint = AF_UNSPEC;
    if (job->af == 6)      af_hint = AF_INET6;
    else if (job->af == 4) af_hint = AF_INET;

    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = af_hint;
    hints.ai_socktype = SOCK_DGRAM;

    int rc = getaddrinfo(job->destination, NULL, &hints, &res);
    if (rc != 0) {
        ps_warn("udp_traceroute: getaddrinfo('%s') failed: %s",
                job->destination, gai_strerror(rc));
        return -1;
    }

    memset(tj, 0, sizeof(*tj));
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

    /* Check we have the required sockets */
    if (tj->af == AF_INET && (st->send_sock4 < 0 || st->recv_sock4 < 0)) {
        ps_warn("udp_traceroute: missing IPv4 sockets for job '%s'", job->job_id);
        return -1;
    }
    if (tj->af == AF_INET6 && (st->send_sock6 < 0 || st->recv_sock6 < 0)) {
        ps_warn("udp_traceroute: missing IPv6 sockets for job '%s'", job->job_id);
        return -1;
    }

    /* Compute job_index — slot index in jobs array */
    int slot = (int)(tj - st->jobs);
    tj->job_index = slot;
    /* Unique per active job: the quoted UDP header in every ICMP reply
     * carries it, so concurrent jobs no longer steal each other's hops. */
    tj->src_port  = (uint16_t)(UDP_TR_SRC_PORT + slot);

    strncpy(tj->job_id,      job->job_id,      sizeof(tj->job_id) - 1);
    strncpy(tj->destination, job->destination, sizeof(tj->destination) - 1);
    tj->max_hops = job->max_hops > 0 ? job->max_hops : UDP_TR_DEFAULT_HOPS;
    if (tj->max_hops > UDP_TR_MAX_HOPS) tj->max_hops = UDP_TR_MAX_HOPS;
    tj->active   = 1;
    tj->ctx      = ctx;
    tj->st       = st;

    ps_info("udp_traceroute: starting job '%s' -> '%s' (%s) max_hops=%d af=%s",
            tj->job_id, tj->destination, tj->dest_addr_str, tj->max_hops,
            tj->af == AF_INET ? "IPv4" : "IPv6");

    ps_tr_start(&tj->tr, &udp_tr_ops, tj, tj->af, tj->dest_addr_str, tj->max_hops, ps_tr_now());
    ps_tr_set_hop_wait(&tj->tr, job->hop_wait_ms);
    ps_tr_set_hop_ping(&tj->tr, job->hop_ping);
    udp_tr_reap(tj, ps_tr_now());
    return 0;
}

static void udp_tr_on_response(ps_module_ctx_t *ctx, const uint8_t *pkt,
                                uint32_t len, uint64_t ts_usec, int socket_id)
{
    struct udp_tr_state *st = (struct udp_tr_state *)ctx->userdata;
    if (!st) return;

    /* Only handle packets from our ICMP recv sockets */
    int resp_af = 0;
    if (socket_id == st->recv_sock4)      resp_af = AF_INET;
    else if (socket_id == st->recv_sock6) resp_af = AF_INET6;
    else return;

    /* An answer to a hop ping belongs to the ping cache, not to a trace. */
    if (ps_trace_ping_on_packet(resp_af, pkt, len, ts_usec ? ts_usec : ps_tr_now())) return;

    struct udp_parse_result pr;
    if (resp_af == AF_INET) {
        pr = parse_udpv4_icmp_response(pkt, len);
    } else {
        pr = parse_udpv6_icmp_response(pkt, len);
    }

    if (!pr.valid) return;

    /* Our probe signature: source port in our per-job range */
    if (pr.src_port < UDP_TR_SRC_PORT ||
        pr.src_port >= UDP_TR_SRC_PORT + UDP_TR_MAX_JOBS) return;

    /* TTL and attempt from the quoted UDP length. A quote we cannot decode
     * is dropped rather than guessed at: every probe of the trace has the
     * same ports, so nothing else says which TTL it answers. */
    if (pr.dst_port != UDP_TR_DST_PORT) return;
    int ttl = 0, attempt = -1;
    if (!udp_tr_decode(pr.udp_len, &ttl, &attempt)) return;

    const uint64_t now = ps_tr_now();
    const uint64_t rx  = ts_usec ? ts_usec : now;

    /* Identity is (source port, quoted destination); the engine checks the
     * TTL was probed and handles late replies. */
    struct udp_trace_job *tj = &st->jobs[pr.src_port - UDP_TR_SRC_PORT];
    if (!tj->active && !tj->lingering) return;
    if (tj->af != resp_af || pr.src_port != tj->src_port) return;
    if (pr.inner_dst[0] != '\0' && strcmp(pr.inner_dst, tj->dest_addr_str) != 0) return;

    enum ps_tr_kind kind = pr.is_time_exceeded ? PS_TR_KIND_TIME_EXCEEDED
                         : pr.is_unreach_other ? PS_TR_KIND_UNREACH : PS_TR_KIND_DEST;
    /* Everything else the reply says rides on the hop. */
    struct ps_probe_sent sent;
    memset(&sent, 0, sizeof(sent));
    sent.tos_known = 1;
    snprintf(sent.dst, sizeof(sent.dst), "%s", tj->dest_addr_str);
    struct ps_reply_meta meta;
    ps_reply_meta_parse(resp_af, pkt, len, &sent, &meta);

    if (ps_tr_on_reply_meta(&tj->tr, ttl, attempt, kind, pr.src_addr,
                            pr.icmp_type, pr.icmp_code, &meta, rx, now))
        udp_tr_reap(tj, now);
}

static void udp_tr_tick(ps_module_ctx_t *ctx, uint64_t now_usec)
{
    struct udp_tr_state *st = (struct udp_tr_state *)ctx->userdata;
    if (!st) return;
    (void)now_usec;
    const uint64_t now = ps_tr_now();

    for (int i = 0; i < UDP_TR_MAX_JOBS; i++) {
        struct udp_trace_job *tj = &st->jobs[i];
        if (!tj->active && !tj->lingering) continue;
        ps_tr_tick(&tj->tr, now);
        udp_tr_reap(tj, now);
    }
}

/* ------------------------------------------------------------------ */
/* Module definition                                                    */
/* ------------------------------------------------------------------ */

#ifndef PS_UDP_TRACEROUTE_TESTING

const ps_module_t ps_udp_traceroute_module = {
    .name        = "udp_traceroute",
    .description = "Dual-stack UDP traceroute (traditional Unix method)",
    .version     = "1.0",
    .flags       = PS_MOD_ACTIVE | PS_MOD_NEEDS_RAW,

    .init        = udp_tr_init,
    .shutdown    = udp_tr_shutdown,
    .on_packet   = NULL,
    .on_job      = udp_tr_on_job,
    .on_response = udp_tr_on_response,
    .tick        = udp_tr_tick,
};

#endif /* PS_UDP_TRACEROUTE_TESTING */
