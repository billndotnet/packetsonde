#ifndef PS_TRACE_ANALYSIS_H
#define PS_TRACE_ANALYSIS_H

/*
 * trace_analysis.h -- what a trace knows only after several replies: the
 * per-hop echo pings and the MPLS segments inferred from them. Shared by the
 * traceroute modules: the ping packet, the ping reply matcher, and the
 * traceroute.analysis payload.
 */

#include <stddef.h>
#include <stdint.h>

#include "trace_engine.h"
#include "packetsonde/module_api.h"

#define PS_TR_PING_ICMP_ID      0x5350    /* echo id of every hop ping ("SP") */
#define PS_TR_PING_LEN          16        /* ICMP header + 8 bytes */
#define PS_TR_ANALYSIS_JSON_MAX 16384

/* Build the traceroute.analysis payload. Returns its length, or <= 0. */
int ps_trace_analysis_json(const struct ps_tr *t, const char *job_id,
                           const char *destination, const char *dest_ip,
                           uint64_t now, char *buf, size_t cap);

/* Build an ICMP (AF_INET) or ICMPv6 (AF_INET6) echo request with id
 * PS_TR_PING_ICMP_ID. The ICMPv6 checksum is left to the kernel. Returns
 * the length, or 0 if it does not fit. */
int ps_trace_ping_build(int af, uint16_t seq, uint8_t *buf, size_t cap);

/* `pkt` as a module receives it (IPv4: outer header first; IPv6: the
 * worker's synthetic IPv6 header first). If it is an echo reply with id
 * PS_TR_PING_ICMP_ID, hand it to the ping cache and return 1 (it is nobody's
 * probe reply); else 0. */
int ps_trace_ping_on_packet(int af, const uint8_t *pkt, uint32_t len, uint64_t rx_usec);

/* Send one hop ping to `addr` on a module's ICMP / ICMPv6 raw socket
 * handle, with TTL 64. Returns the transport send stamp, or 0 if unknown
 * or not sent. */
uint64_t ps_trace_ping_send(ps_module_ctx_t *ctx, int sock, int af, const char *addr);

/* Build and publish traceroute.analysis for a finished trace. */
void ps_trace_analysis_publish(ps_module_ctx_t *ctx, const struct ps_tr *t, const char *job_id,
                               const char *destination, const char *dest_ip);

/* The "hop_ping" field of a traceroute.request payload: 0 if it is present
 * and false, else 1 (the default). */
int ps_trace_request_hop_ping(const char *payload);

#endif /* PS_TRACE_ANALYSIS_H */
