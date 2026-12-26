#ifndef PS_TCP_REPLY_CAPTURE_H
#define PS_TCP_REPLY_CAPTURE_H

/*
 * tcp_reply_capture.h -- read a destination's TCP replies from a capture.
 *
 * Modules that send raw SYNs (tcp_traceroute, tcp_probe) read the SYN-ACK /
 * RST from a raw TCP socket. That works on Linux. BSD kernels, macOS
 * included, never deliver inbound TCP segments to a raw socket, so there
 * the reply has to come from a capture on the outgoing interface, limited to
 * SYN / RST segments addressed to the module's own source-port range.
 *
 * A module keeps one struct ps_tcpcap, calls ps_tcpcap_open_for_src() when
 * it starts a job (the capture for an interface is opened once and kept),
 * and passes every on_packet frame to ps_tcpcap_ipv4(), which returns the
 * IPv4 packet if the frame came from one of its captures.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <ifaddrs.h>

#include "packetsonde/module_api.h"
#include "log.h"

#define PS_TCPCAP_MAX 4

struct ps_tcpcap {
    struct {
        char iface[32];
        int  handle;            /* pcap handle, -1 = open failed (not retried) */
    } caps[PS_TCPCAP_MAX];
    int n;
};

/* 1 where the raw TCP socket does not receive replies. */
static inline int ps_tcpcap_wanted(void)
{
#ifdef __linux__
    return 0;
#else
    return 1;
#endif
}

/* Name of the interface that owns local address `src` (network order).
 * Returns 0, or -1. */
static inline int ps_tcpcap_iface_of(uint32_t src, char *out, size_t outsz)
{
    struct ifaddrs *ifa0 = NULL;
    int rc = -1;
    if (src == 0 || getifaddrs(&ifa0) != 0) return -1;
    for (struct ifaddrs *ifa = ifa0; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr != src) continue;
        snprintf(out, outsz, "%s", ifa->ifa_name);
        rc = 0;
        break;
    }
    freeifaddrs(ifa0);
    return rc;
}

/* The capture handle for `iface`, opened on first use and kept: SYN / RST
 * segments to destination ports [port_lo, port_hi]. Returns the handle, or
 * -1 (no capture facility, no interface, table full, open failed). */
static inline int ps_tcpcap_for(ps_module_ctx_t *ctx, struct ps_tcpcap *tc, const char *who,
                                const char *iface, int port_lo, int port_hi)
{
    if (!ctx->open_pcap || !iface || !iface[0]) return -1;
    for (int i = 0; i < tc->n; i++)
        if (strcmp(tc->caps[i].iface, iface) == 0) return tc->caps[i].handle;
    if (tc->n >= PS_TCPCAP_MAX) return -1;

    char bpf[160];
    snprintf(bpf, sizeof(bpf),
             "tcp and dst portrange %d-%d and tcp[tcpflags] & (tcp-syn|tcp-rst) != 0",
             port_lo, port_hi);
    const int i = tc->n++;
    snprintf(tc->caps[i].iface, sizeof(tc->caps[i].iface), "%s", iface);
    tc->caps[i].handle = ctx->open_pcap(ctx, iface, bpf, 128);
    if (tc->caps[i].handle < 0) {
        tc->caps[i].handle = -1;
        ps_warn("%s: capture on %s failed; TCP replies of the destination will not be seen", who, iface);
    } else {
        ps_info("%s: reading TCP replies from a capture on %s (handle=%d, filter: %s)",
                who, iface, tc->caps[i].handle, bpf);
    }
    return tc->caps[i].handle;
}

/* Open (or reuse) the capture on the interface that owns `src`, where a
 * capture is needed at all. */
static inline void ps_tcpcap_open_for_src(ps_module_ctx_t *ctx, struct ps_tcpcap *tc, const char *who,
                                          uint32_t src, int port_lo, int port_hi)
{
    char iface[32];
    if (!ps_tcpcap_wanted()) return;
    if (ps_tcpcap_iface_of(src, iface, sizeof(iface)) != 0) return;
    (void)ps_tcpcap_for(ctx, tc, who, iface, port_lo, port_hi);
}

/* If `handle_id` is one of our captures and the frame holds an IPv4 packet
 * of at least 40 bytes, return it (and its length); else NULL. Understands
 * Ethernet, 802.1Q and loopback (DLT_NULL) framing. */
static inline const uint8_t *ps_tcpcap_ipv4(const struct ps_tcpcap *tc, int handle_id,
                                            const uint8_t *pkt, uint32_t len, uint32_t *ip_len)
{
    int ours = 0;
    for (int i = 0; i < tc->n; i++)
        if (tc->caps[i].handle >= 0 && tc->caps[i].handle == handle_id) ours = 1;
    if (!ours) return NULL;

    uint32_t off, fam = 0;
    if (len >= 4) memcpy(&fam, pkt, 4);
    if (len >= 14 && pkt[12] == 0x08 && pkt[13] == 0x00)        off = 14;   /* Ethernet */
    else if (len >= 18 && pkt[12] == 0x81 && pkt[13] == 0x00 &&
             pkt[16] == 0x08 && pkt[17] == 0x00)                off = 18;   /* 802.1Q */
    else if (fam == AF_INET)                                    off = 4;    /* loopback (DLT_NULL) */
    else return NULL;
    if (len < off + 40 || (pkt[off] >> 4) != 4) return NULL;
    *ip_len = len - off;
    return pkt + off;
}

static inline void ps_tcpcap_close(ps_module_ctx_t *ctx, struct ps_tcpcap *tc)
{
    if (ctx->close_pcap)
        for (int i = 0; i < tc->n; i++)
            if (tc->caps[i].handle >= 0) ctx->close_pcap(ctx, tc->caps[i].handle);
    tc->n = 0;
}

#endif /* PS_TCP_REPLY_CAPTURE_H */
