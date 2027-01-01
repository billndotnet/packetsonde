#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>
#include <net/if.h>
#include <arpa/inet.h>
/* IPV6_RECVHOPLIMIT may not be exposed on all platforms without extensions */
#ifndef IPV6_RECVHOPLIMIT
#  ifdef __APPLE__
#    define IPV6_RECVHOPLIMIT 37  /* from netinet6/in6.h */
#  else
#    define IPV6_RECVHOPLIMIT 51  /* Linux value */
#  endif
#endif

#ifdef HAVE_PCAP
#  include <pcap.h>
#endif

#include "priv_protocol.h"
#include "priv_frame_io.h"
#include "log.h"
#include "build_config.h"
#include <pthread.h>
#include <time.h>

/* ------------------------------------------------------------------ */
/* Slot arrays                                                          */
/* ------------------------------------------------------------------ */

#ifdef HAVE_PCAP
struct pcap_slot {
    pcap_t *handle;
    int     active;
    int     backlog;   /* the last drain stopped at its bound: packets may still sit in
                        * libpcap's buffer, where poll() cannot see them */
};
/* Packets taken from one capture per wake-up. */
#define PS_PCAP_DRAIN_MAX 64
static struct pcap_slot g_pcap[PS_MAX_PCAP_HANDLES];
#endif

struct raw_slot {
    int fd;
    int active;
    int af;      /* AF_INET / AF_INET6: v6 responses get a synthetic header */
    int proto;
    int refs;       /* shared ICMP sockets: one per CREATE_RAW_SOCKET */
    int shared;     /* plain ICMP / ICMPv6 socket handed to every module that asks */
    int send_only;  /* never read (PS_RAW_F_SEND_ONLY) */
};
static struct raw_slot g_raw[PS_MAX_RAW_HANDLES];

/* The socketpair fd connecting us to the brain */
static int g_brain_fd = -1;

/* Mutex that serialises all writes to g_brain_fd: the poll-loop paths
 * (send_response and pcap/raw data) share one writer fd. */
static pthread_mutex_t g_write_mu = PTHREAD_MUTEX_INITIALIZER;

/* Every frame to the brain goes through this writer (see priv_frame_io.h).
 * g_tail holds the unsent remainder of at most one started frame, finished
 * from the poll loop when the brain fd becomes writable again. */
static struct ps_frame_writer g_out;
static uint8_t g_tail[sizeof(struct ps_priv_msg) + PS_MAX_FRAME_PAYLOAD];
/* Trace replies (RAW_RESPONSE) wait here instead of being dropped while the
 * brain is briefly backed up; they go out before any new capture frame. */
static uint8_t g_prio[1024 * 1024];

/* ------------------------------------------------------------------ */
/* Write helpers                                                        */
/* ------------------------------------------------------------------ */

static int read_all(int fd, uint8_t *buf, size_t n)
{
    while (n > 0) {
        ssize_t r = read(fd, buf, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { .fd = fd, .events = POLLIN };
                poll(&pfd, 1, 100);
                continue;
            }
            return -1;
        }
        if (r == 0) return -1; /* EOF */
        buf += r;
        n   -= (size_t)r;
    }
    return 0;
}

static void send_response(uint8_t opcode, uint8_t status, uint16_t handle_id,
                           const uint8_t *data, uint32_t data_len)
{
    uint8_t buf[sizeof(struct ps_priv_msg) + 256];
    size_t n = ps_priv_encode_response(buf, sizeof(buf), opcode, status, handle_id,
                                        data, data_len);
    if (n == 0) {
        ps_error("priv_worker: response encode overflow");
        return;
    }
    /* A response is never dropped: it waits for any started data frame to
     * finish, then for the brain to take it. The brain is reading at this
     * point, since it sent the command and waits for this reply. */
    pthread_mutex_lock(&g_write_mu);
    int wr = ps_frame_writer_send_all(&g_out, buf, n, -1);
    int saved_errno = errno;
    pthread_mutex_unlock(&g_write_mu);
    if (wr != PS_FRAME_SENT) {
        ps_error("priv_worker: write response failed: %s", strerror(saved_errno));
    }
}

/* Async data frames (PACKET_DATA, RAW_RESPONSE) are lossy: when the brain
 * is backed up a frame is dropped whole. A frame the socket took only part of
 * keeps its remainder in g_out and is finished from the poll loop; new data
 * frames are dropped until it is. Nothing here waits for the brain, so a
 * stalled brain costs frames, never the stream or the worker. */
static unsigned long g_drops_logged;
static time_t g_drop_log_at;

#define PS_DROP_LOG_INTERVAL_S 10

static void log_drops(int force)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (!force && g_drop_log_at != 0 && ts.tv_sec - g_drop_log_at < PS_DROP_LOG_INTERVAL_S)
        return;
    const struct ps_frame_stats *st = &g_out.stats;
    unsigned long fresh = st->dropped - g_drops_logged;
    if (fresh == 0) return;
    ps_warn("priv_worker: brain pipe backed up, dropped %lu data frame(s) "
            "(%lu dropped, %lu of them behind an unfinished frame, %lu sent, "
            "%lu finished after a short write in total)",
            fresh, st->dropped, st->dropped_pending, st->sent, st->partial);
    g_drops_logged = st->dropped;
    g_drop_log_at  = ts.tv_sec;
}

/* Returns 0 if the frame was sent, queued or dropped whole, -1 if the brain
 * stream is unusable (the brain has gone away). */
static int send_data_frame(const uint8_t *buf, size_t n)
{
    pthread_mutex_lock(&g_write_mu);
    int rc = ps_frame_writer_send_lossy(&g_out, buf, n);
    int saved_errno = errno;
    pthread_mutex_unlock(&g_write_mu);
    if (rc == PS_FRAME_BROKEN) {
        ps_error("priv_worker: brain stream broken (%zu-byte frame: %s); exiting",
                 n, strerror(saved_errno));
        return -1;
    }
    if (rc == PS_FRAME_DROPPED) log_drops(0);
    return 0;
}

/* RAW_RESPONSE: queued (bounded) rather than dropped. 0, or -1 if broken. */
static int send_priority_frame(const uint8_t *buf, size_t n)
{
    pthread_mutex_lock(&g_write_mu);
    int rc = ps_frame_writer_send_priority(&g_out, buf, n);
    int saved_errno = errno;
    pthread_mutex_unlock(&g_write_mu);
    if (rc == PS_FRAME_BROKEN) {
        ps_error("priv_worker: brain stream broken (%zu-byte reply frame: %s); exiting",
                 n, strerror(saved_errno));
        return -1;
    }
    if (rc == PS_FRAME_DROPPED) log_drops(0);
    return 0;
}

/* Finish a started frame if the brain fd has room. -1 if the stream broke. */
static int flush_pending(void)
{
    pthread_mutex_lock(&g_write_mu);
    int rc = ps_frame_writer_flush(&g_out);
    int saved_errno = errno;
    pthread_mutex_unlock(&g_write_mu);
    if (rc == PS_FRAME_BROKEN) {
        ps_error("priv_worker: brain stream broken while finishing a frame (%s); exiting",
                 strerror(saved_errno));
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Command handlers                                                     */
/* ------------------------------------------------------------------ */

static void handle_open_pcap(uint16_t handle_id,
                               const uint8_t *payload, uint32_t payload_len)
{
    (void)handle_id;

#ifndef HAVE_PCAP
    (void)payload; (void)payload_len;
    send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
#else
    if (payload_len < 2) {
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    /* Parse: iface\0filter\0snaplen(4 bytes) */
    const char *iface = (const char *)payload;
    size_t iface_len = strnlen(iface, payload_len);
    if (iface_len >= payload_len) {
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    const char *filter = (const char *)payload + iface_len + 1;
    size_t filter_offset = iface_len + 1;
    size_t filter_len = strnlen(filter, payload_len - filter_offset);
    if (filter_offset + filter_len + 1 + 4 > payload_len) {
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    uint32_t snaplen = 0;
    memcpy(&snaplen, payload + filter_offset + filter_len + 1, 4);

    /* Validate interface */
    if (if_nametoindex(iface) == 0) {
        ps_error("priv_worker: bad interface '%s'", iface);
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_BAD_IFACE, 0, NULL, 0);
        return;
    }

    /* Find a free slot */
    int slot = -1;
    for (int i = 0; i < PS_MAX_PCAP_HANDLES; i++) {
        if (!g_pcap[i].active) { slot = i; break; }
    }
    if (slot < 0) {
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_HANDLE_LIMIT, 0, NULL, 0);
        return;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *ph = pcap_create(iface, errbuf);
    if (!ph) {
        ps_error("priv_worker: pcap_create failed: %s", errbuf);
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    pcap_set_snaplen(ph, (int)snaplen);
    pcap_set_promisc(ph, 1);
    pcap_set_timeout(ph, 1); /* 1ms read timeout for non-blocking feel */

    if (pcap_activate(ph) != 0) {
        ps_error("priv_worker: pcap_activate failed: %s", pcap_geterr(ph));
        pcap_close(ph);
        send_response(PS_OP_OPEN_PCAP, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    /* Compile and apply BPF filter if non-empty */
    if (filter[0] != '\0') {
        struct bpf_program fp;
        if (pcap_compile(ph, &fp, filter, 1, PCAP_NETMASK_UNKNOWN) < 0) {
            ps_error("priv_worker: pcap_compile failed: %s", pcap_geterr(ph));
            pcap_close(ph);
            send_response(PS_OP_OPEN_PCAP, PS_STATUS_BAD_FILTER, 0, NULL, 0);
            return;
        }
        if (pcap_setfilter(ph, &fp) < 0) {
            ps_error("priv_worker: pcap_setfilter failed: %s", pcap_geterr(ph));
            pcap_freecode(&fp);
            pcap_close(ph);
            send_response(PS_OP_OPEN_PCAP, PS_STATUS_BAD_FILTER, 0, NULL, 0);
            return;
        }
        pcap_freecode(&fp);
    }

    /* Set non-blocking */
    pcap_setnonblock(ph, 1, errbuf);

    g_pcap[slot].handle  = ph;
    g_pcap[slot].active  = 1;
    g_pcap[slot].backlog = 0;

    ps_info("priv_worker: opened pcap handle %d on %s", slot, iface);
    send_response(PS_OP_OPEN_PCAP, PS_STATUS_OK, (uint16_t)slot, NULL, 0);
#endif /* HAVE_PCAP */
}

static void handle_close_pcap(uint16_t handle_id)
{
#ifndef HAVE_PCAP
    (void)handle_id;
    send_response(PS_OP_CLOSE_PCAP, PS_STATUS_INTERNAL, handle_id, NULL, 0);
#else
    if (handle_id >= PS_MAX_PCAP_HANDLES || !g_pcap[handle_id].active) {
        send_response(PS_OP_CLOSE_PCAP, PS_STATUS_BAD_HANDLE, handle_id, NULL, 0);
        return;
    }
    pcap_close(g_pcap[handle_id].handle);
    g_pcap[handle_id].handle = NULL;
    g_pcap[handle_id].active = 0;
    ps_info("priv_worker: closed pcap handle %d", handle_id);
    send_response(PS_OP_CLOSE_PCAP, PS_STATUS_OK, handle_id, NULL, 0);
#endif
}

/* ---- in-kernel receive filters ------------------------------------ */

/* Linux ABI values, spelled locally so this compiles (and is type-checked)
 * everywhere; the helpers are only called on Linux. */
#ifdef SO_ATTACH_FILTER
#  define PS_SO_ATTACH_FILTER SO_ATTACH_FILTER
#else
#  define PS_SO_ATTACH_FILTER 26
#endif
#define PS_SOL_RAW     255     /* SOL_RAW */
#define PS_ICMP_FILTER 1       /* <linux/icmp.h> ICMP_FILTER: bitmask of types to BLOCK */

struct ps_sock_fprog {         /* layout of struct sock_fprog */
    unsigned short      len;
    struct ps_bpf_insn *filter;
};

static inline int attach_bpf(int fd, struct ps_bpf_insn *prog, int n)
{
    struct ps_sock_fprog fp;
    fp.len    = (unsigned short)n;
    fp.filter = prog;
    return setsockopt(fd, SOL_SOCKET, PS_SO_ATTACH_FILTER, &fp, sizeof(fp));
}

/* IPv4 ICMP: pass only what the trace / probe modules parse. */
static inline int icmp4_type_filter(int fd)
{
    uint32_t block = ~((1u << 0) | (1u << 3) | (1u << 11));  /* echo reply, unreachable, time exceeded */
    return setsockopt(fd, PS_SOL_RAW, PS_ICMP_FILTER, &block, sizeof(block));
}

static void apply_receive_filters(int fd, int domain, int proto,
                                  const struct ps_raw_socket_req *req)
{
#ifdef __linux__
    if (domain == AF_INET && proto == IPPROTO_ICMP && icmp4_type_filter(fd) < 0)
        ps_warn("priv_worker: ICMP_FILTER failed: %s", strerror(errno));
    if (req->flags & PS_RAW_F_SEND_ONLY) {
        struct ps_bpf_insn drop_all[1] = { { PS_BPF_RET_K, 0, 0, 0 } };
        if (attach_bpf(fd, drop_all, 1) < 0)
            ps_warn("priv_worker: drop-all filter failed: %s", strerror(errno));
    } else if ((req->flags & PS_RAW_F_DPORT_FILTER) && domain == AF_INET &&
               (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
        struct ps_bpf_insn prog[PS_BPF_DPORT_FILTER_LEN];
        int n = ps_bpf_dport_filter(prog, req->dport_lo, req->dport_hi);
        if (attach_bpf(fd, prog, n) < 0)
            ps_warn("priv_worker: port filter failed: %s", strerror(errno));
    }
#else
    (void)req;
    (void)attach_bpf;          /* Linux-only helpers */
    (void)icmp4_type_filter;
    /* BSD / macOS: raw TCP/UDP sockets never receive TCP/UDP segments, and
     * there is no ICMP type filter for IPv4. */
#endif
#ifdef ICMP6_FILTER
    if (domain == AF_INET6 && proto == IPPROTO_ICMPV6) {
        struct icmp6_filter f;
        ICMP6_FILTER_SETBLOCKALL(&f);
        ICMP6_FILTER_SETPASS(ICMP6_DST_UNREACH, &f);
        ICMP6_FILTER_SETPASS(ICMP6_TIME_EXCEEDED, &f);
        ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &f);
        if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f)) < 0)
            ps_warn("priv_worker: ICMP6_FILTER failed: %s", strerror(errno));
    }
#endif
#ifndef __linux__
    (void)fd; (void)domain; (void)proto;
#endif
}

/* ---- receive timestamps ---------------------------------------------- */

static uint64_t wall_now_usec(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

/* Ask the kernel to stamp each received packet (wall clock): SO_TIMESTAMPNS
 * on Linux, SO_TIMESTAMP elsewhere (macOS, BSD). Best-effort: without it the
 * worker stamps the packet when it reads it. */
static void enable_rx_timestamps(int fd)
{
    int one = 1;
#if defined(SO_TIMESTAMPNS)
    if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof(one)) == 0) return;
#endif
#if defined(SO_TIMESTAMP)
    if (setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof(one)) == 0) return;
#endif
    (void)one;
    ps_warn("priv_worker: no kernel receive timestamps on fd %d: %s", fd, strerror(errno));
}

/* The kernel receive stamp from a recvmsg() control buffer, or 0. */
static uint64_t rx_stamp_from_cmsg(struct msghdr *msg)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if (c->cmsg_level != SOL_SOCKET) continue;
#if defined(SCM_TIMESTAMPNS)
        if (c->cmsg_type == SCM_TIMESTAMPNS) {
            struct timespec ts;
            memcpy(&ts, CMSG_DATA(c), sizeof(ts));
            return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
        }
#endif
#if defined(SCM_TIMESTAMP)
        if (c->cmsg_type == SCM_TIMESTAMP) {
            struct timeval tv;
            memcpy(&tv, CMSG_DATA(c), sizeof(tv));
            return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
        }
#endif
    }
    return 0;
}

static void handle_create_raw_socket(const uint8_t *payload, uint32_t payload_len)
{
    struct ps_raw_socket_req req;
    if (ps_priv_decode_create_raw_socket(payload, payload_len, &req) < 0) {
        send_response(PS_OP_CREATE_RAW_SOCKET, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    uint8_t af    = req.af;
    uint8_t proto = req.proto;
    int domain = (af == AF_INET6) ? AF_INET6 : AF_INET;

    /* Plain ICMP sockets are shared by every module that asks: each reply
     * is then read and forwarded once instead of once per module. */
    const int is_icmp = (domain == AF_INET  && proto == IPPROTO_ICMP) ||
                        (domain == AF_INET6 && proto == IPPROTO_ICMPV6);
    const int shareable = is_icmp && req.flags == 0;
    if (shareable) {
        for (int i = 0; i < PS_MAX_RAW_HANDLES; i++) {
            if (g_raw[i].active && g_raw[i].shared &&
                g_raw[i].af == domain && g_raw[i].proto == proto) {
                g_raw[i].refs++;
                ps_info("priv_worker: shared raw socket handle %d (af=%d proto=%d refs=%d)",
                        i, af, proto, g_raw[i].refs);
                send_response(PS_OP_CREATE_RAW_SOCKET, PS_STATUS_OK, (uint16_t)i, NULL, 0);
                return;
            }
        }
    }

    /* Find a free slot */
    int slot = -1;
    for (int i = 0; i < PS_MAX_RAW_HANDLES; i++) {
        if (!g_raw[i].active) { slot = i; break; }
    }
    if (slot < 0) {
        send_response(PS_OP_CREATE_RAW_SOCKET, PS_STATUS_HANDLE_LIMIT, 0, NULL, 0);
        return;
    }

    int fd = socket(domain, SOCK_RAW, proto);
    if (fd < 0) {
        ps_error("priv_worker: socket() failed: %s", strerror(errno));
        send_response(PS_OP_CREATE_RAW_SOCKET, PS_STATUS_INTERNAL, 0, NULL, 0);
        return;
    }

    /* Enlarge the receive buffer. Under high trace concurrency (many jobs x windowed sends) a burst of
     * time-exceeded/echo replies can overflow the small default rcvbuf, dropping replies -> false-silent
     * hops -> failures that ONLY appear under concurrency (single-thread trickles in fine). The priv worker
     * runs as root, so SO_RCVBUFFORCE bypasses net.core.rmem_max; fall back to SO_RCVBUF. Best-effort.
     * Send-only sockets are never read, so they keep the default. */
    if (!(req.flags & PS_RAW_F_SEND_ONLY)) {
        int rcvbuf = 16 * 1024 * 1024; /* 16 MB */
        int forced = -1;
#ifdef SO_RCVBUFFORCE
        /* Linux + root: SO_RCVBUFFORCE bypasses net.core.rmem_max. The macro
         * is Linux-only (undefined on macOS/BSD), so guard it at compile time
         * and fall through to plain SO_RCVBUF everywhere else. */
        forced = setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf));
#endif
        if (forced < 0 &&
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
            ps_warn("priv_worker: SO_RCVBUF(FORCE) failed: %s", strerror(errno));
        }
    }

    if (domain == AF_INET && proto != IPPROTO_ICMP) {
        /* Set IP_HDRINCL for TCP/UDP raw sockets so caller constructs
         * the full IP header.  Do NOT set for ICMP — on macOS the kernel
         * ignores IP_HDRINCL for ICMP and always adds its own IP header.
         * ICMP traceroute uses setsockopt(IP_TTL) per-packet instead. */
        int one = 1;
        if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
            ps_warn("priv_worker: IP_HDRINCL failed: %s", strerror(errno));
        }
    } else if (domain == AF_INET6) {
        /* IPv6: receive hop limit in ancillary data */
        int one = 1;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one)) < 0) {
            ps_warn("priv_worker: IPV6_RECVHOPLIMIT failed: %s", strerror(errno));
        }
#ifdef IPV6_CHECKSUM
        /* IPv6 forbids a zero UDP checksum (RFC 8200) and our UDP probes are
         * built without knowing the source address, so ask the kernel to
         * compute the checksum at offset 6 of the UDP header (review H9). */
        if (proto == IPPROTO_UDP) {
            int off = 6;
            if (setsockopt(fd, IPPROTO_IPV6, IPV6_CHECKSUM, &off, sizeof(off)) < 0)
                ps_warn("priv_worker: IPV6_CHECKSUM failed: %s", strerror(errno));
        }
#endif
    }

    apply_receive_filters(fd, domain, proto, &req);
    if (!(req.flags & PS_RAW_F_SEND_ONLY)) enable_rx_timestamps(fd);

    g_raw[slot].fd        = fd;
    g_raw[slot].active    = 1;
    g_raw[slot].af        = domain;
    g_raw[slot].proto     = proto;
    g_raw[slot].refs      = 1;
    g_raw[slot].shared    = shareable;
    g_raw[slot].send_only = (req.flags & PS_RAW_F_SEND_ONLY) != 0;

    ps_info("priv_worker: created raw socket handle %d (af=%d proto=%d flags=0x%02x)",
            slot, af, proto, req.flags);
    send_response(PS_OP_CREATE_RAW_SOCKET, PS_STATUS_OK, (uint16_t)slot, NULL, 0);
}

static void handle_close_raw_socket(uint16_t handle_id)
{
    if (handle_id >= PS_MAX_RAW_HANDLES || !g_raw[handle_id].active) {
        send_response(PS_OP_CLOSE_RAW_SOCKET, PS_STATUS_BAD_HANDLE, handle_id, NULL, 0);
        return;
    }
    if (--g_raw[handle_id].refs > 0) {   /* shared ICMP socket still in use */
        send_response(PS_OP_CLOSE_RAW_SOCKET, PS_STATUS_OK, handle_id, NULL, 0);
        return;
    }
    close(g_raw[handle_id].fd);
    memset(&g_raw[handle_id], 0, sizeof(g_raw[handle_id]));
    g_raw[handle_id].fd     = -1;
    ps_info("priv_worker: closed raw socket handle %d", handle_id);
    send_response(PS_OP_CLOSE_RAW_SOCKET, PS_STATUS_OK, handle_id, NULL, 0);
}

static void handle_send_raw(uint16_t handle_id,
                              const uint8_t *payload, uint32_t payload_len)
{
    /*
     * Payload layout (from ps_priv_encode_send_raw):
     *   1 byte  ttl
     *   2 bytes dest_len (uint16_t LE)
     *   dest_len bytes sockaddr
     *   remainder: packet data
     */
    if (payload_len < 3) {
        send_response(PS_OP_SEND_RAW, PS_STATUS_INTERNAL, handle_id, NULL, 0);
        return;
    }

    if (handle_id >= PS_MAX_RAW_HANDLES || !g_raw[handle_id].active) {
        send_response(PS_OP_SEND_RAW, PS_STATUS_BAD_HANDLE, handle_id, NULL, 0);
        return;
    }

    const uint8_t *p = payload;
    uint8_t ttl = *p++;

    uint16_t dest_len = 0;
    memcpy(&dest_len, p, 2); p += 2;

    if ((size_t)(p - payload) + dest_len > payload_len) {
        send_response(PS_OP_SEND_RAW, PS_STATUS_INTERNAL, handle_id, NULL, 0);
        return;
    }

    const struct sockaddr *dest = (const struct sockaddr *)p;
    p += dest_len;

    uint32_t pkt_len = (uint32_t)(payload_len - (uint32_t)(p - payload));
    const uint8_t *pkt = p;

    int fd = g_raw[handle_id].fd;

    /* Set TTL / hop limit via setsockopt.
     * For IPv4: macOS ignores the IP header's TTL field for ICMP raw sockets
     * even with IP_HDRINCL set. Always set IP_TTL explicitly. */
    if (dest->sa_family == AF_INET6) {
        int hops = (int)ttl;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops)) < 0) {
            ps_warn("priv_worker: IPV6_UNICAST_HOPS failed: %s", strerror(errno));
        }
    } else {
        int ttl_val = (int)ttl;
        setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl_val, sizeof(ttl_val));
    }

    ssize_t sent = sendto(fd, pkt, pkt_len, 0, dest, (socklen_t)dest_len);
    /* Send time for the RTT, taken right after the packet left (the agent
     * stamping before the pipe round trip added its latency to every RTT). */
    uint64_t tx = wall_now_usec();
    if (sent < 0) {
        ps_error("priv_worker: sendto failed: %s", strerror(errno));
        send_response(PS_OP_SEND_RAW, PS_STATUS_SEND_FAILED, handle_id, NULL, 0);
        return;
    }

    send_response(PS_OP_SEND_RAW, PS_STATUS_OK, handle_id, (const uint8_t *)&tx, PS_SEND_RAW_ACK_LEN);
}

/* ------------------------------------------------------------------ */
/* Main event loop                                                      */
/* ------------------------------------------------------------------ */

/* Returns 0 when the brain disconnects, -1 on a fatal error. */
static int run_loop(void)
{
    /*
     * We poll:
     *   [0]       = brain socketpair fd
     *   [1..16]   = pcap fds (via pcap_get_selectable_fd) when HAVE_PCAP
     *   [17..48]  = raw socket fds
     * For simplicity, rebuild the pollfd array each iteration.
     */

    uint8_t cmd_buf[PS_MAX_MSG_PAYLOAD + sizeof(struct ps_priv_msg)];
    uint8_t pkt_buf[sizeof(struct ps_priv_msg) + PS_MAX_FRAME_PAYLOAD];

    for (;;) {
        struct pollfd fds[1 + PS_MAX_PCAP_HANDLES + PS_MAX_RAW_HANDLES];
        int nfds = 0;

        if (g_out.broken) {
            ps_error("priv_worker: brain stream unusable; exiting");
            return -1;
        }

        /* Brain fd always first; also wait for room while a started frame
         * is unfinished. */
        fds[nfds].fd      = g_brain_fd;
        fds[nfds].events  = POLLIN | (ps_frame_writer_pending(&g_out) ? POLLOUT : 0);
        fds[nfds].revents = 0;
        nfds++;

#ifdef HAVE_PCAP
        /* Pcap fds */
        for (int i = 0; i < PS_MAX_PCAP_HANDLES; i++) {
            if (!g_pcap[i].active) continue;
            int pfd = pcap_get_selectable_fd(g_pcap[i].handle);
            if (pfd < 0) continue;
            fds[nfds].fd      = pfd;
            fds[nfds].events  = POLLIN;
            fds[nfds].revents = 0;
            /* We stash the slot index in the user_data via a parallel array.
             * Since we rebuild every iteration, track via index offset. */
            nfds++;
        }
#endif

        /* Raw socket fds (send-only sockets are never read). raw_slot_of[]
         * maps each poll entry back to its slot. */
        int raw_fd_start = nfds;
        int raw_slot_of[PS_MAX_RAW_HANDLES];
        for (int i = 0; i < PS_MAX_RAW_HANDLES; i++) {
            if (!g_raw[i].active || g_raw[i].send_only) continue;
            raw_slot_of[nfds - raw_fd_start] = i;
            fds[nfds].fd      = g_raw[i].fd;
            fds[nfds].events  = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }

        int poll_ms = 10;
#ifdef HAVE_PCAP
        for (int i = 0; i < PS_MAX_PCAP_HANDLES; i++)
            if (g_pcap[i].active && g_pcap[i].backlog) poll_ms = 0;   /* buffered packets wait */
#endif
        int r = poll(fds, (nfds_t)nfds, poll_ms);
        if (r < 0) {
            if (errno == EINTR) continue;
            ps_error("priv_worker: poll failed: %s", strerror(errno));
            return -1;
        }

        /* Check brain fd */
        if (fds[0].revents & POLLHUP) {
            ps_info("priv_worker: brain disconnected, exiting");
            break;
        }
        if ((fds[0].revents & (POLLOUT | POLLERR)) && flush_pending() < 0)
            return -1;
        if (fds[0].revents & POLLIN) {
            /* Read header */
            struct ps_priv_msg hdr;
            if (read_all(g_brain_fd, (uint8_t *)&hdr, sizeof(hdr)) < 0) {
                ps_info("priv_worker: brain closed connection");
                break;
            }

            uint32_t plen = hdr.payload_len;
            if (plen > PS_MAX_MSG_PAYLOAD) {
                ps_error("priv_worker: payload too large (%u)", plen);
                return -1;
            }

            if (plen > 0) {
                if (read_all(g_brain_fd, cmd_buf, plen) < 0) {
                    ps_error("priv_worker: read payload failed");
                    return -1;
                }
            }

            switch (hdr.opcode) {
                case PS_OP_OPEN_PCAP:
                    handle_open_pcap(hdr.handle_id, cmd_buf, plen);
                    break;
                case PS_OP_CLOSE_PCAP:
                    handle_close_pcap(hdr.handle_id);
                    break;
                case PS_OP_CREATE_RAW_SOCKET:
                    handle_create_raw_socket(cmd_buf, plen);
                    break;
                case PS_OP_CLOSE_RAW_SOCKET:
                    handle_close_raw_socket(hdr.handle_id);
                    break;
                case PS_OP_SEND_RAW:
                    handle_send_raw(hdr.handle_id, cmd_buf, plen);
                    break;
                default:
                    ps_warn("priv_worker: unknown opcode 0x%02x", hdr.opcode);
                    send_response(PS_OP_ERROR, PS_STATUS_INTERNAL, 0, NULL, 0);
                    break;
            }
        }

#ifdef HAVE_PCAP
        /* Check pcap fds — walk active slots and try pcap_next_ex */
        int pcap_poll_idx = 1; /* starts after brain fd */
        for (int i = 0; i < PS_MAX_PCAP_HANDLES; i++) {
            if (!g_pcap[i].active) continue;

            int pfd = pcap_get_selectable_fd(g_pcap[i].handle);
            if (pfd < 0) { pcap_poll_idx++; continue; }

            /* One read of the capture device returns every packet buffered
             * so far; libpcap hands them out one per call and keeps the rest
             * in its own buffer, which poll() does not report. So drain: take
             * packets until there are none (bounded; a capture that hit the
             * bound is read again at once, readable or not). Taking only one
             * per wake-up left the others waiting for the next packet to
             * arrive -- for good on a quiet, narrowly filtered capture. */
            if ((pcap_poll_idx < nfds && (fds[pcap_poll_idx].revents & POLLIN)) || g_pcap[i].backlog) {
                int taken = 0;
                for (; taken < PS_PCAP_DRAIN_MAX; taken++) {
                    struct pcap_pkthdr *pkthdr;
                    const u_char *pktdata;
                    int res = pcap_next_ex(g_pcap[i].handle, &pkthdr, &pktdata);
                    if (res != 1 || !pkthdr || !pktdata) break;
                    uint64_t ts_usec = (uint64_t)pkthdr->ts.tv_sec * 1000000ULL
                                     + (uint64_t)pkthdr->ts.tv_usec;
                    size_t n = ps_priv_encode_packet_data(pkt_buf, sizeof(pkt_buf),
                                                           (uint16_t)i, ts_usec,
                                                           pktdata, pkthdr->caplen);
                    if (n > 0) {
                        /* Lossy: dropped whole if the brain is backed up */
                        if (send_data_frame(pkt_buf, n) < 0) return -1;
                    }
                }
                g_pcap[i].backlog = (taken == PS_PCAP_DRAIN_MAX);
            }
            pcap_poll_idx++;
        }
#endif

        /* Check raw socket fds for incoming data (e.g. ICMP responses). A
         * burst is drained (bounded) per wake-up so the kernel queue does not
         * overflow between polls. Replies are priority frames: queued, not
         * dropped, while the brain is briefly backed up. */
        for (int pi = raw_fd_start; pi < nfds; pi++) {
            if (!(fds[pi].revents & POLLIN)) continue;
            const int i = raw_slot_of[pi - raw_fd_start];
            if (!g_raw[i].active) continue;     /* closed by a command above */

            for (int burst = 0; burst < 32; burst++) {
                /* recv_buf leaves room for the v6 synthetic header in front. */
                uint8_t recv_buf[65536];
                uint8_t *data = recv_buf + PS_PRIV_V6_SYNTH_HDR_LEN;
                struct sockaddr_in6 from;
                memset(&from, 0, sizeof(from));
                union { struct cmsghdr align; uint8_t buf[256]; } ctl;
                struct iovec iov = { data, sizeof(recv_buf) - PS_PRIV_V6_SYNTH_HDR_LEN };
                struct msghdr msg;
                memset(&msg, 0, sizeof(msg));
                msg.msg_name       = &from;
                msg.msg_namelen    = sizeof(from);
                msg.msg_iov        = &iov;
                msg.msg_iovlen     = 1;
                msg.msg_control    = ctl.buf;
                msg.msg_controllen = sizeof(ctl.buf);
                ssize_t n = recvmsg(g_raw[i].fd, &msg, MSG_DONTWAIT);
                if (n <= 0) break;   /* drained (EAGAIN) or error */
                uint64_t rx = rx_stamp_from_cmsg(&msg);
                if (rx == 0) rx = wall_now_usec();
                const uint8_t *out = data;
                if (g_raw[i].af == AF_INET6) {
                    /* No IPv6 header is delivered on v6 raw sockets: take the
                     * sender from the source address and prefix a synthetic
                     * header so modules can report the hop (review H9). */
                    ps_priv_build_v6_synth_hdr(recv_buf, &from.sin6_addr,
                                               (uint8_t)g_raw[i].proto, (uint16_t)n,
                                               ps_priv_hop_limit_from_cmsg(&msg));
                    out = recv_buf;
                    n += PS_PRIV_V6_SYNTH_HDR_LEN;
                }
                size_t out_n = ps_priv_encode_raw_response(
                    pkt_buf, sizeof(pkt_buf), (uint16_t)i, rx, out, (uint32_t)n);
                if (out_n > 0 && send_priority_frame(pkt_buf, out_n) < 0) return -1;
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Entry point                                                          */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    ps_log_set_prefix("priv");
    ps_log_set_level(PS_LOG_INFO);

    /* Parse --fd <N> */
    int fd = -1;
    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "--fd") == 0) {
            fd = atoi(argv[i + 1]);
            break;
        }
    }

    if (fd < 0) {
        fprintf(stderr, "packetsonde-priv: usage: --fd <socketpair_fd>\n");
        return EXIT_FAILURE;
    }

    g_brain_fd = fd;
    ps_frame_writer_init(&g_out, fd, g_tail, sizeof(g_tail));
    ps_frame_writer_set_priority_buffer(&g_out, g_prio, sizeof(g_prio));

    /* Non-blocking brain fd: data frames are never waited for (dropped whole
     * or finished from the poll loop), so a busy brain cannot stall capture.
     * Command responses wait for room (ps_frame_writer_send_all). */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    /* Initialize slot arrays */
#ifdef HAVE_PCAP
    memset(g_pcap, 0, sizeof(g_pcap));
#endif
    memset(g_raw, 0, sizeof(g_raw));
    for (int i = 0; i < PS_MAX_RAW_HANDLES; i++) g_raw[i].fd = -1;

    ps_info("priv_worker: started (fd=%d)", fd);

    int rc = run_loop();
    log_drops(1);   /* drops since the last rate-limited line */

    ps_info("priv_worker: exiting%s", rc < 0 ? " on error" : "");
    close(fd);
    return rc < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
