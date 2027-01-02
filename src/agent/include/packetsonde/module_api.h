#ifndef PS_MODULE_API_H
#define PS_MODULE_API_H

#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>

#define PS_MOD_ACTIVE      0x01
#define PS_MOD_PASSIVE     0x02
#define PS_MOD_NEEDS_PCAP  0x04
#define PS_MOD_NEEDS_RAW   0x08

struct ps_job {
    char     job_id[64];
    char     destination[256];
    char     method[16];
    int      max_hops;
    int      tcp_port;
    uint8_t  af;
    int      hop_wait_ms;   /* total wait for an unanswered TTL across its attempts; 0 = default (3.1 s) */
    int      hop_ping;      /* 1: send one echo ping per responding hop (for traceroute.analysis); 0: none */
};

typedef struct ps_module ps_module_t;
typedef struct ps_module_ctx ps_module_ctx_t;

struct ps_module_ctx {
    void *userdata;
    const ps_module_t *module;

    int  (*open_pcap)(ps_module_ctx_t *ctx, const char *iface,
                      const char *bpf_filter, uint32_t snaplen);
    int  (*create_raw_socket)(ps_module_ctx_t *ctx, uint8_t af, uint8_t proto);
    int  (*send_raw)(ps_module_ctx_t *ctx, int handle, uint8_t ttl,
                     const struct sockaddr *dest, const uint8_t *pkt, uint32_t len);

    int  (*publish)(ps_module_ctx_t *ctx, const char *channel,
                    const char *json, uint32_t json_len);

    void (*feed_flow_tracker)(ps_module_ctx_t *ctx, const uint8_t *pkt,
                              uint32_t len, uint64_t ts_usec);

    void (*log)(ps_module_ctx_t *ctx, int level, const char *fmt, ...);

    /* Capture lifecycle (wired by main to operate on the shared capture set). */
    int  (*close_pcap)(ps_module_ctx_t *ctx, int handle);
    int  (*capture_add)(ps_module_ctx_t *ctx, const char *iface);
    int  (*capture_remove)(ps_module_ctx_t *ctx, const char *iface);

    /* Raw socket with options (PS_RAW_SOCK_* flags; may be NULL in test
     * contexts: use ps_ctx_create_raw_socket_ex). */
    int  (*create_raw_socket_ex)(ps_module_ctx_t *ctx, uint8_t af, uint8_t proto,
                                 uint8_t flags, uint16_t dport_lo, uint16_t dport_hi);

    /* send_raw that also reports when the packet actually left (usec on the
     * same monotonic clock as module ticks and on_response ts_usec; 0 if
     * unknown). May be NULL: use ps_ctx_send_raw_ts. */
    int  (*send_raw_ts)(ps_module_ctx_t *ctx, int handle, uint8_t ttl,
                        const struct sockaddr *dest, const uint8_t *pkt, uint32_t len,
                        uint64_t *sent_usec);
};

static inline int ps_ctx_send_raw_ts(ps_module_ctx_t *ctx, int handle, uint8_t ttl,
                                     const struct sockaddr *dest, const uint8_t *pkt,
                                     uint32_t len, uint64_t *sent_usec)
{
    if (ctx->send_raw_ts) return ctx->send_raw_ts(ctx, handle, ttl, dest, pkt, len, sent_usec);
    if (sent_usec) *sent_usec = 0;
    return ctx->send_raw(ctx, handle, ttl, dest, pkt, len);
}

/* Values match PS_RAW_F_* in the priv protocol. */
#define PS_RAW_SOCK_SEND_ONLY     0x01   /* only used to send: never read */
#define PS_RAW_SOCK_DPORT_FILTER  0x02   /* inbound TCP/UDP: dst port in [lo, hi] only */

static inline int ps_ctx_create_raw_socket_ex(ps_module_ctx_t *ctx, uint8_t af, uint8_t proto,
                                              uint8_t flags, uint16_t dport_lo, uint16_t dport_hi)
{
    if (ctx->create_raw_socket_ex)
        return ctx->create_raw_socket_ex(ctx, af, proto, flags, dport_lo, dport_hi);
    return ctx->create_raw_socket(ctx, af, proto);
}

struct ps_module {
    const char *name;
    const char *description;
    const char *version;
    uint32_t    flags;

    int  (*init)(ps_module_ctx_t *ctx);
    void (*shutdown)(ps_module_ctx_t *ctx);

    void (*on_packet)(ps_module_ctx_t *ctx, const uint8_t *pkt,
                      uint32_t len, uint64_t ts_usec, int handle_id);

    int  (*on_job)(ps_module_ctx_t *ctx, const struct ps_job *job);

    void (*on_response)(ps_module_ctx_t *ctx, const uint8_t *pkt,
                        uint32_t len, uint64_t ts_usec, int socket_id);

    void (*tick)(ps_module_ctx_t *ctx, uint64_t now_usec);
};

int ps_module_register(const ps_module_t *mod);

#endif
