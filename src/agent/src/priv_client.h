#ifndef PS_PRIV_CLIENT_H
#define PS_PRIV_CLIENT_H

#include <stdint.h>
#include <sys/socket.h>
#include "priv_protocol.h"

#define PS_PRIV_CLIENT_ASYNC_QUEUE_SIZE 64
#define PS_PRIV_CLIENT_ASYNC_MSG_MAX   8192  /* Max async payload: activity records (8KB) */

struct ps_async_msg {
    struct ps_priv_msg hdr;
    uint8_t payload[PS_PRIV_CLIENT_ASYNC_MSG_MAX];
};

/* Trace replies (RAW_RESPONSE) that arrive during a command wait get their
 * own ring, so a burst of capture data cannot crowd them out; they are also
 * handed out first. */
#define PS_PRIV_CLIENT_RAW_QUEUE_SIZE 256
#define PS_PRIV_CLIENT_RAW_MSG_MAX    2048

struct ps_raw_async_msg {
    struct ps_priv_msg hdr;
    uint8_t payload[PS_PRIV_CLIENT_RAW_MSG_MAX];
};

struct ps_priv_client {
    int fd;
    struct ps_raw_async_msg raw_queue[PS_PRIV_CLIENT_RAW_QUEUE_SIZE];
    int raw_head;
    int raw_count;
    /* Async messages (PACKET_DATA, RAW_RESPONSE) received during synchronous
     * command waits are buffered here for later processing by the event loop. */
    struct ps_async_msg async_queue[PS_PRIV_CLIENT_ASYNC_QUEUE_SIZE];
    int async_count;
    /* Set when the stream has lost framing or failed mid-frame; every later
     * ps_priv_client_recv() reports an error instead of parsing garbage. */
    int broken;
};

void ps_priv_client_init(struct ps_priv_client *pc, int fd);

/* Open a pcap handle. Returns handle_id >= 0 on success, -1 on error. */
int ps_priv_client_open_pcap(struct ps_priv_client *pc,
                              const char *iface,
                              const char *filter,
                              uint32_t snaplen);

/* Close a pcap handle. Returns 0 on success, -1 on error. */
int ps_priv_client_close_pcap(struct ps_priv_client *pc, uint16_t handle_id);

/* Create a raw socket. Returns handle_id >= 0 on success, -1 on error. */
int ps_priv_client_create_raw_socket(struct ps_priv_client *pc,
                                      uint8_t af, uint8_t proto);

/* Close a raw socket. Returns 0 on success, -1 on error. */
/* Same, with PS_RAW_F_* options (send-only, inbound destination-port filter). */
int ps_priv_client_create_raw_socket_ex(struct ps_priv_client *pc,
                                         uint8_t af, uint8_t proto, uint8_t flags,
                                         uint16_t dport_lo, uint16_t dport_hi);

int ps_priv_client_close_raw_socket(struct ps_priv_client *pc, uint16_t handle_id);

/* Send a raw packet. Returns 0 on success, -1 on error. */
int ps_priv_client_send_raw(struct ps_priv_client *pc,
                             uint16_t handle_id, uint8_t ttl,
                             const struct sockaddr *dest, socklen_t dest_len,
                             const uint8_t *pkt, uint32_t pkt_len);

/*
 * Non-blocking receive: poll with 0ms timeout, read one message.
 * Returns bytes read (>0), 0 if nothing available, -1 on error.
 */
/* Same, and *sent_wall_usec gets the worker's wall-clock time right after
 * sendto() (0 if the worker did not report one). */
int ps_priv_client_send_raw_ts(struct ps_priv_client *pc,
                               uint16_t handle_id, uint8_t ttl,
                               const struct sockaddr *dest, socklen_t dest_len,
                               const uint8_t *pkt, uint32_t pkt_len,
                               uint64_t *sent_wall_usec);

int ps_priv_client_recv(struct ps_priv_client *pc,
                         struct ps_priv_msg *hdr,
                         uint8_t *payload_buf, size_t bufsz);

/* Return the underlying fd for external poll integration. */
int ps_priv_client_fd(struct ps_priv_client *pc);

#endif /* PS_PRIV_CLIENT_H */
