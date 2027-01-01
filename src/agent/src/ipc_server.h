#ifndef PS_IPC_SERVER_H
#define PS_IPC_SERVER_H

#include <stdint.h>
#include <stddef.h>

#define PS_IPC_MAX_CHANNEL  128
#define PS_IPC_MAX_PAYLOAD  (256 * 1024)
#define PS_IPC_MAX_CLIENTS  8
/* Most slots in-process clients (ps_ipc_server_client_pair) may hold at once,
 * so the agent's own subprocesses cannot lock socket clients out. */
#define PS_IPC_MAX_INPROC   4

int ps_ipc_encode_frame(uint8_t *buf, size_t bufsz,
                        const char *channel,
                        const char *payload, uint32_t payload_len);

enum ps_frame_state {
    PS_FRAME_CH_LEN,
    PS_FRAME_CH_DATA,
    PS_FRAME_PL_LEN,
    PS_FRAME_PL_DATA
};

struct ps_frame_reader {
    enum ps_frame_state state;
    uint8_t  len_buf[4];
    int      len_pos;
    char     channel[PS_IPC_MAX_CHANNEL];
    uint32_t channel_len;
    uint32_t channel_pos;
    char    *payload;
    uint32_t payload_len;
    uint32_t payload_pos;
    uint32_t payload_cap;
};

void ps_frame_reader_init(struct ps_frame_reader *r);
void ps_frame_reader_free(struct ps_frame_reader *r);
void ps_frame_reader_reset(struct ps_frame_reader *r);
int  ps_frame_reader_feed(struct ps_frame_reader *r, uint8_t byte);

struct ps_ipc_client {
    int fd;
    int dead;    /* write failed during a broadcast/send: reaped (closed and
                  * freed) at the start of the next poll, never mid-callback,
                  * so the frame payload a handler is using stays valid. */
    int inproc;  /* taken from ps_ipc_server_client_pair(), not accepted */
    struct ps_frame_reader reader;
    void *ssl;   /* SSL* when this client arrived over the mTLS TCP listener;
                  * NULL for plaintext (Unix socket or non-TLS TCP). Opaque
                  * here so the header stays free of <openssl/ssl.h>. */
};

typedef void (*ps_ipc_on_frame_fn)(int client_fd, const char *channel,
                                    const char *payload, uint32_t payload_len,
                                    void *userdata);

/* TLS state for the TCP listener; opaque (defined in ipc_server.c so the
 * header pulls in no OpenSSL / keystore types). NULL = plaintext TCP. */
struct ps_ipc_tls;

#define PS_IPC_MAX_ALLOWED_UIDS 4

/* Access policy for the AF_UNIX listener. */
struct ps_ipc_unix_opts {
    /* 1 = legacy behaviour: socket file mode 0666 and NO peer-uid check, so
     * any local account can drive the agent. Insecure; opt-in only via
     * [agent] socket_access = "world" (PS_AGENT_SOCKET_ACCESS=world). */
    int  world_access;
    /* An additional uid allowed to connect (e.g. the desktop user running
     * Netrunner when the agent is started with sudo). -1 = none. Root and the
     * agent's own effective uid (at init time) are always allowed. */
    long client_uid;
};

struct ps_ipc_server {
    int listen_fd;      /* AF_UNIX listener (-1 if not used) */
    int tcp_listen_fd;  /* AF_INET TCP listener (-1 if not used) */
    struct ps_ipc_client clients[PS_IPC_MAX_CLIENTS];
    int client_count;
    ps_ipc_on_frame_fn on_frame;
    void *userdata;
    struct ps_ipc_tls *tls;  /* when set, TCP clients must complete an mTLS
                              * handshake and present an authorized pubkey */
    /* Unix-socket peer authentication: when peer_check is set, a connecting
     * client's uid (getpeereid / SO_PEERCRED) must be in allowed_uids or the
     * connection is closed immediately. */
    int      peer_check;
    uint32_t allowed_uids[PS_IPC_MAX_ALLOWED_UIDS];
    int      allowed_uid_count;
    /* In-process clients (ps_ipc_server_client_pair): server ends waiting for
     * the poll loop to take them. Guarded by a lock in ipc_server.c. */
    int      pair_open;                      /* 1 between init and shutdown */
    int      pair_pending[PS_IPC_MAX_CLIENTS];
    int      pair_pending_count;
};

/** Make a connected socket pair and hand one end to the server as a client;
 *  returns the other end (close-on-exec, blocking), or -1. For the agent's
 *  own subprocesses: the end is passed to a child, which is then a client
 *  like any other without opening the socket node, so no file permission or
 *  peer-uid rule changes for anyone. The only function here that may be
 *  called from a thread other than the one running ps_ipc_server_poll(); the
 *  server takes its end at its next poll. If the client table is full then,
 *  or PS_IPC_MAX_INPROC in-process clients are connected, the server closes
 *  its end and the caller's end reads end-of-stream. */
int  ps_ipc_server_client_pair(struct ps_ipc_server *srv);

/** Initialize with a Unix domain socket (local IPC), owner-only access
 *  (equivalent to ps_ipc_server_init_ex with world_access=0, client_uid=-1). */
int  ps_ipc_server_init(struct ps_ipc_server *srv, const char *socket_path,
                         ps_ipc_on_frame_fn on_frame, void *userdata);

/** Initialize with an explicit access policy (opts may be NULL = defaults).
 *  Owner mode (default): the socket node is created 0600 (umask during bind);
 *  if opts->client_uid is set and the process is root it is chown()ed to that
 *  uid; if the process is not root and cannot chown, the node is left 0666
 *  and the peer-uid check is the enforcement. Every accepted client's uid is
 *  verified against {0, euid-at-init, client_uid}. */
int  ps_ipc_server_init_ex(struct ps_ipc_server *srv, const char *socket_path,
                            ps_ipc_on_frame_fn on_frame, void *userdata,
                            const struct ps_ipc_unix_opts *opts);

/** Fetch the effective uid of the peer of a connected AF_UNIX socket.
 *  Returns 0 on success, -1 if the platform/socket cannot report it. */
int  ps_ipc_peer_uid(int fd, uint32_t *uid_out);

/** Is uid permitted by srv's Unix peer policy? (1 = yes). Always 1 when
 *  peer_check is off. */
int  ps_ipc_server_uid_allowed(const struct ps_ipc_server *srv, uint32_t uid);

/** Add a TCP listener on the given address and port (e.g., "0.0.0.0", 4701).
 *  Can be called after init to run both Unix + TCP simultaneously.
 *  Returns 0 on success, -1 on error. */
int  ps_ipc_server_add_tcp(struct ps_ipc_server *srv,
                            const char *bind_addr, int port);

/** Require mTLS on the TCP listener: every TCP client must complete a TLS 1.3
 *  handshake with a self-signed Ed25519 cert and present a pubkey whose
 *  fingerprint appears in the authorized-keys directory. The channel/payload
 *  wire protocol is unchanged -- it just runs inside the TLS tunnel.
 *
 *  Identity + allowlist are resolved from the environment (matching the
 *  network_listener module so operators configure keys once):
 *    PS_KEY_DIR                 keystore dir (else keystore default dir)
 *    PS_NETWORK_KEY             agent keypair name (default "agent")
 *    PS_NETWORK_AUTHORIZED_DIR  client pubkey dir (default <keydir>/authorized)
 *
 *  Call after ps_ipc_server_add_tcp(). Returns 0 on success, -1 on error
 *  (missing/!secret key, ctx init failure). On failure the TCP listener is
 *  left plaintext; the caller decides whether that is fatal. */
int  ps_ipc_server_enable_tls(struct ps_ipc_server *srv);

void ps_ipc_server_shutdown(struct ps_ipc_server *srv);
int  ps_ipc_server_poll(struct ps_ipc_server *srv, int timeout_ms);
int  ps_ipc_server_broadcast(struct ps_ipc_server *srv,
                              const char *channel,
                              const char *payload, uint32_t payload_len);
int  ps_ipc_server_send_to(struct ps_ipc_server *srv, int client_fd,
                            const char *channel,
                            const char *payload, uint32_t payload_len);

#endif
