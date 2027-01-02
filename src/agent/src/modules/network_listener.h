#ifndef PS_NETWORK_LISTENER_H
#define PS_NETWORK_LISTENER_H

/*
 * Cross-module hook used by discovery_listener.c to ask network_listener
 * for a one-shot session window. When a signed knock probe carrying
 * PS_DISCOVERY_FLAG_REQUEST_SESSION arrives, the discovery handler calls
 * this to:
 *   - bind a fresh TCP socket on 0.0.0.0:0 (kernel-picked port)
 *   - hand off to a thread that accepts ONE connection within
 *     `timeout_secs` and then closes the listener
 * The returned port is what the discovery reply advertises in
 * `listen_port`. Beyond the accept window, the port is gone -- there is
 * no idle listening socket between knocks.
 *
 * Returns 0 on success with *out_port set, -1 on any failure (typically
 * because the network_listener module isn't enabled in this agent
 * deployment).
 */
#include <stdint.h>

int ps_nl_open_session_window(int timeout_secs, uint16_t *out_port);

/*
 * How the listener's `packetsonde probe traceroute` subprocess reaches this
 * agent's trace engine. `fn` returns a connected, close-on-exec socket that
 * is already a client of the agent (ps_ipc_server_client_pair), or -1; the
 * subprocess inherits it as fd PS_NL_AGENT_FD and is told so through
 * PS_AGENT_SOCKET_FD. It needs no access to the agent's socket node, so this
 * works when the agent has dropped to a user that cannot open it. `fn` is
 * called from listener threads. Set it before the module starts. Without a
 * hook the subprocess uses the path in PS_AGENT_SOCKET.
 */
#define PS_NL_AGENT_FD 3
void ps_nl_set_agent_client_hook(int (*fn)(void *userdata), void *userdata);

#endif
