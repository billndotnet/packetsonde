# Traceroute reply metadata and MPLS tunnel detection: design

Date: 2026-12-31
Status: approved by Bill 2026-12-31
Scope: agent traceroute modules (ICMP/Paris, UDP, TCP, Dublin), priv worker, `psctl`, `packetsonde probe traceroute` (local and `--via`)

## Intent

Traceroutes from the agent show stars in the middle of paths, dark tails, and
hops that are simply absent. The absent hops are often MPLS tunnels that hide
their interior routers. Today a `traceroute.hop` frame carries only the
responder address, RTT and ICMP type/code; everything else in the reply is
thrown away.

Bill's direction: detect MPLS, and "maximize the value of response data by
parsing as much as we can".

This design does two things:

1. Parse every useful field out of the replies the agent already receives and
   publish it on the hop frame.
2. Use those fields, plus one echo ping per responding hop, to detect MPLS
   tunnels and say how many routers they hide.

Stars and dark tails are a separate follow-up project (an agent-side rescue
pass that re-probes silent TTLs with other protocols and probes the
destination directly). It is not designed here, but it will consume the
metadata this project produces (reply TTL gives the destination's distance).

## Goals

- Every answered hop carries the facts the reply contained: reply TTL, quoted
  TTL, ICMP extensions (MPLS labels, interface info), NAT and rewrite
  evidence, MTU, TCP handshake fields.
- A trace reports MPLS tunnels as segments: where, what kind, how many hidden
  routers, how sure.
- All new output is additive. Existing consumers keep working unchanged.
- The full suite (every method, reply metadata, pings, MPLS segments) is
  available through `--via`, including multi-hop via chains.
- The CLI shows labels per hop and a hidden-hop line between hops.

## Non-goals

- Naming the hidden routers (revelation traces to the tunnel exit). Follow-up;
  it reuses the segments reported here.
- The rescue pass for stars and dark tails. Next project.
- Alias resolution, adaptive Dublin flow counts.
- Rendering in the UE client (separate repo). The frames are documented so
  the client can adopt them.

## Anti-goals

- A hop is never dropped, delayed or altered because its metadata failed to
  parse. Metadata is best effort; the hop is not.
- Hidden routers are never inserted into the hop list. They are reported as
  a segment between two real TTLs. Hop numbering stays the probe TTL.
- Inference is never presented as fact. Facts live on the hop; inference
  lives in segments with a kind, evidence list and confidence.
- The per-hop ping must not cause new silent hops (ICMP rate limits on shared
  routers). It is paced and can be turned off per request.
- Reply bytes are untrusted input. No parser may read out of bounds on any
  input.

## Constraints

- C, inside the existing agent. The priv worker owns raw sockets and hands
  packets to modules; modules own probe encoding and reply matching; the
  shared engine (`trace_engine.c`) owns TTL scheduling and publish order.
- Linux and macOS. On macOS, TCP replies arrive through the pcap reply
  capture, not a raw socket.
- IPv4 raw ICMP delivers the full outer IP header. IPv6 raw sockets deliver
  none: the priv worker prefixes a synthetic 40-byte IPv6 header that today
  carries only the source address (hop limit byte is 0).
  `IPV6_RECVHOPLIMIT` is already enabled on the socket.
- The engine takes time from the caller and must stay deterministic under
  test.
- Hop JSON is built in a 1024-byte stack buffer per module. It must grow.
- Four modules each have their own reply parser and their own `publish_hop`.

## Approaches

### How deep to go on MPLS

1. **Passive only.** Parse extensions, quoted TTL and reply TTL. No extra
   probes. Finds explicit, implicit and opaque tunnels; invisible tunnels
   only as a weak hint.
2. **Passive plus one echo ping per responding hop.** The ping's reply TTL,
   compared with the time-exceeded reply TTL, gives a much firmer count for
   invisible tunnels on routers whose two reply types start from different
   TTLs (the Juniper signature), and a second signal for implicit tunnels.
   About one extra probe per hop.
3. **Revelation.** Trace to the tunnel exit to name the hidden routers.
   Extra traces per tunnel.

**Chosen by Bill: 1 and 2 together now, 3 as a follow-up.**

### Where inference runs (Claude's call)

- **In the agent**, in one pure function over the trace's hop facts. Every
  consumer (CLI, Python, Go, UE) gets the same answer. Chosen.
- In each consumer. Rejected: the same logic four times.

### Where parsing lives (Claude's call)

- **One shared parser** used by all four modules. Chosen: the outer header,
  the quote and the extensions are identical across probe protocols.
- Extend each module's parser. Rejected: four copies of bounds-sensitive
  code.

## Design

### 1. Shared reply parser: `reply_meta.[ch]`

A pure function, no I/O, no allocation:

```
int ps_reply_meta_parse(int af, const uint8_t *pkt, uint32_t len,
                        const struct ps_probe_sent *sent,   /* may be NULL */
                        struct ps_reply_meta *out);
```

`pkt` is what the module receives today (IPv4: outer IP header first; IPv6:
synthetic header first). `sent` describes the probe as sent (TTL, TOS, source
address, UDP checksum, IP length) so rewrites can be detected. Every field in
`out` has a presence flag. A parse failure in one section leaves that section
absent and the rest intact.

Modules keep their own matching code (id/seq, ports, job demux). They call the
shared parser once a reply is matched and pass the result to the engine.

Fields:

**Outer header (every reply)**
- reply TTL / hop limit
- TOS byte (DSCP and ECN), IPv4 only unless traffic class is cheap to get
- IPv4 ID and DF bit
- total reply size

**Derived from reply TTL**
- initial TTL guess: the smallest of 32, 64, 128, 255 that is ≥ reply TTL
- return path length: initial TTL − reply TTL

**ICMP error body**
- type and code (already published) plus a code name
- next-hop MTU for "fragmentation needed" (IPv4). Probes are small and sent
  without DF, and the ICMPv6 filter drops "packet too big", so this will
  rarely fire today; it is parsed so the follow-up work gets it for free. The
  filter is not changed here.

**Quoted datagram**
- quoted TTL / hop limit (the probe's TTL on arrival at the responder)
- quoted TOS, and whether it differs from what was sent
- number of bytes quoted (minimal 28 vs full packet)
- quoted destination differs from the target (DNAT)
- quoted source differs from the probe source (SNAT), only in modules that
  already know their source address (TCP today). No new source lookups.
- quoted IP length differs from what was sent

Not included: quoted UDP checksum comparison. IPv4 UDP probes go out with
checksum 0 and a kernel-filled source, so it can never fire without changing
the probe bytes, and probe bytes (flow identity) do not change in this
project.

**ICMP extensions (RFC 4884)**
- Located by the length field; when the length field is 0 and the message is
  long enough, also try the legacy fixed offset (128 bytes of quote). The
  extension header version must be 2 and its checksum must verify (a zero
  checksum is accepted, as RFC 4884 allows).
- Class 1, MPLS label stack (RFC 4950): label, traffic class, bottom flag and
  TTL for each entry (cap 8 entries).
- Class 2, interface information (RFC 5837): role, ifIndex, address, name,
  MTU.
- Any other class: class, c-type and payload as hex (capped), so nothing is
  lost.

**Destination replies**
- TCP SYN-ACK / RST: flags, window, and options (MSS, window scale, SACK
  permitted, timestamps present)
- Echo reply and port unreachable: the outer header fields above

### 2. IPv6 hop limit

The priv worker reads the hop limit from the `IPV6_HOPLIMIT` control message
and writes it into byte 7 of the synthetic header. 0 keeps meaning "unknown".
Traffic class is added the same way (`IPV6_RECVTCLASS`) if it costs nothing.

### 3. Per-hop echo ping

Once a hop has answered with time-exceeded, the engine schedules one ICMP
echo request to that responder address (normal TTL). The reply gives:

- echo reply TTL, its initial TTL guess and return path length
- ping RTT
- whether the router answers pings at all

Rules:

- One ping per distinct responder address. No retry.
- Results are cached agent-wide per address for 10 minutes, so concurrent and
  repeated traces through the same provider routers ping each router once.
  The cache sits beside the existing low-TTL pacing bucket (already global
  engine state, with a reset hook for tests).
- Pings are paced agent-wide: at most one every 20 ms across all traces.
  Pings do not draw from the low-TTL probe bucket, so they never slow another
  trace's first hops.
- The engine gets a new op, `send_ping(addr)`, and a new entry point,
  `ps_tr_on_ping_reply(addr, meta, rx)`. Each module implements the send with
  an ICMP socket. The engine stays protocol-agnostic and testable.
- Hop frames are not republished for ping results. Ping results travel in the
  analysis frame (section 5).
- After the last hop is published the trace waits for outstanding pings for
  at most 1.5 s (inside the existing 3 s linger), then publishes the analysis
  frame. `traceroute.complete` is not delayed.
- Request field `hop_ping` (bool, default true) turns it off.

### 4. MPLS inference: `mpls_infer.[ch]`

A pure function over the trace's hops, run when the trace completes. It emits
segments. Kinds follow the published taxonomy (Donnet et al.; Vanaubel et
al., "Through the Wormhole", IMC 2017):

| Kind | Evidence | Hidden count |
|---|---|---|
| explicit | consecutive hops carry MPLS label stacks | 0: the routers are visible; the segment marks them as one tunnel |
| implicit | no labels, but quoted TTL climbs above 1 across consecutive hops; or time-exceeded return length exceeds echo return length and the gap shrinks hop by hop | 0: visible routers, tunnel inferred |
| explicit (single) | a lone labelled hop whose label TTL is 1 | 0: a one-router tunnel |
| opaque | a lone labelled hop whose label TTL is not 1 (typically just under 255, e.g. 252) | about 255 − label TTL, marked exact to ±1 |
| invisible (measured) | a hop whose time-exceeded initial TTL is 255 and echo initial TTL is 64, where (time-exceeded return length − echo return length) is larger than at the previous measurable hop | the increase |
| invisible (suspected) | return path length jumps by ≥ 3 more than the forward hop count between two adjacent answered hops | the excess, low confidence |

Each segment carries `from_ttl`, `to_ttl`, `kind`, `hidden_hops`,
`hidden_exact`, `confidence` (`high` / `medium` / `low`) and an `evidence`
list naming the signals that fired. Silent hops break adjacency: the
suspected rule needs two answered hops at consecutive TTLs.

Localising the measured rule: the return-length difference is a property of
the return path, so every such router downstream of a tunnel shows it too.
Only the increase over the previous measurable hop counts, and the segment is
placed at the first hop where the increase appears. When the previous hop is
not measurable (different TTL signature, or no ping reply), the segment spans
from the last measurable hop to this one and its confidence drops one level.

The off-by-one in the opaque count and the exact thresholds are to be
checked against the paper before coding; where the paper and this table
disagree, the paper wins.

### 5. Frames

`traceroute.hop`, new optional keys on answered hops:

```json
{
  "reply":  { "ttl": 247, "init_ttl": 255, "return_hops": 8, "tos": 0,
              "ip_id": 4411, "df": false, "size": 168 },
  "quote":  { "ttl": 1, "bytes": 140, "tos_changed": false,
              "dst_changed": false, "src_changed": false,
              "cksum_changed": false },
  "mpls":   [ { "label": 24015, "tc": 0, "s": true, "ttl": 1 } ],
  "iface":  { "role": "incoming", "ifindex": 12, "name": "xe-0/0/1",
              "addr": "10.0.0.1", "mtu": 9192 },
  "ext":    [ { "class": 9, "ctype": 1, "hex": "…" } ],
  "mtu":    1480,
  "tcp":    { "flags": "SA", "window": 65535, "mss": 1460, "wscale": 7,
              "sack": true, "ts": true }
}
```

A key is present only when its data is. Existing keys are untouched.

Each hop is published once, as today. `traceroute.complete` is unchanged.

New frame `traceroute.analysis`, published once per trace after
`traceroute.complete` (within 1.5 s), carrying everything that needs more
than one reply to know:

```json
{
  "job_id": "…", "destination": "…", "dest_ip": "…",
  "pings": [
    { "address": "192.0.2.9", "hop_numbers": [6], "replied": true,
      "ttl": 56, "init_ttl": 64, "return_hops": 8, "rtt_ms": 12.3,
      "cached": false }
  ],
  "mpls_segments": [
    { "kind": "invisible", "from_ttl": 7, "to_ttl": 8, "hidden_hops": 4,
      "hidden_exact": false, "confidence": "medium",
      "evidence": ["te_init_255_echo_init_64", "return_len_gap"] }
  ]
}
```

Consumers that stop listening at `traceroute.complete` lose nothing they have
today. The follow-up rescue pass will report through the same frame.

### 6. Dublin

Dublin has its own state machine and frame shape. It uses the shared parser
and publishes the same per-hop fact keys. It does not send hop pings and does
not report segments in this version.

### 7. CLI

`psctl` is the agent-frame consumer in this repo. Its text and quiet trace
output is already stale (it looks for `hop`, `ip`, `rtt_ms`; the agent
publishes `hop_number`, `address`, `rtts`), appends a line per frame, and
does not replace a hop on `"correction": true`. That is fixed first: hops are
kept by TTL, corrections replace, and the trace is printed in TTL order.

Then it prints labels after the hop, in the style people know from
`traceroute -e`, and a marker line between hops for a hidden segment once
the analysis frame arrives:

```
 6  ae-3.cr1.example.net (192.0.2.9)  11.8 ms  [MPLS 24015 ttl=1]
    ~4 hidden hops (MPLS tunnel, invisible, medium confidence)
 7  192.0.2.77  19.2 ms
```

NAT or rewrite evidence prints as a short tag at the hop where it first
appears (`[NAT]`, `[TOS rewritten]`), not on every hop behind it.
`psctl --json` passes frames through, including the new one.

### 8. `packetsonde probe traceroute` as an agent client (local and `--via`)

Today `packetsonde probe traceroute` runs the library's own unprivileged IPv4
tracer (`src/lib/traceroute.c`). `--via` does not change that: the remote
agent's listener forks the same command on the remote host, so a via trace
also uses the library tracer and never reaches the agent's trace modules.

Change: the command becomes a client of the agent on the host where it runs.

- `--engine auto|agent|local`, default `auto`. `auto` uses the agent when its
  socket is reachable and falls back to the library tracer otherwise. `agent`
  fails with a clear error when there is no agent. `local` is today's
  behaviour.
- Socket: `--agent-socket PATH`, else `PS_AGENT_SOCKET`, else the default
  `psctl` uses.
- Method mapping: `--proto icmp` → `icmp`; `--proto icmp --mode paris` →
  `paris`; `--proto udp` (classic or paris) → `udp`; `--proto tcp` → `tcp`
  with `--port`; `--mode dublin` → `dublin`.
- New flags, passed through to the request: `--hop-wait MS`, `--no-hop-ping`.
- Findings are emitted once the trace has finished (analysis received, or
  2.5 s after `traceroute.complete`), in TTL order, one per TTL, final state
  only. Findings are an append-only stream, so corrections are folded in
  before emitting rather than emitted as duplicates.
- `probe.traceroute.hop` keeps its evidence keys (`proto`, `mode`, `ttl`,
  `rtt_us`, `reached_dst`, `ptr`, `traced`) and gains `"engine":"agent"` plus
  the hop frame's metadata keys verbatim (`reply_kind`, `icmp_type`,
  `icmp_code`, `icmp_code_name`, `reply`, `quote`, `mpls`, `iface`, `ext`,
  `mtu`, `tcp`; Dublin adds `flow_id`). Library-tracer findings gain only
  `"engine":"local"`.
- New finding `probe.traceroute.analysis`, one per trace: evidence carries
  `traced`, `pings` and `mpls_segments` from the analysis frame. Text output
  shows labels on hops and the hidden-hop line, as `psctl` does.
- `--via`: no protocol change. The remote subprocess is the same command and
  talks to the remote agent. The listener passes its agent's socket path to
  the subprocess in `PS_AGENT_SOCKET`; if the agent has no Unix socket, the
  subprocess falls back to the library tracer. Findings come back through
  the existing passthrough with `via_agent` added. Multi-hop chains work
  unchanged.

Consequence to be aware of: an authorized via client can now start traces on
the remote agent's privileged engine, where before it got the unprivileged
library tracer. `traceroute` is already on the listener's probe allow-list and
arguments are already validated; nothing new is opened, but the probes are
more capable.

The library tracer itself is not improved here.

## Testing

- `reply_meta`: unit tests from byte fixtures: plain time-exceeded, RFC 4884
  compliant with MPLS, legacy offset-128 extension, bad extension checksum,
  multi-entry label stack, interface info, IPv6 variants, TCP options, and
  truncated or corrupt variants of each. Every test also runs with the buffer
  cut at every length from 0 to full; none may read out of bounds (run under
  ASan).
- `mpls_infer`: table tests, one or more per segment kind, plus negatives
  (ordinary asymmetric return path must not produce a measured segment;
  silent hops must not produce a suspected one).
- Engine: ping scheduling, agent-wide pacing and cache, one ping per address,
  the bounded wait before the analysis frame, `hop_ping: false`, all on the
  synthetic clock.
- `psctl`: hop replacement on correction, TTL-ordered output, the new lines.
- `probe traceroute`: against a fake agent socket replaying recorded frames:
  method mapping, findings content, fallback when no agent, and the same
  through the via listener.
- Modules: existing tests extended to assert the new keys and that old keys
  are byte-for-byte unchanged when no metadata is present.
- Live: traces through the user-owned agent socket to targets behind known
  MPLS carriers, compared against `traceroute -e` and `mtr -e`. An agent
  restart needs Bill (sudo).

## Left to the builder

- Struct layouts, how metadata is carried on `struct ps_tr_hop` (inline or a
  side table), and the JSON buffer size.
- Which socket each module uses for the ping, and how ping replies are told
  apart from ICMP-mode probe replies (a reserved id/seq range is the obvious
  way).
- Whether IPv6 traffic class is worth the extra socket option.
- Code-name tables for ICMP codes.
- CHANGELOG entry and the frame documentation update.

## Decisions (Bill, 2026-12-31)

1. Ping results and MPLS segments go in the new `traceroute.analysis` frame
   after `traceroute.complete`. Hops are not republished and `complete` is
   not held back.
2. The full suite must work through `--via`. `packetsonde probe traceroute`
   becomes a client of the local agent, with the library tracer as fallback;
   this is part of this project.

## Follow-ups, in order

1. Rescue pass for stars and dark tails (agent-side; reports through
   `traceroute.analysis`).
2. Revelation traces that name the routers hidden in a detected tunnel.
