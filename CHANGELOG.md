# Changelog

All notable changes to packetsonde. Format roughly follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Fixed — `probe sweep` counted replies to other programs' pings
- On macOS every ICMP datagram socket receives all echo replies, and a sweep matched them by sequence number alone. A traceroute or another ping running at the same time could report a dead target as up, with a wrong RTT. A reply now counts only if it carries this run's own payload.

### Added — traceroute reply metadata, per-hop pings and MPLS tunnel detection
- **Every answered hop now says everything its reply said.** `traceroute.hop` frames (ICMP / Paris, UDP, TCP, Dublin) gain optional keys, present only when the reply carried the information and always after the existing keys (`correction` stays last):
  - `icmp_code_name` next to `icmp_code` (`admin_prohibited`, `frag_needed`, `port_unreachable`, ...).
  - `reply`: `ttl`, `init_ttl` (the guessed start: 32 / 64 / 128 / 255), `return_hops`, `size`, `tos`, `df`, `ip_id`. On IPv6 the hop limit comes from the kernel through the privileged worker (its synthetic IPv6 header now carries it; both binaries must be upgraded together).
  - `quote` (ICMP errors): `ttl` (the TTL our probe had when it expired: above 1 means a tunnel or a rewriting middlebox), `bytes`, and `tos_changed` / `dst_changed` / `len_changed`, plus `src_changed` where the probe's source is known (TCP). A changed address is a NAT in the path.
  - `mpls`: the RFC 4950 label stack, `[{"label":24015,"tc":0,"s":true,"ttl":1}]`; `iface` (RFC 5837: `role`, `ifindex`, `addr`, `name`, `mtu`); `ext` (other RFC 4884 objects, hex); `mtu` (IPv4 fragmentation needed); `tcp` (the destination's SYN-ACK or RST: `flags`, `window`, `mss`, `wscale`, `sack`, `ts`).
  ```json
  {"job_id":"j1","destination":"example.net","dest_ip":"192.0.2.50","hop_number":6,
   "address":"10.0.0.6","hostname":"10.0.0.6","rtts":[13.0],"is_filtered":false,
   "reply_kind":"time_exceeded","icmp_type":11,"icmp_code":0,
   "reply":{"ttl":247,"init_ttl":255,"return_hops":8,"size":168,"tos":0,"df":false,"ip_id":1},
   "quote":{"ttl":1,"bytes":128,"tos_changed":false,"dst_changed":false,"len_changed":false},
   "mpls":[{"label":24015,"tc":0,"s":true,"ttl":1}]}
  ```
  Reply bytes are untrusted: the parser (`src/agent/src/reply_meta.{h,c}`) is bounds-checked and tested against every truncation of its sample packets under ASan / UBSan. A frame that would not fit with metadata is published without it.
- **One echo ping per responding hop** (ICMP / Paris, UDP, TCP traces). Once a hop has answered with time-exceeded its address gets a single ICMP echo request (id `0x5350`, TTL 64). The echo reply's TTL next to the time-exceeded's is what shows an MPLS tunnel that hides its routers. Pings never delay the trace: all traces together send at most one per 20 ms, a router is pinged once per 10 minutes however many traces cross it (agent-wide cache, 1024 entries), the destination, unreachable hops and IPv6 link-local addresses are not pinged, and `traceroute.complete` is published exactly when it was before. `"hop_ping": false` on `traceroute.request` turns them off (`psctl ping` does).
- **New frame `traceroute.analysis`**, published once per ICMP / Paris / UDP / TCP trace after `traceroute.complete`: as soon as the trace's pings have settled, and no later than 1.5 s after it. Dublin traces publish none. Hops are not republished.
  ```json
  {"job_id":"j1","destination":"example.net","dest_ip":"192.0.2.50",
   "pings":[{"address":"10.0.0.6","hop_numbers":[6],"replied":true,"ttl":58,
             "init_ttl":64,"return_hops":6,"rtt_ms":12.9,"cached":false}],
   "mpls_segments":[{"kind":"invisible","from_ttl":6,"to_ttl":7,"hidden_hops":4,
                     "hidden_exact":false,"confidence":"medium",
                     "evidence":["te_init_255_echo_init_64","return_len_gap"]}]}
  ```
  `mpls_segments[].kind` (after Donnet et al. and Vanaubel et al., "TNT"): `explicit` (routers show labels; nothing hidden), `implicit` (no labels, but the quoted TTL is above 1 or the time-exceeded return path is longer than the echo reply's and shrinks hop by hop; nothing hidden), `opaque` (one labelled hop whose label TTL is just under 255: about `255 - ttl` routers hidden before it), `invisible` (no labels: measured from the time-exceeded / echo-reply return lengths on routers that start them at 255 / 64, or suspected from a jump in return path length). For `opaque` and `invisible`, the hidden routers sit between `from_ttl` and `to_ttl`. Counts are estimates unless `hidden_exact`. Segments are reported, never turned into hops. The thresholds (`src/agent/src/mpls_infer.h`) are this project's and not yet tuned against live paths.
- **Consumers:** key hops by `hop_number` (plus `flow_id` for Dublin) and replace on a later frame for the same key (`correction`); do not append. Wait for `traceroute.analysis` up to about 2.5 s after `traceroute.complete`, and do without it if it does not come (older agents, Dublin).
- **`packetsonde probe traceroute` runs on the agent's engine.** New flags: `--engine auto|agent|local` (default `auto`: the local agent when one is listening, else the in-process tracer as before), `--agent-socket PATH` (default `$PS_AGENT_SOCKET`, then the agent's default path; the global `--socket` also counts), `--hop-wait MS`, `--no-hop-ping`. Methods map as: `--proto icmp` → `icmp`, `--proto icmp --mode paris` → `paris`, `--proto udp` → `udp`, `--proto tcp [--port N]` → `tcp`, `--mode dublin` → `dublin`. On the agent engine:
  - `probe.traceroute.hop` evidence gains `"engine":"agent"` and, copied from the hop frame, `reply_kind`, `icmp_type`, `icmp_code`, `icmp_code_name`, `flow_id`, `mpls`, `reply`, `quote`, `mtu`, `tcp`, `iface`, `ext`; the title gains ` [MPLS <label>]`. Findings are emitted when the trace has finished, in (flow, TTL) order, one per hop (a corrected hop once).
  - New finding `probe.traceroute.analysis`: title `MPLS: <n> tunnel segment(s), <m> hidden hop(s); after hop N: ~4 hidden hops (MPLS tunnel, invisible, medium confidence)` or `MPLS: no tunnels detected`; low-confidence segments stay in the evidence but are left out of the counts and the hidden-hop lines (the title says `(<k> low-confidence guesses not counted)`), in `psctl trace` as well; evidence `traced`, `engine`, `mpls_segments`, `pings` (`"pings_omitted":true` if the ping list of a very long path does not fit a finding).
  - New finding `probe.traceroute.paths` for Dublin (flow count, distinct paths, divergence / convergence hops).
  - The in-process tracer's findings are unchanged except for `"engine":"local"`.
- **`--via` traceroutes use the remote agent's engine.** The remote agent's listener points its `packetsonde probe traceroute` subprocess at the agent's own socket (`PS_AGENT_SOCKET`, exported by the agent; `none` when the Unix socket is disabled) and locks that choice (`PS_AGENT_SOCKET_LOCKED`): `--agent-socket` in a via request is stripped and ignored. No change to the via wire protocol. The subprocess does not open the socket node: the agent makes a socket pair, keeps one end as an ordinary client of its own IPC server (`ps_ipc_server_client_pair`) and the subprocess inherits the other as descriptor 3 (`PS_AGENT_SOCKET_FD`). So it also works for an agent started as root that gave its socket to a client user (mode 0600) and dropped privileges, and with the Unix socket disabled, without any change to socket permissions or the peer-uid check. At most 4 of the agent's 8 client slots go to via traceroutes at a time, so they cannot lock out socket clients; when none is free, or the agent does not answer, the trace runs on the in-process tracer (`"engine":"local"`).

### Fixed — `psctl trace` output
- `psctl trace` in text and quiet mode printed `?` for every hop: it read `hop` / `ip` / `rtt_ms`, which the agent never sent. It now reads `hop_number` / `address` / `hostname` / `rtts`, prints hops in TTL order, counts a corrected hop once, tags hops (`[MPLS 24015 ttl=1]`, `[NAT]`, `[TOS rewritten]`), and after the analysis arrives reprints the path with lines such as `~4 hidden hops (MPLS tunnel, invisible, medium confidence)` where routers are hidden. Frames are matched on their `job_id` value instead of a substring of the payload. JSON mode passes every frame through, `traceroute.analysis` included.

### Changed — traceroute hops are published as they answer
- **An intermediate hop no longer waits for a silent TTL in front of it.** A time-exceeded reply that arrives while an earlier TTL is still being retried is published at once instead of after that TTL's retries (up to the whole hop wait, 3.1 s by default and up to 10 s). It is not published again when the trace catches up. Destination and unreachable replies, silent hops and `traceroute.complete` still go out in TTL order, so a trace never reports a hop past its end. `traceroute.hop` frames can therefore arrive out of TTL order; consumers place them by `hop_number` (N3 already does), and `psctl` prints them as they come.

### Added — per-request hop wait for traceroutes
- **`hop_wait_ms` on `traceroute.request`** (optional): the total wait for an unanswered TTL across its attempts. The default 0.8 s / 0.8 s / 1.5 s schedule (3.1 s) scales to it, so 1550 gives 0.4 s / 0.4 s / 0.75 s; values clamp to 500-10000 ms, and 0 or absent keeps the default. It applies to ICMP / Paris, UDP and TCP (through the shared engine; the RTT-based waits stay capped by the scaled values) and to Dublin. N3 sends it from its "Unanswered hop wait" setting.

### Fixed — config traps on first start
- **Config values may be quoted and carry inline comments.** The `.toml` / `.conf` parser now drops a trailing comment (`#` or `;` after whitespace, outside quotes) and one pair of surrounding quotes. Before, `url = ""   # e.g. https://...` read as a non-empty URL (the agent tried to enroll against it) and quoted values broke keys read directly (`[network] listen`, `[agent] socket`, `socket_user`, `[modules]` booleans). A `#` inside a word (`http://h/p#frag`) or inside quotes is kept.
- **`packaging/packetsonded.toml`:** the `[central]` block is commented out (with its comments on their own lines, safe for older agents too); `packetsonde_bin` is no longer set to `/usr/local/bin/packetsonde`, which is wrong for the .deb (`/usr/bin`) and broke `--via` and `sweep.request`: the default, `packetsonde` from PATH, finds both.
- **`packetsonde.conf.default`** no longer says active probing is "disabled by default": the traceroute and probe modules are loaded unless set to false (they probe only on request), and `icmp_traceroute` is always loaded.

### Fixed — TCP traceroute and TCP probe on macOS / BSD
- **The destination's SYN-ACK / RST is now seen on macOS.** BSD kernels never deliver inbound TCP segments to a raw socket, so on macOS a TCP traceroute never reached its destination (it ended on the dead gap or `max_hops`) and the TCP probe reported open and closed ports as `filtered`. On non-Linux systems both modules now read those replies from a capture on the outgoing interface (the one that owns the source address toward the target), limited by BPF to SYN / RST segments addressed to the module's own source-port range (`tcp and dst portrange LO-HI and tcp[tcpflags] & (tcp-syn|tcp-rst) != 0`, snaplen 128). One capture per interface, opened on the first job that needs it and kept. Linux is unchanged (the raw socket receives the replies; no capture is opened). Shared helper: `src/agent/src/tcp_reply_capture.h`.
- **TCP traceroute: every SYN is its own flow.** Each probe now leaves from its own source port, taken in rotation from 0x6000-0x6FFF (was: one port per target, with the TTL only in the sequence number). A NAT or stateful firewall tracks a 4-tuple as one connection; with all of a trace's SYNs on one 4-tuple it dropped the later SYNs or their replies, which showed as "two hops, then silence" (`dead_gap` at hop 14) on roughly every other trace, a fully silent path on others, and the destination credited to a TTL up to three hops too high. The port names the trace, TTL and attempt, and the sequence number (`(attempt << 8) | TTL`) must agree with it. The cost: a TCP trace no longer holds one ECMP flow, so behind per-flow load balancers consecutive hops can come from different paths (as with `traceroute -T`); ICMP/Paris and UDP still hold one flow. This replaces the TCP half of "Stable flows across re-traces" below.
- **Captured packets are no longer left waiting in the worker.** The privileged worker took one packet per wake-up from a capture; when two arrived together the second stayed in libpcap's buffer until some later packet arrived. On the narrow reply capture above that made a multi-port TCP probe report an open port as `filtered`. The worker now drains a capture on each wake-up (up to 64 packets, and again at once if it hit that bound).
- **Captured packets are dispatched to active modules that ask for a capture.** `on_packet` used to be called for `PS_MOD_PASSIVE` modules only; it is now also called for modules flagged `PS_MOD_NEEDS_PCAP`. The `discovery.control` list and enable/disable-all still cover passive modules only.

### Changed — traceroute agents: fewer timeouts, better accuracy
- **UDP traceroute keeps one flow per trace.** Every probe now goes to destination port 33434 from the job's source port; the TTL and the attempt are coded in the UDP length (`12 + (ttl - 1) * 3 + attempt` bytes of UDP, so probes are 32-223 bytes on the wire). The classic `33434 + hop` port made each TTL its own ECMP flow: where two branches differ in length, alternate TTLs took different branches, so a router showed up at two adjacent hops and its neighbour was skipped, and some TTLs wandered onto a branch that never answers. The length is outside the ECMP hash, sits in the 8 transport bytes every ICMP error quotes, and survives NAT and NAT64 / 464XLAT (the IP id comes back as 0 there). A reply whose quoted length is not one of ours is ignored. Retries stay on the same flow.
- **A silent TTL no longer stalls the trace** (ICMP / Paris, UDP, TCP). The engine's fixed blocks of 4 TTLs became a sliding window: up to 4 TTLs are in flight, and when one is answered or given up the next TTL starts, while a silent TTL works through its retries on its own timer. Each hop is published as soon as every TTL before it is settled (still strictly in TTL order), so the first hops appear at once instead of after their block's slowest member. Once the destination (or an unreachable) has answered, no further TTL is started. The retry bound now reads "3 hops directly below were given up as silent"; a dead tail still costs one timeout per 4 hops.
- **Timeouts follow the path's RTTs** (ICMP / Paris, UDP, TCP). Until the first reply the waits are 0.8 s / 0.8 s / 1.5 s as before; after that an attempt waits 3 x the slowest RTT seen so far + 100 ms, never less than half and never more than the fixed value (so 0.4 s / 0.4 s / 0.75 s on a fast path). A reply that arrives after its attempt timed out is still used, with the RTT of the attempt it answers. On a 23-hop path with two silent routers, a trace that took about 7.5 s now takes about 2.6 s with the same number of probes.
- **Silent TTLs are retried** (ICMP / Paris and Dublin). A TTL that gets no reply is re-sent up to 2 more times (waits 0.8 s, 0.8 s, 1.5 s) before it is published as `*`; answered TTLs are never re-sent. Retries stop once 3 consecutive hops have been silent, so a dead tail still costs one timeout per window. The attempt number rides in the probe (ICMP sequence high byte; Dublin UDP length), so the RTT is measured against the attempt that was answered. The ICMP windowing moved into a shared engine (`src/agent/src/trace_engine.{h,c}`); `max_hops` is now capped at 64.
- **Late replies are no longer discarded** (ICMP / Paris and Dublin). A reply for a TTL that was already published as `*` produces a second `traceroute.hop` frame for that TTL with the same fields plus `"correction": true` (Dublin frames also carry `flow_id`); consumers should replace the hop with the same `job_id` + `hop_number` (+ `flow_id` for Dublin) instead of appending. Corrections are accepted while the trace runs and for 3 s after `traceroute.complete`. Ordinary frames carry no `correction` key.
- **Probes to low TTLs are paced across concurrent traces.** TTLs 1-3 hit the same first routers for every trace, and those rate-limit ICMP errors (Linux: a burst of 6, then about 1/s per peer). Probes to each (address family, TTL 1-3) now draw from one token bucket shared by all traces (burst 6, then one per 500 ms), served oldest-waiting first so retries do not starve other jobs' first probes. A held probe's timeout starts only when it is sent. The 4 probes of a window go out 25 ms apart instead of at once. The Doubletree first-hop cache was not implemented.
- **Trace replies are no longer dropped under load.** The privilege-separated worker gives `RAW_RESPONSE` frames a 1 MiB priority backlog instead of dropping them when the agent is briefly backed up (capture frames are still lossy and wait behind them), and drains up to 32 packets per socket wake-up. On the agent side, replies that arrive while it waits for a command acknowledgement get their own 256-entry queue and are handed out first, so a burst of capture data no longer crowds them out. Plain ICMP / ICMPv6 raw sockets are shared by all modules (each reply crosses the pipe once instead of four times) and are type-filtered in the kernel (ICMPv4 echo reply / unreachable / time exceeded via `ICMP_FILTER` on Linux; ICMPv6 via `ICMP6_FILTER` everywhere). Raw TCP sockets of the TCP traceroute and TCP probe modules get a destination-port BPF filter on Linux (they used to receive every inbound TCP segment, the SSH tunnel included), and the UDP traceroute / Dublin send sockets are marked send-only (never read; inbound dropped in-kernel on Linux). `CREATE_RAW_SOCKET` gained an optional 8-byte form carrying these options; the 2-byte form is still accepted.
- **RTTs come from transport timestamps.** The worker asks the kernel to stamp received packets (`SO_TIMESTAMPNS` on Linux, `SO_TIMESTAMP` on macOS / BSD; its own clock if neither works), reads them with `recvmsg`, and sends the stamp ahead of the packet in `RAW_RESPONSE` (8-byte wall-clock usec, the `PACKET_DATA` layout). It stamps each send right after `sendto` and returns it in the `SEND_RAW` acknowledgement. The agent maps both onto its monotonic clock, so the pipe round trip and main-loop latency no longer inflate RTTs. Priv protocol change: both binaries must be upgraded together.
- **ICMP destination hop count.** When the destination answers a later TTL of a window while earlier TTLs are silent, those TTLs are always re-probed (even where ordinary retries are off), so the destination is no longer reported 1-3 hops too far.
- **UDP and TCP traceroute use the same engine as ICMP/Paris.** One probe per TTL, 4 TTLs at a time (instead of 3 identical probes per hop, one hop at a time with a 3 s timeout), silent-TTL retries, the 12-hop dead gap (a firewalled tail no longer walks to `max_hops`), low-TTL pacing and late-reply corrections. The attempt travels in the UDP length (payload padded) and in the TCP sequence number (`(attempt << 8) | TTL`). Hops carry one RTT. TCP hops now have `reply_kind` (`time_exceeded` / `unreachable` / `tcp_reply`) and the ICMP type and code on every answered hop. `max_hops` is capped at 64.
- **Stable flows across re-traces.** Dublin's flow ports are derived from the destination instead of the job slot, so repeating a trace follows the same ECMP paths. (TCP traceroute did the same with its source port; that was replaced by one port per probe, see above.) TCP traceroute moved to ports 0x6000 and up; its old range overlapped `tcp_probe`'s.

### Added — observation dedupe with preserved temporal data
- **Repeat sightings are collapsed before they are shipped to central.** The first sighting of a content key is sent at once; repeats inside the key's window (default 900 s, `discovery.dns` 300 s) are counted and sent as ONE summary event when the window ends, carrying `dedupe` = `since` / `first` / `last`, the repeat count `n`, inter-arrival `gap_min` / `gap_max` / `gap_mean` and a run-length timeline `seen` (at most 32 `[offset_s, n]` pairs), all inside the signed envelope. Central count = 1 + `n`.
- **A change is never suppressed:** any differing field (a new MAC for an IP, an extra DNS answer) is a new sighting at once, and a neighbor whose content changes closes its old window's summary first. Volatile fields (`ts`, `seen_at`, `first_seen`, `last_seen`, `count`, `seq`, `id`, `timestamp`, `observed_at`, `ttl`) are ignored at any depth; DNS answers are compared as a sorted set. The canonical key format is specified in `src/agent/src/obs_dedupe.h` with shared test vectors in `src/agent/tests/fixtures/dedupe_vectors.json`.
- **Bounded:** the table holds `dedupe_table_max` keys (default 2048; the least recently seen is evicted with its summary emitted first) and a summary never exceeds the 4 KiB event limit (timeline coarsened, or the observation replaced by its key digest with `"truncated":true`). Summaries never pass through the 256-slot drop-oldest observation queue: the checkin cycle ships them straight from the dedupe table in batches, and stops flushing while central cannot take them, so they wait instead of being dropped. The part of a summary batch that central did not take (transport failure, 5xx, 408 or 429) is re-staged in order and re-sent byte-identical: central dedups on the deterministic envelope sig, so retry is safe. A batch answered with any other 4xx (400, 413, ...) is treated as poison: logged as failed, not retried; summaries closed early by an eviction or a MAC change are staged (bounded) for the next cycle. Pending summaries also ship on shutdown.
- Config (`[central]`): `dedupe_window_s` (0 disables), `dedupe_window_<kind>` (e.g. `dedupe_window_dns = 300`), `dedupe_table_max`. The `dedupe` object is additive: older centrals ignore it.

### Added — TLS fingerprints
- **JA4 (client) + JA4S (server)** (FoxIO 2023) emitted alongside the existing JA3 / JA3S / JA4X in `tls.metadata` evidence. JA4 surfaces real TLS version via `supported_versions`, drops GREASE, sorts ciphers and extensions for stability under Chrome-style extension shuffling, and includes signature_algorithms in original order. Pure parser on the already-captured `client_hello` / `server_hello` — no new deps, no probe behavior changes.

### Added — process-level detection track (Linux)
Layered, post-exploitation behavioral sensor for the agent's host. Off by default (`[detect]`).
- **Collection primitives** — `fanotify` in the privilege-separated worker captures process/file/socket activity, enriched from `/proc` with an ancestry walk to the owning service/session, fanned out over a multi-consumer activity ring. New `packetsonde watch [--follow]` tails the JSONL records.
- **Declared-policy overwatch** — brain-side module compares observed activity to each unit's own `systemd` sandbox directives and flags violations; `learn` mode accumulates per-unit envelopes and `packetsonde sandbox-suggest <unit>` synthesizes a tightened sandbox stanza.
- **Learned per-exe baseline** — hybrid learn/enforce allowlist keyed by executable across three signals: file paths, network destinations, and spawn parents. Novel → candidate → operator `approve`/`deny` via the new `baseline` verb (denied → anomaly).

### Added — file provenance ("where did this come from?")
- **`detect.file_provenance` findings** — high-signal writes/execs (executable drops to transient paths like `/tmp`/`/dev/shm`, writes to persistence/sensitive paths, execs from transient dirs) are reported to central as observations carrying the writer (`pid`, `start_time`, `exe`, `cmdline`, `uid`), ancestry, sockets, and a best-effort `session_src_ip`. Off by default (`detect_provenance_enabled`).
- **`(pid, start_time)` stable identity** — process records now carry `start_ticks` (`/proc/<pid>/stat` field 22) on the process and each ancestor, making lineage/socket joins PID-reuse-proof.

### Added — fleet + central integration
- **Agent registration/enrollment** — Ed25519 keystore identity, `[central]` config, `packetsonde register` (lands a `pending` agent for operator validation).
- **Observation reporting** — agent ships queued passive findings to central in bounded batches.
- **Relay forwarding** — deep-segment agents reach central through an edge hop (signed, chain-verified ingest).
- **Collector / return-routing** — `packetsonde collect` receives + presents signed findings central-free.
- **Interface monitor + dynamic capture interface** — live capture-interface state and selection.

### Added — recipe framework
- Signed declarative audit recipes that live client-side and are pushed JIT to a remote agent over the `--via` channel; the agent stays a primitive-runner with no offensive content at rest.
- **Schema-2 TLS-aware engine** — `tls_upgrade` / `tls_enum` opcodes, string-list bindings with match-any (`any ~ regex` / `any_in`), cipher peeling, and a `max_tls_probes` budget, so a recipe can classify TLS posture (enumerate offered protocols/ciphers, inspect the leaf cert) rather than only banner-grab.
- **Schema negotiation** — the agent advertises its `max_recipe_schema` in the hello; the CLI declines to push a recipe an older agent can't execute.
- **Authoring verbs** — `recipe sign` wraps canonical recipe JSON in an Ed25519-signed envelope (signature over `recipe_sha256 ‖ author_pub ‖ signed_at_ms`); `recipe verify` checks the signature and re-parses the inner recipe (signature validity and author *trust* are reported separately); `recipe info` summarizes name / version / budgets and, for envelopes, the author fingerprint and signing time.

### Added — reactive traceroute
- **Streaming + early-stop** — `probe traceroute` emits each hop the instant it resolves (no more waiting for the whole walk) and stops on destination-reached or after `--max-gap` consecutive dead hops (default 5), so a dark-tail host no longer walks all 30 TTLs (~24s → seconds). The core is refactored to a per-hop callback; `ps_traceroute_run` stays a thin back-compat wrapper.
- **`--ptr`** — reverse-DNS for hop IPs with a per-IP positive+negative cache (background resolver thread, bounded grace before each hop is emitted).

### Added — live process inspection (`inspect`)
- **`packetsonde inspect` (`--pid N` | `--exe PATH`)** — an mtr-style live dashboard of one process's fanotify profile: files / network destinations / spawned processes with learned-baseline verdicts (covered / novel / anomaly), plus a header of event rates, ancestry, cgroup/MAC, and live sockets. `--pid` follows the process and its live subtree.
- **`profile.v1` stream** — model-first design: the dashboard is renderer #0 of a versioned keyframe+delta stream (game-engine replication shape); `--stream` emits the feed for pipes / a future 3D client. Round-trippable and desync-safe.

### Fixed
- **priv worker exited when the agent stalled with a frame half-written** — the fix for the stream desync below finished a started data frame with a bounded 2 s wait and, if the agent had not drained the socket by then, exited so the agent saw a disconnect. A main-thread stall in the agent longer than that (a TLS handshake, a DNS lookup, module init) while a frame over ~36 KiB was half-written therefore cost a worker exit and an agent restart. The worker now never waits for a data frame: the unsent remainder of a started frame (at most one frame) is copied into a worker-side buffer and finished from the poll loop when the socket becomes writable, and new data frames are dropped whole until it is. A stall of any length now costs dropped frames only, with no corruption, no blocked capture loop and no restart. Command responses are never dropped: they finish any pending remainder first, then wait for the agent, which is reading at that point. The writer becomes unusable only when the agent is gone (or a response cannot be written), and the worker then exits non-zero as before. The drop log now distinguishes frames dropped behind an unfinished one, and the worker logs drops not yet reported when it exits. Regression-locked with `test_priv_stream_integrity` (a 3 s reader stall, a reader that never drains, the buffered remainder finished byte-exact before the next frame, frames larger than the buffer refused, peer close reported as broken).
- **Relay forwarded at most 256 KiB of each ingest frame** — a relay POSTs to central in bodies of at most 256 KiB (`PS_NL_RELAY_FWD_MAX`), and each envelope gains a ~250-byte `relay_path` entry on the way, so any ingest frame whose envelopes outgrew one body (a 64 KiB frame of small envelopes was enough; frames may be up to 1 MiB) lost the surplus, reported as rejected `over relay size cap`. The relay now forwards such a frame in several POSTs, one after another, each body under the cap and complete JSON, every envelope once and in order; the body is still built per call on the heap, so concurrent sessions never share one. The ack's `accepted` is the sum of central's counts, `rejected` is every other envelope in the frame, and a new `posts` field counts the POSTs. Bounds: at most 16 POSTs per frame (a 1 MiB frame of ordinary envelopes needs about six); envelopes beyond that, or larger than the 20000-byte item cap, are still counted as rejected `over relay size cap`. The first POST that fails (transport or non-2xx, which was previously not checked) ends the forward, and the ack says `central forward failed (HTTP <status>)`. Regression-locked with `test_relay_forward` (multi-body builds at exact boundaries, 64 KiB and 1 MiB frames end to end with order checked, the 16-POST bound with a pathological frame, a 503 on the second POST, two concurrent sessions each needing several POSTs).
- **Relay allow list matched any substring; two status replies built with unchecked offsets** — `PS_RELAY_ALLOW_SOURCES` (`[relay] allow_sources`) was checked with `strstr`, so a peer whose fingerprint occurred anywhere in the list text (a fragment of an allowed fingerprint, or text spanning two entries) passed. Entries are now compared whole: the list is split on commas and whitespace, and an entry must equal the peer's full key fingerprint, bare or with the `sha256:` prefix that `packetsonde key fingerprint` prints. The agent's `discovery.control` `list` reply and the flow tracker's `flow.status` payload advanced their offset by each `snprintf` return without a check, the pattern already fixed in the relay forwarder; neither could overflow with today's compiled-in module names and 63-byte interface names, but nothing enforced that. Both are now built with a shared bounded appender (`ps_appendf`, new `src/lib/strbuf.c`, which the relay forwarder now uses too): an entry that does not fit is left out whole, the reply then carries `"truncated":true`, and it is always complete JSON. Regression-locked with `test_strbuf`, `test_relay_forward`, `test_module_registry` and the new `test_flow_tracker_status` (every buffer size, heap-exact for ASAN).
- **Flow tracker leaked a priv-worker pcap handle on every capture stop** — `flow_tracker`'s `stop` and `stop_all` actions only marked their own slot inactive and never called `close_pcap`, so each handle stayed open in the priv worker's handle table, which holds 16 handles for the whole daemon. After 16 start/stop cycles `open_pcap` failed for every module until the agent restarted. `stop`, `stop_all` and module shutdown now release each handle exactly once (a failed close is logged). The agent's priv client also refuses to send a command on a stream already marked broken, so a shutdown that follows a stream failure returns at once instead of writing into the stream and waiting for a reply. Regression-locked with `test_flow_tracker_mod` (a 16-handle table driven through 48 start/stop cycles, `stop_all`, shutdown with captures running, no double close) and `test_priv_stream_integrity`.
- **Relay dropped ingest frames over 64 KiB without answering** — `network_listener` read every session frame into a 64 KiB stack buffer, while `report-central` in relay mode sends ingest frames of up to 256 KiB of envelopes. A larger frame failed the read and the session closed with no ack, so the CLI saw a dead connection and reported `central unreachable / send failed`. Both sides now use the protocol's own limit, `PS_AGENT_FRAME_MAX` (1 MiB): the relay reads each frame into a heap buffer sized to that frame (at most 1 MiB, one frame per session at a time, freed on every path, via the new `ps_ap_read_frame_alloc`), and the CLI refuses before connecting to send a batch whose frame would exceed it, saying so. A frame the relay must refuse (length header over the limit, or not a JSON object) is answered with the protocol's existing `{"type":"error","message":...}` frame (`frame too large (max 1048576 bytes)`, `malformed frame`) instead of a bare close. The CLI now reports a relay `error` frame as `relay refused the batch: <message>`, prints any `detail` the relay puts on its ack (e.g. `source not allowed`, `over relay size cap`), and says when the relay closed the session without an ack; it previously treated any non-hello reply as an ack. Regression-locked with `test_relay_forward` (whole sessions, the CLI's exchange against the relay's session loop, frames at 64 KiB + 1, 1 MiB - 1 and 1 MiB, over-limit refusal, two concurrent large sessions) and `test_agent_proto`.
- **Observations in flight were dropped while central was unavailable** — each checkin cycle drained up to 50 queued observations before POSTing them, so with central down or behind a proxy answering 503 the whole batch was lost every cycle (the rest of the queue was kept). The queue is now peeked, and items leave it only once central has handled them: delivered with a 2xx, or refused for good. A failed batch stays at the head of the queue, in order, and is re-sent as the same bytes next cycle (central dedups on the envelope signature). Policy per answer: 2xx is final, including central's per-envelope `accepted`/`rejected` verdict, so accepted items are never re-sent; transport failure, 5xx, 408 and 429 are retried; any other 4xx (400, 413, ...) is dropped once, logged, and not retried. A retryable answer now stops the reporter at that POST, so when a batch spans several POSTs only the undelivered tail is kept (`struct ps_report_result` gains `handled`), for dedupe summaries as well. One failed POST stops the cycle, so the retry interval is the checkin interval. The queue stays bounded at 256: during a long outage new observations push out the oldest, which are now counted (`ps_obs_queue_dropped`) and logged once per cycle. Regression-locked in `test_obs_ship_central` (loopback sink: 503 outage then recovery, 408/429/400, queue full during an outage, partial acceptance, a split batch failing on its second POST), `test_obs_dedupe` and `test_obs_queue`.
- **Relay forwarder wrote past its buffer; concurrent relayed sessions shared it** — `network_listener`'s ingest forwarder advanced its offset by each `snprintf` return and checked the size only afterwards, so an envelope that did not fit pushed the offset past the 256 KiB buffer and the closing `]}` was written beyond its end. Small envelopes each gain a ~250-byte `relay_path` entry, so one ordinary 64 KiB ingest frame was enough. The buffer was also a single `static` shared by every session thread, so two clients relaying at once could interleave each other's envelopes in the body POSTed to central. The body is now built per call on the heap, every append is checked against the remaining space before it is kept, envelopes that do not fit are dropped whole and reported in the ack's `rejected` count, and the body is always valid JSON. The frame is scanned only up to its length (it is not NUL-terminated on the wire), and braces inside JSON strings no longer split an envelope. No POST is made when nothing is left to forward. Regression-locked with `test_relay_forward`.
- **Observation batches over 8 KiB were never sent (agent logged `observation ship failed`)** — `ps_http_request` assembled headers and body into one fixed 8 KiB stack buffer and returned -1, before connecting, for any larger request. A signed observation envelope is roughly 500–700 bytes, so any shipping cycle with more than about 13 queued observations failed without a byte on the wire and the agent dropped the whole batch; smaller cycles succeeded. The same cap affected `events` reports and relay forwarding. The client now writes the headers and the body separately, so body size is bounded only by the caller. `ps_http_last_error()` names the stage of a failure (`connect`, `tls`, `write`, ...).
- **One unbuildable observation dropped its whole batch; batch-buffer overflow** — `ps_reporter_build_envelopes` returned -1 for the entire batch when a single item's envelope exceeded its buffer (or could not be signed), produced invalid JSON (`[,{`) when the first item was skipped, and when the 256 KiB array filled it stopped silently: the remaining items were counted as shipped but never sent, and the closing `]` could be written past the end of the buffer. Unbuildable items are now skipped and counted, the array is always well-formed and bounded, and `ps_report_events` / `ps_report_observations` send the remainder in further POSTs. `struct ps_report_result` gains `skipped`, `unsent` and `posts`; non-2xx answers count as not delivered. Every failure path logs a rate-limited warning (first occurrence, then at most once a minute with a suppressed count) carrying the step, item index and sizes, never observation contents. The agent now logs `shipped N (accepted A), skipped M, failed K (last HTTP S)` and stops draining the queue for the cycle when central is unreachable. Regression-locked with `test_reporter_ship` (loopback HTTP sink; real reporter and HTTP client). Wire format and server contract are unchanged.
- **priv worker → agent stream desync under load (agent exits every few minutes)** — the priv worker wrote captured-packet and raw-socket frames to the brain socketpair with one non-blocking `write()` and ignored the result. On a stream socket a nearly full buffer can accept part of a frame (on Linux, any frame the kernel splits into more than one chunk — roughly 36 KiB and up at the default buffer size); the rest was discarded, so the next frame landed after a truncated one and the agent parsed packet bytes as a header, logging `priv_client: recv payload N exceeds buffer 65536` with N made of captured payload bytes, then exiting. Data frames are now dropped only before their first byte is written; a frame that has started is always finished (bounded 2 s wait), and if it cannot be the worker exits non-zero rather than corrupt the stream. Drops are counted and logged at most every 10 s. Regression-locked with `test_priv_stream_integrity` (tiny socket buffers, slow reader, real encoders and the agent's real reader).
- **Agent exited 0 when the priv worker died** — `packetsonded` and `kernelsonded` treated "priv worker disconnected" as a clean shutdown and exited 0, so `Restart=on-failure` never restarted them. They now exit non-zero; the priv worker likewise exits non-zero on a fatal stream error.
- **Agent rejected legal maximum-size packet frames** — a `PACKET_DATA` frame carries an 8-byte timestamp ahead of up to 64 KiB of captured bytes, but the agent's receive buffer was 64 KiB, so a near-64 KiB capture (e.g. a GRO-coalesced packet on the 65535-snaplen shared handle) killed the agent. Receive buffers are now sized from the new `PS_MAX_FRAME_PAYLOAD`.
- **Async frames truncated during command waits** — a packet frame larger than the 8 KiB async-queue slot that arrived while the agent waited for a command reply was queued truncated, and later handed out with its full length (reading past the slot). Such frames are now dropped whole. Any framing failure in the agent's priv client now marks the stream broken so it is never read again.
- **Recipe envelope parser stack overflow (untrusted input, pre-auth)** — `ps_recipe_envelope_parse`'s internal `b64_decode` took no output-capacity bound: `EVP_DecodeBlock` writes bytes proportional to the *input* length, so an envelope with an over-long `author_pub`/`signature` base64 field (attacker-controlled JSON, file read with a 4 MiB cap) decoded megabytes into fixed 48/72-byte stack buffers — reachable via `recipe verify`/`info`/`run` *before* any signature check. `b64_decode` now takes an `out_cap` and rejects `cap > out_cap` before decoding (mirroring `collect.c`'s `b64dec`). Regression-locked with `test_recipe_envelope_overflow`.
- **`dhcp_listener` / `stp_listener` / `mld_listener` dropped 100% of packets** — each gated `on_packet` on `handle_id != st->pcap_handle`, but these modules never open their own pcap (they use the shared capture) so `pcap_handle` stayed `-1` while the registry dispatches with the real handle (`>= 0`) — the guard discarded every DHCP/STP/MLD packet in every deployment (no events, no error). Now ignore `handle_id` and process every dispatched packet, matching `dns_listener`. New `test_{dhcp,stp,mld}_listener` regression tests.
- **`network_listener` shutdown hang** — `nl_shutdown` set `->stop` and `close()`d the listen fd, but `close()` does not unblock a concurrent `accept()` in the acceptor thread, so the following `pthread_join` hung forever. The agent (and `test_network_listener_driver`) never exited on SIGTERM — leaking orphaned drivers across test runs and wedging `packetsonded` on `systemctl stop` until `TimeoutStopSec` SIGKILLed it. Now `shutdown(fd, SHUT_RDWR)` before `close()` wakes `accept()` so the acceptor sees `->stop` and exits cleanly; `test_via_fail_on` / `test_via_multihop` cleanup also escalates to SIGKILL as defense-in-depth.
- **traceroute arg ordering + `*`-hop target** — the target may now appear before, after, or interleaved with options (POSIX getopt does not permute, so options before the target were silently dropped and the target itself could be parsed as an option); a second positional is rejected. A no-reply `*` hop no longer displays the trace destination as its own target — the destination moves to the `traced` evidence field.
- **Recipe envelope parser buffer overflow** — `EVP_DecodeBlock` decodes in 3-byte groups, so the 44-char `author_pub` base64 wrote 33 bytes into the 32-byte field, corrupting the adjacent `signed_at_ms`. Timestamps ending in a zero low byte survived (masking the bug); others made freshly-signed envelopes verify as INVALID. Now decoded via sized temporaries with an exact-length copy; regression-locked with an odd-timestamp signing test.

### Packaging
- **`[detect]` config stub** — the salt-rendered `packetsonded.toml` now ships a pillar-driven `[detect]` block (off by default; set `packetsonde:detect_enabled "1"` to enable) so the activity sink that `inspect` / `watch` read is configurable, and the state creates `/var/lib/packetsonde` for it.

### Added — audit kinds
- `haproxy`, `proxmox`, `nginx`, `opnsense` — `audit` now covers 26 services.

### Build
- Single-source build version (`PS_VERSION_STR` in the root CMake drives CLI + agent + priv worker); dev-push policy bumps the patch value per fleet build so a binary swap is verifiable. See `docs/build.md`.

## [v1.6] — 2026-05-20

### Added — agent network protocol
Closes the `--via <agent>` follow-on. End-to-end mTLS channel for remote-segment audits; reuses the Ed25519 keystore from v1.5 discovery so identity and trust model are unified across the project.

- **`src/lib/agent_proto.{h,c}`** — transport-independent wire framing. `uint32_t length || JSON{...}` per frame, 1 MiB ceiling, canonical message types: `hello`, `audit`, `finding`, `log`, `error`, `bye`. Conservative top-level `type` scanner so the dispatch path doesn't pay for a full JSON parse on every frame.
- **`src/lib/agent_transport.{h,c}`** — TLS 1.3 mTLS with Ed25519 self-signed certs. Identity == pubkey, no PKI, no CA, no chain validation. Built-in verify callback accepts the chain unconditionally; the real check is a post-handshake SHA-256 of the peer's `SubjectPublicKeyInfo` compared to a pinned fingerprint. `SSL` wrapped in the `ps_ap_io` abstraction so framing code works over both plain fds (tests) and TLS sessions.
- **CLI `--via <agent>`** — when set, `packetsonde audit ...` dispatches to a remote agent instead of the local audit modules. Resolves the agent from `agents.toml` (`key_fingerprint` pin required), opens the mTLS channel, sends `hello` + `audit`, streams `finding` frames back with a `via_agent` field spliced in.
- **agent `network_listener` module** — operator opt-in (`PS_AGENT_LISTEN_MODE=persistent|knock|both`). Accept loop, pthread per session (capped via `PS_AGENT_MAX_CLIENTS`, default 64). On valid audit request, forks `packetsonde --jsonl audit ...` as a subprocess and pipes each JSONL line out as a `finding` frame. Audit-side crashes can't take down the agent.
- **Knock-then-listen stealth mode** — bit 0 of the existing discovery probe flags = `PS_DISCOVERY_FLAG_REQUEST_SESSION`. The discovery_listener calls a cross-module hook into network_listener to bind a fresh ephemeral TCP socket for one accept; the discovery reply advertises that port. Between knocks the agent has no listening socket at all — port scans return nothing distinguishable from a quiet host. CLI side: `knock = "true"` + optional `broadcast = "..."` in `agents.toml`.
- **End-to-end test (`test_via_e2e`)** — drives a real `packetsonde --via testagent audit ssh` against a `test_network_listener_driver` that hosts the agent module, with a Python mock SSH server as the audit target. Asserts `ssh.metadata`, `ssh.old_version`, and `via_agent` all appear in the finding stream.

### Tags
- `v1.6`

## [v1.5] — 2026-05-20

### Added — audit kinds
Three new audit kinds; `audit` verb now covers 21 services.

- **`audit rdp`** — RDP exposure + NLA detection on TCP/3389. Speaks the X.224 / TPKT handshake, sends an `RDP_NEG_REQ` advertising RDP / TLS / HYBRID / HYBRID_EX, parses the `RDP_NEG_RSP`. Emits `rdp.metadata` (info), `rdp.exposed` (medium), and `rdp.no_nla` (high) when the server selects plain RDP or TLS-only — the BlueKeep-class exposure where pre-auth code lives on the listener.
- **`audit mssql`** — Microsoft SQL Server pre-login probe on TCP/1433. TDS Pre-Login packet, parses version + encryption posture. Emits `mssql.metadata` (info), `mssql.no_encryption` (high, encryption=OFF/NOT_SUPPORTED), `mssql.old_version` (medium, major < 13 / pre-SQL Server 2016).
- **`audit kafka`** — Kafka broker reachability + unauthenticated cluster-metadata disclosure on TCP/9092. ApiVersions v0 + Metadata v1; if the broker returns cluster metadata without SASL/ACL gating, that's the common "open kafka" exposure. Emits `kafka.metadata` (info) and `kafka.unauthenticated` (high).

All three include integration tests with mock servers.

### Added — `audit tls` enrichments
- **JA3 + JA3S fingerprints** in `tls.metadata`. Captures the raw `ClientHello` and `ServerHello` via `SSL_CTX_set_msg_callback`, computes canonical fingerprint strings + MD5s, drops them into the evidence as `ja3` / `ja3_str` / `ja3s` / `ja3s_str`. GREASE values (RFC 8701) stripped so fingerprints are stable across probes. JA3 lets defenders recognise packetsonde traffic; JA3S groups hosts by TLS-stack fingerprint behind LBs / WAFs / CDNs.

### Added — agent discovery
End-to-end zero-listener discovery for `packetsonded` instances on remote subnets. Companion brainstorm at `docs/specs/agent-discovery-brainstorm.md`.

- **`src/lib/discovery.{h,c}`** — 144-byte signed probe / 136-byte signed reply wire format (reply strictly < probe = no amplification). Ed25519 sign/verify via OpenSSL, bounded replay LRU (4096 entries, `(pubkey,nonce)` keyed).
- **`src/lib/keystore.{h,c}`** — Ed25519 keypair generate/save/load, SHA-256 fingerprint helper. Raw 32-byte pub + 32-byte seed on disk (seed mode 0600).
- **`packetsonde key {generate,list,fingerprint,revoke}`** — CLI key management. Keys live under `$PS_KEY_DIR` (defaults to `$XDG_CONFIG_HOME/packetsonde/keys`). Revocation prints the line the operator pastes into agents.
- **`packetsonde discover agents <cidr|broadcast>`** — signed broadcast probe + listen window; emits `discovery.agent` (info) per validated reply with `agent_pub_fingerprint`, `listen_ip`, `listen_port` in evidence. CLI flags: `--wait`, `--key`, `--max-skew`, `--cover-port`. Bad signatures, expired timestamps, replays, and unauthorized pubkeys are silent drops.
- **`packetsonded` discovery_listener module** — pcap consumer inspects every captured broadcast packet for the PSDP magic, validates probe, replies via plain DGRAM unicast back to the probe's source IP:port. No listening socket is ever bound — the agent is invisible to port scans. Env config: `PS_DISCOVERY_ENABLED`, `PS_KEY_DIR`, `PS_DISCOVERY_AGENT_KEY`, `PS_DISCOVERY_AUTHORIZED_DIR`, `PS_DISCOVERY_LISTEN_IP`, `PS_DISCOVERY_LISTEN_PORT`, `PS_DISCOVERY_MAX_SKEW_MS_CAP`. Default off; operator opts in.

### Added — flow export compatibility
NetFlow exporter brought up to maximum-compatibility for off-the-shelf collectors (Kentik, nfdump/nfcapd, ntopng, Logstash, Elastic, Splunk Stream, Wireshark).

- **NetFlow v9 templates** now include `FIRST_SWITCHED(22)` + `LAST_SWITCHED(21)` — collectors get true flow start/end times instead of falling back to packet arrival time.
- **IPFIX (RFC 7011) export** added as a third supported version (`version = 10`). 16-byte header with absolute `exportTime`, Template Set ID 2, 64-bit `octetTotalCount`(85) / `packetTotalCount`(86) (no 32-bit wrap at high rates), `flowStartMilliseconds`(152) / `flowEndMilliseconds`(153) as absolute uint64 ms since epoch. Field IDs 1-31 share IANA numbers with NetFlow v9 so dual-protocol collectors see consistent semantics.
- **Operator-configurable export target** via env: `PS_NETFLOW_COLLECTOR` (`host[:port]`, default `127.0.0.1:2055`), `PS_NETFLOW_VERSION` (`5|9|10`, default 9), `PS_NETFLOW_SOURCE_ID`.

sFlow is intentionally not implemented — sample-based protocol mismatches our aggregate-flow data model.

### Tags
- `v1.5`

## [v1.4] — 2026-05-20

### Added
- **`probe traceroute --proto tcp`** — TCP-connect traceroute. Non-blocking `connect()` per TTL, `select()` over both the TCP fd and the ICMP listener — whichever fires first decides the hop. Intermediate routers appear via ICMP TTL exceeded; destination is reached when SO_ERROR comes back as 0 (open) or ECONNREFUSED (closed). Default target port 80 (override with `--port`). All three modes wired up (classic / paris / dublin); Paris binds src_port for a stable ECMP tuple, Dublin walks N flows with different src_ports. Cuts through stateful firewalls that drop UDP-traceroute payloads.
- **`probe traceroute --proto icmp`** — ICMP-echo traceroute. SOCK_DGRAM/IPPROTO_ICMP (unprivileged on macOS and on Linux when `ping_group_range` admits the user). Hand-built ICMP echo request, walks TTLs, reads TTL-exceeded (type 11) and echo-reply (type 0) responses on the same socket. The `--mode` flag is accepted for grammar parity but ICMP has only one flow tuple in practice.
- **`audit snmp`** — SNMP v1/v2c default-community detection on UDP/161. Hand-built BER GetRequest for sysDescr.0 with candidate communities `public` then `private`, v2c then v1. A valid GetResponse with matching request-id means the community is accepted. Emits `snmp.metadata` (info, with version + sysDescr) and `snmp.default_community` (high). Integration test included (mock SNMP responder).
- **`audit ldap`** — anonymous-bind detection. Sends a v3 LDAP BindRequest with empty credentials, parses the BindResponse resultCode. Emits `ldap.metadata` (info), `ldap.anonymous_bind` (medium, server accepts anon bind), `ldap.plaintext` (low, port 389 not 636/LDAPS).
- **`audit imap`** — IMAP banner + CAPABILITY parse. Emits `imap.metadata` (info, with `starttls` and `logindisabled` flags), `imap.no_starttls` (medium, port 143 without STARTTLS), `imap.plaintext_login` (high, port 143 allows LOGIN without STARTTLS + no LOGINDISABLED).
- **`audit pop3`** — POP3 banner + CAPA parse. Emits `pop3.metadata` (info), `pop3.no_stls` (medium, port 110 without STLS).
- **`scan udp <target|cidr> [-p PORTS]`** — UDP scanner. Uses connected-UDP sockets so closed ports surface as `ECONNREFUSED` via kernel-handled ICMP port-unreachable (no raw socket required). Per-port protocol-aware probes elicit responses from common UDP services: DNS (port 53, mDNS 5353), NTP (123), SNMP (161, community "public"), SSDP (1900), NetBIOS Name Service (137). Unknown ports get a single null byte. Default port list covers 53/67/69/123/137/161/500/514/1900/5353/11211. Emits `scan.udp.open` (info, with `response_bytes` and `preview_hex` in evidence) for ports that respond with payload. Silent ports (open|filtered) and closed ports do not emit — keeps the JSONL stream signal-dense.

Read the local-vs-remote behavior carefully: a kernel that doesn't return ICMP unreachable to the scanner (most cloud/firewalled setups) makes closed and silent indistinguishable, which is inherent to unprivileged UDP scanning. Raw-socket UDP scanning (Paris-style with manual ICMP receive) is a follow-on.

### Integration test coverage
Mock servers via Python + FIFO readiness sync are now the template for audit integration tests. New: `test_audit_ssh`, `test_audit_imap`, `test_audit_pop3`, `test_audit_snmp`. 29/29 tests pass.

### License
PolyForm Noncommercial 1.0.0 is now modified to exclude government use. Government / state-affiliated use is treated as commercial use; charitable, educational, research, and personal use remain permitted.

### Tags
- `v1.4`

## [v1.3] — 2026-05-20

### Added — pluggable audit ABI
The `audit` verb is now extensible without recompiling the CLI. Each audit kind is a single C file that exports `struct ps_audit_module` and compiles to a `.so` / `.dylib`. A loader scans `$PS_AUDITS_DIR` / `~/.config/packetsonde/audits/` / system paths at first call, dedupes by name, and lets user plugins shadow built-ins. All 14 existing audit kinds were converted to this ABI; each is statically linked into the binary AND built as a loadable plugin under `build/src/cli/audit/`.

- `src/lib/audit_module.h` — stable ABI (struct ps_audit_module, struct ps_audit_api, PS_AUDIT_ABI_VERSION).
- `src/cli/audit_loader.{h,c}` — dlopen + directory scan.
- Dispatcher (`src/cli/verbs/audit.c`) now owns output-emitter setup, format selection, snapshot, and close — was ~25 lines of boilerplate duplicated across every audit module.
- `docs/guides/writing-audit-plugins.md` — operator guide for shipping custom audits.
- `examples/audit-plugin/audit-vnc.c` — working ~100-line external plugin example with macOS/Linux build script.

### Added — new verb
- **`packetsonde report [path]`** — reads JSONL findings from a file or stdin, sorts by (severity descending, host, kind), and writes a Markdown deliverable grouped under severity headings with per-host subsections. Each finding renders with target, source, timestamp, and evidence. Closes the "compliance reports" follow-on from the v1 spec.

### Added — audit kinds
Three more audit kinds; `audit` verb now covers 14 services total.

- **`audit smtp`** — reads banner, sends EHLO, parses capability advertisement. Emits `smtp.metadata` (info) and `smtp.no_starttls` (medium, when STARTTLS is missing on port 25 or 587). Open-relay test deferred behind a future opt-in flag.
- **`audit mysql`** — reads MySQL/MariaDB initial handshake (sent on connect). Emits `mysql.metadata`, `mysql.old_version` (medium, < 8.0 — 5.x is EOL), `mysql.reachable` (low, posture marker).
- **`audit postgresql`** — sends SSLRequest, reads the single-byte response. Emits `postgresql.metadata`, `postgresql.no_ssl` (high, server refuses SSL), `postgresql.reachable` (low).

### Tags
- `v1.3`

## [v1.2] — 2026-05-20

### Added — traceroute modes
- **`probe traceroute --mode paris`** — holds the UDP flow tuple constant across every TTL probe so every hop traverses the same ECMP-balanced path.
- **`probe traceroute --mode dublin`** — enumerates ECMP alternative paths by walking multiple Paris-style flows with different source ports (`--flow-count N`, default 8). Deduplicates hops by (ttl, addr).

### Added — audit kinds
Seven new audit kinds; `audit` verb now covers 11 services total.

- **`audit smb`** — SMB1 detection via a minimal NEGOTIATE PROTOCOL request offering only the NT LM 0.12 dialect. Emits `smb.metadata` (info) and `smb.smb1_enabled` (high — EternalBlue / WannaCry surface).
- **`audit telnet`** — Telnet exposure detection. Plaintext + deprecated; reaching the port is itself the finding. Emits `telnet.exposed` (high) with the captured banner.
- **`audit ftp`** — FTP banner + anonymous-login probe. Emits `ftp.metadata` (info), `ftp.plaintext_exposed` (medium), and `ftp.anonymous_allowed` (high) when `USER anonymous` succeeds.
- **`audit redis`** — Redis NOAUTH detection. Sends `INFO`; if the server replies with data (instead of `-NOAUTH`), emits `redis.noauth` (critical) and `redis.metadata` (info) with version, mode, OS extracted from the INFO payload.
- **`audit ntp`** — NTP service reachability (mode-3) + monlist amplification probe (mode-7 REQ_MON_GETLIST_1, CVE-2013-5211). Emits `ntp.metadata`, `ntp.monlist_amplification` (critical, with computed amplification factor), `ntp.mode7_enabled` (low) when mode-7 is present but the specific request is rejected.
- **`audit memcached`** — sends `version\r\n` on TCP/11211. Emits `memcached.metadata` and `memcached.noauth_exposed` (critical) — memcached's text protocol has no authentication.
- **`audit elasticsearch`** — HTTP GET `/` on port 9200, parses cluster_name + version. Emits `elasticsearch.metadata` and `elasticsearch.unauthenticated` (critical) when the cluster API is reachable without auth.

### Added — findings tooling
- **`findings stats [path]`** — reads JSONL findings from a file or stdin and prints aggregate counts by severity, kind, source, and host. Sorted descending. Useful for "what does today look like" review of an `--auto-append` file.

### Tags
- `v1.2`

## [v1.1] — 2026-05-20

### Fixed
- `audit tls` now reliably detects TLS 1.0/1.1 servers and weak ciphers on hosts where the system OpenSSL policy would otherwise prevent the probe handshakes (`OPENSSL_INIT_NO_LOAD_CONFIG` + `SECLEVEL=0` + permissive cipher list on probe contexts). Integration test re-enabled assertions for `tls.weak_protocol` and `tls.weak_cipher` (now 7 kinds asserted, was 5).

### Added
- **`audit http`** — security-header hygiene against HTTP/HTTPS targets. Emits: `http.metadata`, `http.missing_hsts` / `http.weak_hsts` (HTTPS), `http.missing_xcto`, `http.missing_frame_protection`, `http.missing_csp`, `http.missing_referrer_policy`, `http.server_version_leak`.
- **`audit ssh`** — SSH server banner audit. Emits: `ssh.metadata`, `ssh.old_version` (OpenSSH < 7.4).
- **`tls.metadata`** info finding emitted by `audit tls`. Captures full TLS posture as evidence: protocol, cipher, subject CN, issuer CN, notBefore, notAfter, cert SHA-256, SANs (DNS + IP). Gives auditors "what does this server look like" alongside "what's wrong."
- `docs/specs/agent-network-protocol-brainstorm.md` — pre-brainstorm design questions for follow-on #1 (10 questions across transport, identity, wire format, session model, with leans and tradeoffs).
- `README.md`, `docs/specs/viz-notes.md`, this changelog.

### Notes
- Audit verb now covers 4 kinds: `tls`, `dns`, `http`, `ssh`.
- 25/25 tests pass.

## [v1.0] — 2026-05-20

Initial release of the CLI toolkit. Three phased plans landed:

### Plan 1 — CLI foundation
- Repo restructure: `agent/` → `src/agent/`, sibling `src/lib/` and `src/cli/`.
- `libpacketsonde` (`json`, `log`, `ipc`, `ulid`) shared between agent and CLI.
- `packetsonde` skeleton: arg parser, verb dispatch table, `version` verb.
- `packetsonde agent <subcmd>` folds in the former `psctl` handlers; `psctl` binary retired.
- PolyForm Noncommercial 1.0.0 license.

### Plan 2 — Findings & first audit
- Finding record + JSON/text serializers (`v: 1` stable wire format).
- Thread-safe output emitter (text / JSON / JSONL / quiet, TTY auto-detection, `--auto-append`).
- Token-bucket rate limiter + pthread worker pool + bounded MPSC queue.
- SIGINT/SIGTERM cancel handler.
- `audit tls` via OpenSSL — 8 finding kinds across protocol, cipher, and certificate hygiene.
- Integration test against `openssl s_server`.
- Per-run summary on stderr (severity histogram + duration).

### Plan 3 — Verb breadth
- `util/targets` — CIDR + port-list parsers.
- `findings tail` / `findings filter` (JSONL stream processing with filter expressions).
- `config show` / `config path` + `agents.toml` registry parser.
- `--fail-on severity>=LEVEL` gates exit code (3 = matching findings present).
- `probe tcp` — single TCP probe with RTT + banner.
- `lib/traceroute` core (UDP classic).
- `probe traceroute --proto udp --mode classic`.
- `audit dns` — version.bind leak + open-recursion detection.
- `discover neighbors` — local ARP/NDP table.
- `scan ports` — connect-scan with CIDR + port-list.
- `discover hosts` — port-set host sweep.

### Tags
- `plan-1-foundation`, `plan-2-findings-and-tls`, `plan-3-verb-breadth`, `v1.0`
