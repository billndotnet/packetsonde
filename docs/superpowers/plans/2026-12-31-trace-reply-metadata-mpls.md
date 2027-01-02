# Traceroute Reply Metadata and MPLS Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish every useful field from traceroute replies on the hop frame, ping each responding router once, and report MPLS tunnels (with hidden-hop counts) in a new `traceroute.analysis` frame.

**Architecture:** A pure shared parser (`reply_meta`) turns a matched reply into a fact struct that rides on the engine's hop and is serialised by one shared JSON emitter. The engine gains an agent-wide ping cache and a post-completion analysis step; a pure function (`mpls_infer`) turns hop facts plus ping results into segments. `psctl` is fixed to key hops by TTL and then shows labels and segments.

**Tech Stack:** C11, CMake/ctest, the agent's `ps_json` builder, raw sockets through the priv worker.

**Spec:** `docs/superpowers/specs/2026-12-31-trace-reply-metadata-mpls-design.md`

## Global Constraints

- All new frame keys are additive. With no metadata, a hop frame is byte-for-byte what it is today.
- A hop is never dropped, delayed or altered because metadata failed to parse or serialise.
- Hidden routers are never inserted into the hop list; `hop_number` stays the probe TTL.
- Probe bytes do not change in any module.
- Reply bytes are untrusted: no parser reads out of bounds on any input (tests run under ASan/UBSan).
- `traceroute.complete` is not delayed. Hops are not republished for ping results.
- The engine takes time from the caller only; all engine tests use the synthetic clock (`ps_tr_set_clock`).
- Linux and macOS both build and pass.
- Dublin gets per-hop facts only: no pings, no analysis frame.
- The library tracer (`src/lib/traceroute.c`) is not changed. `packetsonde probe traceroute` gains an agent backend and keeps the library tracer as fallback.
- `--via` wire protocol does not change.
- Commit messages carry no Claude/AI attribution trailers.
- Build: `./build.sh agent` / `./build.sh cli`. Tests: `cd build && ctest -R <name> --output-on-failure`. Sanitizer build: `PS_BUILD_DIR=build-asan CFLAGS="-fsanitize=address,undefined -g -O1" ./build.sh agent`.
- Tests follow the existing style: `ps_test_assert.h`, a local `CHECK` macro, registered in `src/agent/CMakeLists.txt` like `test_icmp_traceroute`.

## Review Focus

1. **Zero padding after the quote.** A router pads a time-exceeded to 200 bytes with zeros and sets no RFC 4884 length. Expected: no extensions reported. The legacy offset-128 path requires extension version 2 *and* a non-zero, verifying checksum. (Test in Task 2.)
2. **Hop JSON overflow.** A reply with 8 labels, interface info and 4 unknown extension objects. Expected: it fits; and if serialisation ever fails, the hop is republished without metadata rather than lost. (Test in Task 4.)
3. **Same router at several TTLs (loop) or shared by concurrent traces.** Expected: one ping on the wire; the analysis lists every `hop_numbers` entry. (Test in Task 6.)
4. **Ping cache full or pings unanswered.** Expected: the analysis frame still goes out no later than 1.5 s after completion; the trace never stalls. (Test in Task 6.)
5. **Old agent, or `hop_ping:false`.** `psctl` gets no analysis frame. Expected: it finishes normally within its grace wait and prints the path once. (Test in Task 9.)

---

## File Structure

| File | Responsibility |
|---|---|
| `src/agent/src/reply_meta.h/.c` (new) | Parse one reply into `struct ps_reply_meta`; serialise it to hop JSON keys. Pure. |
| `src/agent/src/mpls_infer.h/.c` (new) | Hop facts + ping results → MPLS segments. Pure. |
| `src/agent/src/trace_engine.h/.c` | Carry metadata on hops; ping cache, pacing, scheduling; analysis timing. |
| `src/agent/src/trace_analysis.h/.c` (new) | Build the `traceroute.analysis` JSON from a `struct ps_tr`. Shared by three modules. |
| `src/agent/src/priv_protocol.h`, `priv_worker.c` | IPv6 hop limit into the synthetic header. |
| `src/agent/src/modules/{icmp,udp,tcp,dublin}_traceroute.c` | Call the parser after matching; send/receive pings; publish analysis. |
| `src/cli/psctl/psctl_trace_view.h/.c` (new) | TTL-keyed trace model and renderer for `psctl`. Pure. |
| `src/cli/psctl/psctl_commands.c` | Feed frames to the view; wait for analysis. |
| `src/cli/probe/agent_trace.h/.c` (new) | Run one trace on the local agent over IPC; collect final hops, complete, analysis. |
| `src/cli/probe/traceroute.c` | `--engine`, method mapping, findings from agent results. |
| `src/agent/src/modules/network_listener.c` | Pass the agent socket path to the via subprocess. |

---

### Task 1: `reply_meta` core: outer header, quote, TCP fields

**Files:**
- Create: `src/agent/src/reply_meta.h`, `src/agent/src/reply_meta.c`
- Test: `src/agent/tests/test_reply_meta.c`
- Modify: `src/agent/CMakeLists.txt` (add `src/reply_meta.c` to the agent sources near `src/trace_engine.c`; register `test_reply_meta`)

**Interfaces:**
- Produces:

```c
#define PS_RM_OUTER 0x01   /* reply_ttl, init_ttl, return_hops, size */
#define PS_RM_TOS   0x02   /* tos, ip_id, df (IPv4 only) */
#define PS_RM_QUOTE 0x04
#define PS_RM_MPLS  0x08
#define PS_RM_IFACE 0x10
#define PS_RM_EXT   0x20
#define PS_RM_MTU   0x40
#define PS_RM_TCP   0x80

#define PS_RM_MAX_LABELS 8
#define PS_RM_MAX_EXT    4
#define PS_RM_EXT_BYTES  32

struct ps_rm_label { uint32_t label; uint8_t tc, s, ttl; };
struct ps_rm_ext   { uint8_t cls, ctype; uint16_t len; uint8_t data[PS_RM_EXT_BYTES]; uint8_t data_len; };

struct ps_reply_meta {
    uint32_t have;                       /* PS_RM_* */
    uint8_t  reply_ttl, init_ttl, return_hops;
    uint16_t size;                       /* IP total length (v4) / payload+40 (v6) */
    uint8_t  tos, df; uint16_t ip_id;
    uint8_t  q_ttl; uint16_t q_bytes;    /* quoted TTL; bytes of original datagram quoted */
    uint8_t  tos_changed, dst_changed, src_changed, len_changed;
    uint8_t  n_labels; struct ps_rm_label labels[PS_RM_MAX_LABELS];
    uint8_t  if_role;                    /* 0 incoming, 1 sub-ip, 2 outgoing, 3 next-hop */
    uint8_t  if_has_index, if_has_mtu; uint32_t if_index, if_mtu;
    char     if_addr[64], if_name[64];
    uint8_t  n_ext; struct ps_rm_ext ext[PS_RM_MAX_EXT];
    uint16_t mtu;
    uint8_t  tcp_flags; uint16_t tcp_window, tcp_mss; int8_t tcp_wscale; /* -1 absent */
    uint8_t  tcp_sack, tcp_ts;
};

struct ps_probe_sent {                   /* what we sent; zero/"" = unknown, skip that comparison */
    uint8_t  tos; uint8_t tos_known;
    uint16_t ip_len;
    char     src[64], dst[64];
};

/* pkt: IPv4 = outer IP header first; IPv6 = 40-byte synthetic header first
 * (byte 7 = hop limit, 0 = unknown). Returns 0 always; sections that do not
 * parse are simply absent from out->have. out is zeroed first. */
int ps_reply_meta_parse(int af, const uint8_t *pkt, uint32_t len,
                        const struct ps_probe_sent *sent, struct ps_reply_meta *out);

/* Smallest of 32, 64, 128, 255 that is >= ttl. */
uint8_t ps_rm_init_ttl(uint8_t ttl);
```

- [ ] **Step 1: Write failing tests** in `test_reply_meta.c`, building packets by hand with small helpers (`mk_v4_te(buf, reply_ttl, q_ttl, quote_len)` etc.):

```c
/* test_init_ttl */       CHECK(ps_rm_init_ttl(247)==255 && ps_rm_init_ttl(56)==64 &&
                                ps_rm_init_ttl(64)==64 && ps_rm_init_ttl(120)==128 && ps_rm_init_ttl(30)==32, ...);
/* test_v4_te_outer */    reply TTL 247, IP id 4411, DF clear, total len 56:
                          have has OUTER|TOS|QUOTE; reply_ttl==247; init_ttl==255; return_hops==8;
                          ip_id==4411; df==0; size==56; q_ttl==1; q_bytes==28
/* test_v4_rewrites */    sent {tos 0 known, ip_len 60, dst "203.0.113.5", src "198.51.100.2"};
                          quote has tos 0x28, dst 10.1.1.1, src 198.51.100.2, len 60:
                          tos_changed==1; dst_changed==1; src_changed==0; len_changed==0
/* test_sent_null */      same packet, sent==NULL: all *_changed == 0, QUOTE still set
/* test_v6_te */          synthetic header byte 7 = 58: reply_ttl==58, init_ttl==64, return_hops==6,
                          q_ttl == quoted hop limit; TOS flag NOT set
/* test_v6_unknown_hl */  byte 7 = 0: OUTER not set
/* test_frag_needed */    type 3 code 4, next-hop MTU 1480: have has MTU; mtu==1480
/* test_tcp_synack */     IPv4 + TCP SYN-ACK, window 65535, options MSS 1460, WS 7, SACK-permitted, TS:
                          have has TCP; tcp_flags==0x12; tcp_mss==1460; tcp_wscale==7; tcp_sack==1; tcp_ts==1
/* test_tcp_rst_noopts */ RST, no options: tcp_flags==0x04; tcp_wscale==-1; tcp_mss==0
/* test_truncation */     for each packet above, for n in 0..len-1: parse(pkt copied into an exactly
                          n-byte malloc) returns 0 and does not crash (ASan catches overreads)
```

- [ ] **Step 2: Run, expect failure.** `./build.sh agent && cd build && ctest -R test_reply_meta --output-on-failure` → fails to link.
- [ ] **Step 3: Implement** `ps_rm_init_ttl` and `ps_reply_meta_parse` for the outer header, ICMP error body (type 3 code 4 MTU), quote, and TCP segment. Dispatch on the outer protocol / next header (ICMP, ICMPv6, TCP). Every read is preceded by a length check against `len`. TCP option walk stops on length 0 or overrun. Extensions are Task 2.
- [ ] **Step 4: Run, expect pass**, then the same under the sanitizer build.
- [ ] **Step 5: Commit** `feat(agent): shared traceroute reply parser (outer header, quote, TCP)`.

---

### Task 2: `reply_meta` ICMP extensions

**Files:**
- Modify: `src/agent/src/reply_meta.c`
- Test: `src/agent/tests/test_reply_meta.c`

**Interfaces:**
- Consumes/Produces: fills `n_labels/labels`, `if_*`, `n_ext/ext` of `struct ps_reply_meta` (Task 1). No new symbols.

Rules the tests pin:
- Compliant: length field non-zero (IPv4: ICMP byte 5, units of 4 bytes; IPv6: ICMPv6 byte 4, units of 8 bytes). Extension header at quote start + that length. Version nibble must be 2. Checksum must verify, or be zero.
- Legacy: length field 0 and the ICMP payload is longer than 128 bytes. Try an extension header at quote + 128. Version 2 **and a non-zero verifying checksum** required.
- Objects: 2-byte length (includes the 4-byte object header), class, c-type. Length < 4 or past the end stops the walk, keeping objects already parsed.
- Class 1 c-type 1: 4-byte label stack entries (20-bit label, 3-bit TC, 1-bit S, 8-bit TTL), capped at `PS_RM_MAX_LABELS`.
- Class 2: c-type bits give role (top 2 bits) and presence of ifIndex (0x08), IP address (0x04), name (0x02), MTU (0x01), in that order in the payload. Address sub-object: AFI (1 = IPv4, 2 = IPv6), 2 reserved bytes, address. Name sub-object: 1 length byte (includes itself), then text; copy printable ASCII only.
- Any other class: stored in `ext[]` (first `PS_RM_EXT_BYTES` bytes of payload), capped at `PS_RM_MAX_EXT`.

- [ ] **Step 1: Write failing tests:**

```c
/* test_mpls_compliant */   len field 32 words, one entry label 24015 tc 0 s 1 ttl 1:
                            have has MPLS; n_labels==1; labels[0] == {24015,0,1,1}
/* test_mpls_stack */       two entries {16001,0,0,253},{24,0,1,253}: n_labels==2, both exact
/* test_mpls_cap */         12 entries: n_labels==8
/* test_mpls_legacy */      len field 0, quote padded to 128, valid non-zero checksum: n_labels==1
/* test_legacy_zero_pad */  len field 0, 200 bytes of zeros after a 28-byte quote: no MPLS, no EXT, no IFACE
/* test_legacy_zero_cksum */len field 0, version 2 header at 128 with checksum 0: rejected
/* test_bad_cksum */        compliant, checksum off by one: no MPLS
/* test_zero_cksum_ok */    compliant, checksum 0: n_labels==1
/* test_iface */            class 2, role incoming, ifIndex 12, IPv4 10.0.0.1, name "xe-0/0/1", MTU 9192:
                            have has IFACE; if_role==0; if_index==12; if_addr "10.0.0.1";
                            if_name "xe-0/0/1"; if_mtu==9192
/* test_unknown_class */    class 9 ctype 1, 6 payload bytes: n_ext==1; ext[0].cls==9; data_len==6
/* test_mpls_plus_iface */  both objects in one message: both present
/* test_v6_mpls */          ICMPv6 time-exceeded, length field in 8-byte units: n_labels==1
/* test_obj_len_short */    second object with length 2: first object kept, walk stops
/* test_truncation_ext */   truncation loop from Task 1 over every packet above
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** the extension locator, checksum (Internet checksum over the extension structure to the end of the packet) and object walk per the rules above.
- [ ] **Step 4: Run, expect pass**, also under the sanitizer build.
- [ ] **Step 5: Commit** `feat(agent): parse ICMP extensions (MPLS label stack, interface info)`.

---

### Task 3: IPv6 hop limit in the synthetic header

**Files:**
- Modify: `src/agent/src/priv_protocol.h:321` (`ps_priv_build_v6_synth_hdr`), `src/agent/src/priv_worker.c` (the `recvmsg` loop near line 822 and the cmsg helper near line 418)
- Test: `src/agent/tests/test_priv_protocol.c`

**Interfaces:**
- Produces: `ps_priv_build_v6_synth_hdr(uint8_t *out, const struct in6_addr *src, uint8_t next_hdr, uint16_t payload_len, uint8_t hop_limit)`: byte 7 = `hop_limit` (0 = unknown).
- Produces: `static int hop_limit_from_cmsg(struct msghdr *msg)` in `priv_worker.c`: the `IPPROTO_IPV6` / `IPV6_HOPLIMIT` control message value, or 0.

- [ ] **Step 1: Write the failing test** in `test_priv_protocol.c`: build with hop limit 58 → `out[7]==58`, `out[0]==0x60`, source at bytes 8..23, length at bytes 4..5; build with 0 → `out[7]==0`.
- [ ] **Step 2: Run, expect failure** (signature mismatch).
- [ ] **Step 3: Implement.** Update the one caller in `priv_worker.c` to pass `hop_limit_from_cmsg(&msg)`. Update any other callers/tests found with `grep -rn ps_priv_build_v6_synth_hdr src`.
- [ ] **Step 4: Run** `ctest -R "test_priv_protocol|test_priv_stream_integrity|traceroute"`; expect pass.
- [ ] **Step 5: Commit** `feat(agent): carry the IPv6 reply hop limit to trace modules`.

---

### Task 4: Metadata on hops and in the hop frame (ICMP module first)

**Files:**
- Modify: `src/agent/src/trace_engine.h`, `src/agent/src/trace_engine.c`, `src/agent/src/reply_meta.h/.c`, `src/agent/src/modules/icmp_traceroute.c`
- Test: `src/agent/tests/test_reply_meta.c`, `src/agent/tests/test_icmp_traceroute.c`
- Modify: `src/agent/CMakeLists.txt` (add `src/reply_meta.c` to every traceroute test executable)

**Interfaces:**
- Consumes: `struct ps_reply_meta`, `ps_reply_meta_parse` (Tasks 1–2).
- Produces:

```c
/* trace_engine.h */
#define PS_TR_HOP_JSON_MAX 4096
struct ps_tr_hop { /* existing fields */ ...; struct ps_reply_meta meta; };  /* meta.have==0: none */

int ps_tr_on_reply_meta(struct ps_tr *t, int ttl, int attempt, enum ps_tr_kind kind,
                        const char *addr, int icmp_type, int icmp_code,
                        const struct ps_reply_meta *meta,   /* may be NULL */
                        uint64_t rx_usec, uint64_t now);
/* ps_tr_on_reply(...) stays, as a wrapper that passes meta = NULL. */

/* reply_meta.h: append the optional hop keys ("reply","quote","mpls","iface",
 * "ext","mtu","tcp") for whatever m->have says is present. Writes nothing
 * when m->have == 0. */
void ps_reply_meta_json(struct ps_json *j, const struct ps_reply_meta *m);
```

JSON shapes are exactly those in the spec's section 5 (`reply`: `ttl`, `init_ttl`, `return_hops`, `size`, plus `tos`, `ip_id`, `df` when `PS_RM_TOS`; `quote`: `ttl`, `bytes`, `tos_changed`, `dst_changed`, `src_changed`; `mpls`: array of `label`,`tc`,`s`,`ttl`; `iface`: `role` as `incoming|sub_ip|outgoing|next_hop`, `ifindex`, `name`, `addr`, `mtu` when present; `ext`: `class`,`ctype`,`hex`; `tcp`: `flags` as a string of `S`,`A`,`R`,`F` letters, `window`, `mss`, `wscale`, `sack`, `ts`). If `ps_json` lacks a nested-object or array-of-object helper, add it to the json builder with its own small test.

Also produced: `const char *ps_rm_icmp_code_name(int af, int icmp_type, int icmp_code)` in `reply_meta.c` (NULL when unnamed). The hop frame gains `"icmp_code_name"` right after `"icmp_code"` for unreachable replies, with these names: IPv4 type 3 codes 0 `net_unreachable`, 1 `host_unreachable`, 2 `protocol_unreachable`, 3 `port_unreachable`, 4 `frag_needed`, 9 `net_prohibited`, 10 `host_prohibited`, 13 `admin_prohibited`; ICMPv6 type 1 codes 0 `no_route`, 1 `admin_prohibited`, 3 `addr_unreachable`, 4 `port_unreachable`, 5 `policy_failed`, 6 `reject_route`. Test: `test_code_names` (v4 3/13 → `admin_prohibited`; v6 1/4 → `port_unreachable`; v4 11/0 → NULL). IPv6 traffic class is not collected in this project.

- [ ] **Step 1: Write failing tests.**
  - `test_reply_meta.c`: `test_json_none` (have==0 → zero bytes appended); `test_json_mpls` (output contains `"mpls":[{"label":24015,"tc":0,"s":true,"ttl":1}]` and `"reply":{"ttl":247,"init_ttl":255,"return_hops":8`); `test_json_max_fits` (8 labels + full iface with 63-char name + 4 ext objects of 32 bytes + tcp, appended after a 600-byte prefix, fits in `PS_TR_HOP_JSON_MAX` and `ps_json_finish` > 0).
  - `test_icmp_traceroute.c`: `test_hop_frame_unchanged_without_meta` (feed a minimal 56-byte time-exceeded whose only new data is the outer header; assert the frame still begins with the existing keys in the existing order through `"icmp_code":N`, and new keys come after); `test_hop_frame_mpls` (feed a time-exceeded with an MPLS extension through `tr_on_response`; published `traceroute.hop` contains `"mpls":[`); `test_hop_frame_meta_overflow_fallback` (force JSON failure with a test hook that shrinks the buffer; the hop is still published, without metadata keys).
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** Engine: store `*meta` on the hop when the reply is used (late replies and corrections included). ICMP module: after a reply matches a job, call `ps_reply_meta_parse` on the packet as received and pass it to `ps_tr_on_reply_meta`; `publish_hop` uses a `PS_TR_HOP_JSON_MAX` buffer and calls `ps_reply_meta_json` after the existing annotations and before `correction`; on `ps_json_finish` failure, rebuild once without metadata. Enlarge the test's fake publish buffer to `PS_TR_HOP_JSON_MAX`.
- [ ] **Step 4: Run** `ctest -R "reply_meta|traceroute"`; expect pass.
- [ ] **Step 5: Commit** `feat(agent): publish reply metadata on ICMP traceroute hops`.

---

### Task 5: UDP, TCP and Dublin modules publish metadata

**Files:**
- Modify: `src/agent/src/modules/udp_traceroute.c`, `tcp_traceroute.c`, `dublin_traceroute.c`
- Test: `src/agent/tests/test_udp_traceroute.c`, `test_tcp_traceroute.c`, `test_dublin_traceroute.c`

**Interfaces:**
- Consumes: `ps_reply_meta_parse`, `ps_tr_on_reply_meta`, `ps_reply_meta_json`, `PS_TR_HOP_JSON_MAX` (Task 4).
- Produces: nothing new.

Decisions:
- `struct ps_probe_sent`: every module fills `dst`, `ip_len` and `tos` (0, known). Only the TCP module fills `src` (it already resolves its source address for the SYN checksum). UDP/ICMP/Dublin leave `src` empty.
- TCP destination replies (SYN-ACK/RST, raw socket on Linux, pcap capture on macOS) go through the same parser so `tcp` and `reply` keys appear on the final hop. The macOS capture hands over a frame starting at the IP header; if it starts at a link header, strip it before parsing.
- Dublin does not use the shared engine: it stores a `struct ps_reply_meta` beside each recorded hop reply and emits the keys in its own hop publish. No pings, no analysis.

- [ ] **Step 1: Write failing tests**, one per module, each feeding a time-exceeded with an MPLS extension and asserting `"mpls":[` and `"reply":{` in the published hop; TCP additionally: a SYN-ACK with MSS 1460 yields `"tcp":{"flags":"SA"` and `"mss":1460` on the destination hop, and a quote whose source differs from the job's source yields `"src_changed":true`.
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** in each module, mirroring Task 4's ICMP wiring (including the overflow fallback).
- [ ] **Step 4: Run** `ctest -R traceroute`; expect pass, then under the sanitizer build.
- [ ] **Step 5: Commit** `feat(agent): reply metadata on UDP, TCP and Dublin traceroute hops`.

---

### Task 6: Engine ping cache, scheduling and analysis timing

**Files:**
- Modify: `src/agent/src/trace_engine.h`, `src/agent/src/trace_engine.c`
- Create: `src/agent/tests/test_trace_engine_ping.c` (register in CMake; links `trace_engine.c`, `reply_meta.c`, `platform/unix.c`)

**Interfaces:**
- Produces:

```c
#define PS_TR_PING_INTERVAL_USEC  (20 * 1000ULL)        /* agent-wide, all traces */
#define PS_TR_PING_TIMEOUT_USEC   (1000 * 1000ULL)
#define PS_TR_PING_CACHE_USEC     (600 * 1000000ULL)    /* 10 minutes, hits and misses */
#define PS_TR_PING_CACHE_SIZE     1024
#define PS_TR_ANALYSIS_WAIT_USEC  (1500 * 1000ULL)      /* after traceroute.complete */

enum ps_tr_ping_state { PS_TR_PING_NONE = 0, PS_TR_PING_SENT, PS_TR_PING_REPLIED, PS_TR_PING_TIMEOUT };

struct ps_tr_ping {
    char     addr[64]; int af;
    uint8_t  state;
    uint8_t  reply_ttl, init_ttl, return_hops;   /* when REPLIED */
    double   rtt_ms;
    uint64_t sent_usec, settled_usec;
};

/* Agent-wide cache. */
const struct ps_tr_ping *ps_tr_ping_get(int af, const char *addr, uint64_t now);   /* NULL = no entry / expired */
int  ps_tr_ping_reply(int af, const char *addr, int reply_ttl, uint64_t rx_usec);  /* 1 = matched an in-flight ping */
void ps_tr_ping_reset(void);                                                       /* tests */

/* New ops (both may be NULL: then the trace sends no pings / publishes no analysis). */
struct ps_tr_ops {
    /* existing three */
    uint64_t (*send_ping)(struct ps_tr *t, const char *addr, uint64_t now);   /* returns send stamp or 0 */
    void     (*publish_analysis)(struct ps_tr *t);
};

void ps_tr_set_hop_ping(struct ps_tr *t, int enabled);   /* default enabled */

/* Per-trace result view for the analysis builder: the cache entry for the
 * responder of `ttl`, or NULL (silent hop, destination hop, ping disabled,
 * never sent). `*cached` = 1 if this trace did not send the ping itself. */
const struct ps_tr_ping *ps_tr_hop_ping(const struct ps_tr *t, int ttl, int *cached, uint64_t now);
```

Behaviour:
- A hop is ping-eligible once it has replied with `PS_TR_KIND_TIME_EXCEEDED`. Destination and unreachable hops are not pinged. IPv6 link-local responders (`fe80::/10`) are not pinged.
- On each `ps_tr_tick`, for each eligible hop without a live cache entry: if at least `PS_TR_PING_INTERVAL_USEC` has passed since the last ping sent by any trace, create the entry (`SENT`), call `ops->send_ping`, and record the stamp. An entry in `SENT` older than `PS_TR_PING_TIMEOUT_USEC` becomes `TIMEOUT`.
- A full cache evicts the entry with the oldest `settled_usec` that is not `SENT`; if none can be evicted, the ping is skipped.
- After `traceroute.complete`: `publish_analysis` is called exactly once, at the earlier of (a) every eligible hop's ping being `REPLIED`/`TIMEOUT`, or (b) `PS_TR_ANALYSIS_WAIT_USEC` after completion. Pings are still sent during this wait. `ps_tr_alive` is unchanged (the 3 s linger already covers it).
- `ps_tr_set_hop_ping(t, 0)`: no pings; `publish_analysis` is called immediately after `publish_complete`.
- Pings do not touch `ps_tr_pace_take`.

- [ ] **Step 1: Write failing tests** with fake ops that record calls and a synthetic clock:

```c
/* test_ping_after_te */        hop 1 answers TE from 192.0.2.1 → within one tick send_ping("192.0.2.1") once
/* test_no_ping_for_dest */     DEST reply → no send_ping for it
/* test_one_ping_per_addr */    TTL 2 and TTL 4 both answer from 192.0.2.9 → one send_ping
/* test_global_pacing */        two traces, 3 eligible hops each, ticked at the same instant:
                                exactly 1 send_ping at t0, 2 by t0+20ms, 6 by t0+100ms
/* test_cross_trace_cache */    trace A pings 192.0.2.1 and gets a reply; trace B sees the same hop 5 s later:
                                no send_ping; ps_tr_hop_ping(B, ttl, &cached) → REPLIED, cached==1
/* test_cache_expiry */         same, 601 s later → send_ping again
/* test_ping_reply_fields */    ps_tr_ping_reply(AF_INET,"192.0.2.1",56,sent+12300) → 1; entry REPLIED,
                                reply_ttl 56, init_ttl 64, return_hops 8, rtt_ms within 0.01 of 12.3
/* test_reply_unknown_addr */   ps_tr_ping_reply for an address never pinged → 0
/* test_ping_timeout */         no reply for 1 s → TIMEOUT
/* test_analysis_all_settled */ trace completes, last ping replies 200 ms later → publish_analysis
                                called once at that moment
/* test_analysis_deadline */    a ping never answers and another was never sent → publish_analysis once at
                                completion + 1.5 s, not earlier, not twice
/* test_hop_ping_off */         ps_tr_set_hop_ping(t,0) → zero send_ping; publish_analysis right after complete
/* test_cache_full */           fill 1024 SENT entries, then an eligible hop → no send_ping, analysis still
                                published by the deadline
/* test_v6_linklocal */         TE from fe80::1 → no send_ping
/* test_null_ops */             send_ping==NULL and publish_analysis==NULL → trace runs exactly as before
/* test_complete_not_delayed */ publish_complete timing identical with and without pings outstanding
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** in `trace_engine.c`, beside the pacing bucket. Existing module tests must still pass untouched (their ops leave the new pointers NULL via zero-initialisation; fix any positional initialisers).
- [ ] **Step 4: Run** `ctest -R "trace_engine_ping|traceroute"`; expect pass.
- [ ] **Step 5: Commit** `feat(agent): per-hop echo ping cache and analysis timing in the trace engine`.

---

### Task 7: `mpls_infer`

**Files:**
- Create: `src/agent/src/mpls_infer.h`, `src/agent/src/mpls_infer.c`, `src/agent/tests/test_mpls_infer.c`
- Modify: `src/agent/CMakeLists.txt`

Before coding, read Vanaubel, Mérindol, Pansiot, Donnet, "Through the Wormhole: Tracking Invisible MPLS Tunnels" (IMC 2017) sections on FRPLA, RTLA and the opaque signature. Where the paper and the table below differ on a threshold or off-by-one, follow the paper, change the test value, and note it in the commit message.

**Interfaces:**
- Produces:

```c
enum ps_mpls_kind { PS_MPLS_EXPLICIT = 1, PS_MPLS_IMPLICIT, PS_MPLS_OPAQUE, PS_MPLS_INVISIBLE };
enum ps_mpls_conf { PS_MPLS_LOW = 1, PS_MPLS_MEDIUM, PS_MPLS_HIGH };

#define PS_MPLS_EV_LABELS         0x01   /* "labels" */
#define PS_MPLS_EV_QTTL_RUN       0x02   /* "qttl_run" */
#define PS_MPLS_EV_UTURN          0x04   /* "uturn" */
#define PS_MPLS_EV_LSE_TTL        0x08   /* "lse_ttl" */
#define PS_MPLS_EV_TE255_ECHO64   0x10   /* "te_init_255_echo_init_64" */
#define PS_MPLS_EV_RETURN_GAP     0x20   /* "return_len_gap" */
#define PS_MPLS_EV_RETURN_JUMP    0x40   /* "return_len_jump" */

struct ps_mpls_hop {              /* one per TTL, index 0 = TTL 1 */
    int ttl;
    int answered;                 /* replied with time-exceeded */
    int have_te;  int te_init, te_return;       /* from reply TTL */
    int have_echo; int echo_init, echo_return;  /* from ping */
    int have_qttl; int q_ttl;
    int n_labels;  int lse_ttl;   /* TTL of the top label */
};

struct ps_mpls_segment {
    int kind, from_ttl, to_ttl, hidden_hops, hidden_exact, confidence;
    unsigned evidence;
};

int ps_mpls_infer(const struct ps_mpls_hop *hops, int n,
                  struct ps_mpls_segment *out, int max_out);   /* returns segment count */
const char *ps_mpls_kind_str(int kind);          /* explicit|implicit|opaque|invisible */
const char *ps_mpls_conf_str(int conf);          /* low|medium|high */
int ps_mpls_evidence_names(unsigned ev, const char **names, int max);   /* returns count */
```

Rules:

| Kind | Fires when | Segment |
|---|---|---|
| explicit | one or more consecutive answered hops with `n_labels>0` and `lse_ttl==1`; a run of ≥2 labelled hops is explicit whatever the `lse_ttl` | `from`=first, `to`=last, hidden 0, exact, high, `LABELS` |
| opaque | a lone labelled hop (neighbours unlabelled) with `lse_ttl != 1` | `from`=ttl−1, `to`=ttl, hidden `255 − lse_ttl`, exact, high, `LABELS|LSE_TTL` |
| implicit | ≥2 consecutive answered unlabelled hops with `q_ttl > 1`; or ≥2 consecutive hops where `te_return − echo_return > 0` and strictly decreasing | `from`=first, `to`=last, hidden 0, medium (high if both signals), `QTTL_RUN` and/or `UTURN` |
| invisible, measured | hop with `te_init==255`, `echo_init==64`; `d = te_return − echo_return`; `d` exceeds the `d` of the previous measurable hop (0 if none) | `from`=previous answered TTL, `to`=ttl, hidden = increase, not exact, medium; low and `from`=last measurable TTL if the hop directly before is not measurable; `TE255_ECHO64|RETURN_GAP` |
| invisible, suspected | two answered hops at consecutive TTLs where `te_return` rises by ≥ 4 (3 more than the expected 1), same `te_init`, and no measured segment covers the pair | `from`=ttl−1, `to`=ttl, hidden = rise − 1, not exact, low, `RETURN_JUMP` |

A hop inside an explicit or implicit run is not also tested for the invisible rules. Segments are returned ordered by `from_ttl`.

- [ ] **Step 1: Write failing tests:**

```c
/* test_explicit_run */       hops 3,4,5 labelled lse_ttl 1 → 1 segment {EXPLICIT,3,5,0,exact,HIGH,LABELS}
/* test_explicit_single */    hop 4 labelled lse_ttl 1, neighbours not → {EXPLICIT,4,4,0}
/* test_opaque */             hop 6 labelled lse_ttl 252, neighbours not → {OPAQUE,5,6,3,exact,HIGH}
/* test_implicit_qttl */      hops 4,5,6 q_ttl 2,3,4, no labels → {IMPLICIT,4,6,0,MEDIUM,QTTL_RUN}
/* test_implicit_both */      same plus te_return−echo_return = 6,4,2 → HIGH, QTTL_RUN|UTURN
/* test_invisible_measured */ hop5 te 255/ret 6, echo 64/ret 6; hop6 te ret 11, echo ret 7; hop7 te ret 12,
                              echo ret 8 → exactly 1 segment {INVISIBLE,5,6,4,not exact,MEDIUM}
/* test_invisible_prev_unmeasurable */ hop5 has no echo; hop4 measurable with d=0; hop6 d=4 →
                              {INVISIBLE,4,6,4,LOW}
/* test_invisible_suspected */ no pings; te_return 4 at hop 4, 9 at hop 5, same te_init →
                              {INVISIBLE,4,5,4,LOW,RETURN_JUMP}
/* test_no_double_report */   measured and suspected both true for the same pair → 1 segment (measured)
/* test_asymmetry_negative */ te_return 4,5,7,8 → 0 segments
/* test_silent_breaks */      hop 4 answered ret 4, hop 5 silent, hop 6 answered ret 10 → 0 segments
/* test_init_change_negative */ hop 4 te_init 64 ret 4, hop 5 te_init 255 ret 9 → 0 suspected segments
/* test_cisco_sig_negative */ te_init 255, echo_init 255, d=0 throughout → 0 segments
/* test_max_out */            5 tunnels, max_out 2 → returns 2, no overflow
/* test_empty */              n==0 → 0
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** `feat(agent): infer MPLS tunnel segments from hop facts`.

---

### Task 8: Modules send pings and publish `traceroute.analysis`

**Files:**
- Create: `src/agent/src/trace_analysis.h`, `src/agent/src/trace_analysis.c`
- Modify: `src/agent/src/modules/icmp_traceroute.c`, `udp_traceroute.c`, `tcp_traceroute.c`, `src/agent/CMakeLists.txt`
- Test: `src/agent/tests/test_trace_analysis.c` (new), plus the three module tests

**Interfaces:**
- Consumes: engine ping API and ops (Task 6), `ps_mpls_infer` and string helpers (Task 7), hop `meta` (Task 4).
- Produces:

```c
#define PS_TR_PING_ICMP_ID   0x5350          /* echo id of every hop ping */
#define PS_TR_ANALYSIS_JSON_MAX 16384

/* Build the traceroute.analysis payload. Returns length, or <= 0 on failure. */
int ps_trace_analysis_json(const struct ps_tr *t, const char *job_id,
                           const char *destination, const char *dest_ip,
                           uint64_t now, char *buf, size_t cap);

/* Build an ICMP / ICMPv6 echo request with id PS_TR_PING_ICMP_ID. Returns length. */
int ps_trace_ping_build(int af, uint16_t seq, uint8_t *buf, size_t cap);

/* If pkt (as delivered to a module: v4 outer header first / v6 synthetic
 * header first) is an echo reply with id PS_TR_PING_ICMP_ID, record it via
 * ps_tr_ping_reply and return 1; else 0. */
int ps_trace_ping_on_packet(int af, const uint8_t *pkt, uint32_t len, uint64_t rx_usec);
```

Frame shape (spec section 5): `job_id`, `destination`, `dest_ip`, `pings` (one entry per distinct responder address: `address`, `hop_numbers` array, `replied`, and when replied `ttl`, `init_ttl`, `return_hops`, `rtt_ms`; always `cached`), `mpls_segments` (`kind`, `from_ttl`, `to_ttl`, `hidden_hops`, `hidden_exact`, `confidence`, `evidence` array of names). Both arrays are always present, possibly empty.

Decisions:
- Each of the three modules implements `send_ping` with its own ICMP raw socket for the address family (the ICMP module's probe socket; the UDP and TCP modules' ICMP receive sockets) and sends with the socket's default TTL (64). If a module's ICMP socket cannot send, that module leaves `send_ping` NULL.
- Each module calls `ps_trace_ping_on_packet` at the top of its ICMP receive path, before its own parsing, and returns if it yields 1. Several modules may see the same reply; the first wins, the rest return 0 and fall through harmlessly.
- The ICMP module never allocates `PS_TR_PING_ICMP_ID` as a `paris_id` or `probe_id` (re-draw on collision).
- `publish_analysis` publishes on channel `traceroute.analysis`.
- Request field `hop_ping` (JSON bool, default true) → `ps_tr_set_hop_ping`. `struct ps_job` (`src/agent/include/packetsonde/module_api.h`) has fixed fields, so add `int hop_ping;` (1 default, 0 off) and set it where the request JSON is parsed into `ps_job` (find with `grep -rn hop_wait_ms src/agent/src`), next to `hop_wait_ms`.
- Building `struct ps_mpls_hop` from a trace: `answered` = replied with time-exceeded; `have_te` from `PS_RM_OUTER`; `have_qttl` from `PS_RM_QUOTE`; labels from `PS_RM_MPLS` (`lse_ttl` = `labels[0].ttl`); echo fields from `ps_tr_hop_ping` when `REPLIED`.

- [ ] **Step 1: Write failing tests.**
  - `test_trace_analysis.c`: `test_ping_build_v4` (type 8, id 0x5350, checksum verifies); `test_ping_build_v6` (type 128, id 0x5350); `test_on_packet_match` (echo reply with that id from a pinged address → 1 and the cache entry is `REPLIED` with the packet's TTL); `test_on_packet_other_id` → 0; `test_on_packet_truncated` (every length 0..len-1 → 0, no crash); `test_json_empty` (no eligible hops → `"pings":[]` and `"mpls_segments":[]`); `test_json_loop` (same address at TTL 2 and 4 → one `pings` entry with `"hop_numbers":[2,4]`); `test_json_segment` (hops carrying the Task 7 `test_invisible_measured` values → `"kind":"invisible"`, `"from_ttl":5`, `"to_ttl":6`, `"hidden_hops":4`, `"confidence":"medium"`, evidence contains `"te_init_255_echo_init_64"`).
  - Each module test: drive a 3-hop trace to completion with the fake context; assert one raw send per responder with id 0x5350; feed echo replies; assert exactly one `traceroute.analysis` publish after `traceroute.complete`, and none before it. With `"hop_ping":false` in the request: no ping sends, analysis published with `"pings":[]`. ICMP module: `test_probe_id_avoids_ping_id`.
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `ctest -R "trace|reply_meta|mpls"`; expect pass, then under the sanitizer build.
- [ ] **Step 5: Commit** `feat(agent): hop pings and traceroute.analysis frame with MPLS segments`.

---

### Task 9: `psctl` trace view

**Files:**
- Create: `src/cli/psctl/psctl_trace_view.h`, `src/cli/psctl/psctl_trace_view.c`, `src/cli/tests/test_psctl_trace_view.c`
- Modify: `src/cli/psctl/psctl_commands.c:236-340` (`trace_frame_cb`, `psctl_cmd_trace`; `psctl_cmd_ping` keeps its behaviour), `src/cli/CMakeLists.txt` (source + test, registered like `test_output.c`)

**Interfaces:**
- Produces:

```c
#define PSCTL_TV_MAX_HOPS 64
#define PSCTL_TV_ANALYSIS_GRACE_MS 2500

struct psctl_trace_view;   /* opaque-ish; fixed size, no allocation needed by callers */

void psctl_tv_init(struct psctl_trace_view *v, const char *job_id, enum psctl_fmt fmt,
                   int wait_analysis, FILE *out);
/* Feed one frame. Prints live output as appropriate. Returns 1 when the trace is finished
 * (analysis received; or complete received and wait_analysis == 0). */
int  psctl_tv_feed(struct psctl_trace_view *v, const char *channel, const char *payload);
int  psctl_tv_complete_seen(const struct psctl_trace_view *v);
/* Call once when the wait ends (finished, grace expired, or timeout). */
void psctl_tv_finish(struct psctl_trace_view *v);
int  psctl_tv_hop_count(const struct psctl_trace_view *v);   /* distinct TTLs seen */
```

Behaviour:
- Frames for other job ids are ignored (match on the `"job_id"` value, not a substring of the whole payload).
- Field names are the agent's: `hop_number`, `address`, `hostname`, `rtts` (first element), `is_filtered`, `correction`, `mpls`, `quote`.
- Hops are stored by TTL. A frame for a TTL already stored replaces it (this is what `correction` means) and does not change the hop count.
- JSON format: every frame for the job is printed verbatim as it arrives, including `traceroute.analysis`.
- Text format: hops print live, in TTL order; a hop that arrives ahead of an unseen lower TTL waits until that TTL arrives or `traceroute.complete` does. Line format:
  `" %3d  %-40s %-40s %s%s\n"` with hostname or `*`, address or `*`, `"%.2f ms"` or `*`, then tags: ` [MPLS <label> ttl=<n>]` per label entry, ` [NAT]` on the first hop where `dst_changed` or `src_changed` is true, ` [TOS rewritten]` on the first hop where `tos_changed` is true.
- On `traceroute.complete`, text prints `Trace complete (N hops)` with N = distinct TTLs.
- In `psctl_tv_finish`, text format: if any hop was replaced after being printed, or the analysis has one or more segments with `hidden_hops > 0`, print `Path with analysis:` and the full path again, with this line after the hop at `from_ttl` for each such segment:
  `"      ~%d hidden hop%s (MPLS tunnel, %s, %s confidence)\n"` (count, plural `s`, kind, confidence; `~` omitted when `hidden_exact`).
- Quiet format: on finish, one line per TTL, `hop\taddress\trtt` (`*` for missing), final state only.
- `psctl_cmd_trace`: after `traceroute.complete`, keep receiving for up to `PSCTL_TV_ANALYSIS_GRACE_MS`, then finish. `psctl_cmd_ping` passes `wait_analysis = 0`.

- [ ] **Step 1: Write failing tests** (output captured with `open_memstream` or a temp file):

```c
/* test_text_hop_fields */     one hop frame {hop_number 3, address "192.0.2.9", hostname "r3.example.net",
                               rtts [11.8]} + complete → output has "   3  r3.example.net" , "192.0.2.9", "11.80 ms"
/* test_silent_hop */          is_filtered true, address "" → line shows "*" for host, address and rtt
/* test_correction_replaces */ hop 4 silent, then hop 4 with correction:true → hop_count == 1 for that TTL;
                               finish prints "Path with analysis:" with the answered hop 4, once
/* test_out_of_order */        hop 3 arrives before hop 2 → printed order is 2 then 3
/* test_mpls_tag */            hop with mpls [{label 24015, ttl 1}] → line ends with " [MPLS 24015 ttl=1]"
/* test_nat_tag_once */        hops 2,3,4 all with quote.src_changed true → " [NAT]" appears exactly once, on hop 2
/* test_segment_line */        analysis with {kind invisible, from_ttl 6, to_ttl 7, hidden_hops 4,
                               hidden_exact false, confidence medium} → after hop 6:
                               "      ~4 hidden hops (MPLS tunnel, invisible, medium confidence)"
/* test_segment_exact_single */hidden_hops 1, hidden_exact true, kind opaque, high →
                               "      1 hidden hop (MPLS tunnel, opaque, high confidence)"
/* test_no_analysis */         complete, then finish without analysis → path printed once, no
                               "Path with analysis:" header, feed returned 0 after complete when wait_analysis==1
/* test_wait_analysis_off */   wait_analysis 0 → feed returns 1 on complete
/* test_other_job_ignored */   frame whose job_id differs but whose destination contains our job id string → ignored
/* test_json_passthrough */    hop, complete, analysis → three lines, byte-identical to the payloads
/* test_quiet */               2 hops, one corrected → exactly 2 lines, tab separated, final values
/* test_bad_payload */         truncated JSON, hop_number 0, hop_number 999 → ignored, no crash
```

- [ ] **Step 2: Run, expect failure.** `./build.sh cli && cd build && ctest -R test_psctl_trace_view --output-on-failure`
- [ ] **Step 3: Implement** the view and rewire `trace_frame_cb` / `psctl_cmd_trace` / `psctl_cmd_ping` onto it.
- [ ] **Step 4: Run** the new test and the existing CLI tests (`ctest -R "psctl|via_traceroute|traceroute"`); expect pass.
- [ ] **Step 5: Commit** `fix(psctl): read the agent's hop fields, replace hops on correction; show MPLS labels and hidden hops`.

---

### Task 10: CLI agent-trace client

**Files:**
- Create: `src/cli/probe/agent_trace.h`, `src/cli/probe/agent_trace.c`, `src/cli/tests/test_agent_trace.c`
- Modify: `src/cli/CMakeLists.txt`

**Interfaces:**
- Consumes: `ps_ipc_connect/send/recv` (`src/lib/ipc.h`); frames from Tasks 4–8.
- Produces:

```c
#define PS_AT_MAX_HOPS        64
#define PS_AT_MAX_FLOWS       32
#define PS_AT_ANALYSIS_GRACE_MS 2500

struct ps_at_request {
    const char *destination;
    const char *method;        /* icmp | paris | udp | tcp | dublin */
    int max_hops;              /* 0 = agent default */
    int tcp_port;              /* 0 = agent default */
    int hop_wait_ms;           /* 0 = agent default */
    int hop_ping;              /* 1 default, 0 = send "hop_ping":false */
    int timeout_ms;            /* overall; 0 = 120000 */
};

struct ps_at_hop { int ttl; int flow_id; char *json; };   /* json: the final traceroute.hop payload */

struct ps_at_result {
    struct ps_at_hop *hops; int n_hops;   /* sorted by (flow_id, ttl); one per (flow_id, ttl) */
    char *complete_json;                  /* NULL if the trace timed out */
    char *analysis_json;                  /* NULL if none arrived within the grace */
    char *paths_json;                     /* Dublin path summary frame, if any */
};

/* 0 = agent reachable at socket_path (connects and disconnects). */
int  ps_agent_trace_available(const char *socket_path);
/* Resolve the socket path: explicit, else $PS_AGENT_SOCKET, else psctl's default. */
const char *ps_agent_trace_socket(const char *explicit_path);
/* 0 ok; -1 cannot connect; -2 send failed; -3 timed out before traceroute.complete. */
int  ps_agent_trace_run(const char *socket_path, const struct ps_at_request *req,
                        struct ps_at_result *out);
void ps_agent_trace_free(struct ps_at_result *r);

/* Pure frame collector, used by ps_agent_trace_run and tested directly. */
struct ps_at_collector;
struct ps_at_collector *ps_at_collector_new(const char *job_id);
int  ps_at_collector_feed(struct ps_at_collector *c, const char *channel, const char *payload); /* 1 = finished */
int  ps_at_collector_complete_seen(const struct ps_at_collector *c);
void ps_at_collector_take(struct ps_at_collector *c, struct ps_at_result *out);   /* also frees c */
```

Behaviour:
- Job id: `cli-<pid>-<counter>`. Frames are matched on the exact `"job_id"` value.
- A later `traceroute.hop` for the same `(flow_id, ttl)` replaces the earlier one (`flow_id` is 0 when the key is absent).
- Finished = `traceroute.analysis` received, or `traceroute.complete` for a `dublin` job. After `traceroute.complete` without analysis, keep receiving for `PS_AT_ANALYSIS_GRACE_MS`, then return 0 with `analysis_json == NULL`.
- For the Dublin path summary, use the channel the Dublin module publishes its `paths` frame on (read `dublin_traceroute.c` near line 500).
- JSON field extraction: use the library's JSON reader if `src/lib` has one; otherwise add a small `ps_at_json_int/str` key scanner in `agent_trace.c` with its own tests (top-level keys only, string-aware).

- [ ] **Step 1: Write failing tests** for the collector:

```c
/* test_collect_order */     hops for ttl 3,1,2 + complete + analysis → feed returns 1 on analysis;
                             n_hops==3 sorted 1,2,3; json strings byte-identical to what was fed
/* test_replace */           ttl 4 silent then ttl 4 with "correction":true → n_hops counts ttl 4 once; json is the second
/* test_other_job */         frame for job "cli-1-10" while ours is "cli-1-1" → ignored
/* test_no_analysis */       complete only → feed returns 0; complete_seen==1; take → analysis_json NULL
/* test_dublin */            method dublin: hops with flow_id 0 and 1 at the same ttl are both kept;
                             finished on traceroute.complete; paths_json set
/* test_bad_frames */        payload without hop_number, hop_number 0 / 999, truncated JSON → ignored, no crash
/* test_request_json */      request built for {dest "192.0.2.1", method "tcp", tcp_port 443, hop_wait_ms 2000,
                             hop_ping 0} contains "method":"tcp","tcp_port":443,"hop_wait_ms":2000,"hop_ping":false;
                             defaults omit tcp_port, hop_wait_ms and hop_ping
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** The request field names must match what the agent's request parser reads (same place as Task 8's `hop_ping`).
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** `feat(cli): agent-trace client for the local agent socket`.

---

### Task 11: `probe traceroute` on the agent engine

**Files:**
- Modify: `src/cli/probe/traceroute.c`
- Create: `src/cli/tests/fake_trace_agent.c` (test driver, built like `test_network_listener_driver`, no `add_test`), `src/cli/tests/test_probe_traceroute_agent.sh`
- Create: `src/cli/tests/fixtures/trace_frames_mpls.jsonl`, `trace_frames_dublin.jsonl` (one `{"channel":…,"payload":{…}}` per line, with `JOBID` as a placeholder the driver substitutes)
- Modify: `src/cli/CMakeLists.txt`

**Interfaces:**
- Consumes: Task 10's API.
- Produces: CLI behaviour only.

Decisions:
- `--engine auto|agent|local` (default `auto`), `--agent-socket PATH`, `--hop-wait MS`, `--no-hop-ping`. `auto`: agent if `ps_agent_trace_available`, else the existing library path, unchanged. `agent` with no agent: exit 1, stderr `probe traceroute: no agent at <path> (--engine agent)`. `--hop-wait` / `--no-hop-ping` with the library engine are ignored.
- Method mapping: proto icmp + mode classic → `icmp`; icmp + paris → `paris`; udp + classic or paris → `udp`; tcp (any mode but dublin) → `tcp` with `--port`; mode dublin (any proto) → `dublin`.
- Agent-engine findings, emitted after the trace finishes, in (flow, TTL) order:
  - `probe.traceroute.hop`: same title format as today (`hop N: host (addr) (X ms)` / `hop N: *`), using the frame's `hostname` for the name. Evidence: `proto`, `mode`, `ttl`, `rtt_us` (first `rtts` value × 1000, 0 when silent), `reached_dst` (true when `reply_kind` is `echo_reply`, or this is the last hop and complete says reached), `ptr`, `traced`, `"engine":"agent"`, then every one of these keys present in the hop frame, copied verbatim: `reply_kind`, `icmp_type`, `icmp_code`, `icmp_code_name`, `reply`, `quote`, `mpls`, `iface`, `ext`, `mtu`, `tcp`, `flow_id`. Title gains ` [MPLS <label>]` when labels are present.
  - `probe.traceroute.analysis` (only when an analysis frame arrived): severity info; title `MPLS: <n> tunnel segment(s), <m> hidden hop(s)` or `MPLS: no tunnels detected`; target = the traced destination; evidence `{"traced":…,"engine":"agent","pings":[…],"mpls_segments":[…]}` with both arrays copied verbatim.
  - `probe.traceroute.paths` (Dublin, when the paths frame arrived): evidence is that frame's payload plus `traced`.
- Library-engine findings add `"engine":"local"` to the evidence and are otherwise unchanged.
- Trace timed out before `traceroute.complete` (`-3`): emit the hops collected so far, then exit 1 with `probe traceroute: agent trace timed out`.
- `fake_trace_agent <socket> <fixture>`: listens on the Unix socket with the agent's IPC framing; on `traceroute.request`, reads `job_id`, writes the received request payload to `<socket>.request`, and replays the fixture with the job id substituted.

- [ ] **Step 1: Write the failing test script** (skips with exit 77 if binaries are missing, like the sibling tests):
  - MPLS fixture, `--jsonl --engine agent --agent-socket $S probe traceroute 192.0.2.50`: output has one `probe.traceroute.hop` per TTL in ascending order; the labelled hop's evidence contains `"mpls":[{"label":24015` and `"engine":"agent"`; a hop that the fixture sends silent and then corrected appears once, answered; exactly one `probe.traceroute.analysis` with `"hidden_hops":4`; exit 0.
  - Request mapping, asserting on `$S.request`: `--proto tcp --port 443` → `"method":"tcp"` and `"tcp_port":443`; `--proto icmp --mode paris` → `"method":"paris"`; `--mode dublin` → `"method":"dublin"`; `--no-hop-ping` → `"hop_ping":false`; `--hop-wait 2000` → `"hop_wait_ms":2000`.
  - Dublin fixture: hop findings carry `flow_id`; one `probe.traceroute.paths`; no `probe.traceroute.analysis`.
  - Fixture without an analysis frame: hops emitted, no analysis finding, exit 0, total run under 6 s.
  - No agent: `--engine agent --agent-socket /nonexistent` → exit 1, stderr mentions `no agent`; `--engine auto --agent-socket /nonexistent probe traceroute 127.0.0.1` → behaves as before (evidence has `"engine":"local"` if the library tracer can run; otherwise the existing privilege error).
  - Text output (no `--jsonl`) for the MPLS fixture contains `[MPLS 24015` and `~4 hidden hops (MPLS tunnel, invisible, medium confidence)`.
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** Keep the library path's code as is, behind the engine switch. If the text emitter cannot place the hidden-hop line between hop findings, print it as the analysis finding's text rendering directly after the last hop, listing each segment with its `from_ttl`–`to_ttl`.
- [ ] **Step 4: Run** the new script plus `ctest -R "traceroute|probe"`; expect pass.
- [ ] **Step 5: Commit** `feat(cli): probe traceroute runs on the agent engine when an agent is available`.

---

### Task 12: Full suite through `--via`

**Files:**
- Modify: `src/agent/src/modules/network_listener.c` (`run_subprocess`, near line 289; `struct nl_state`, near line 79; init near line 841)
- Create: `src/cli/tests/test_via_traceroute_agent.sh`
- Modify: `src/cli/CMakeLists.txt`; `src/agent/tests/test_network_listener_driver.c` only if it needs a way to set the socket path

**Interfaces:**
- Consumes: Task 11's CLI behaviour and `fake_trace_agent`.
- Produces: the listener exports `PS_AGENT_SOCKET=<the agent's Unix socket path>` into the subprocess environment.

Decisions:
- The listener learns the socket path the same way `main.c` resolves it (config value, else `PS_AGENT_SOCKET`, see `main.c` near line 1125); store it in `nl_state` at init. In the child, `setenv("PS_AGENT_SOCKET", path, 1)` before `execvp` when the path is non-empty and not `none`/`-`; otherwise `unsetenv` it so the subprocess falls back to the library tracer instead of reaching some other agent.
- The subprocess runs as the agent's own user. If the agent restricts its socket (`PS_AGENT_SOCKET_ACCESS` / `PS_AGENT_SOCKET_USER`), confirm during implementation that the agent's own user can connect; if it cannot, stop and report rather than loosening permissions.
- The new flags pass the listener's `arg_is_safe` check as they are (letters, digits, `-`, `=`, `/`, `.`, `_`). Verify `--agent-socket` cannot be supplied by a via client to redirect the subprocess: the listener must drop any `--agent-socket` argument from a via request.
- No change to the via wire protocol or to `remote_session.c`.

- [ ] **Step 1: Write the failing test script**, modelled on `test_via_traceroute.sh` (same key setup and listener driver), with `fake_trace_agent` on a temp socket and the driver started with `PS_AGENT_SOCKET` pointing at it:
  - `--jsonl --via testagent probe traceroute --proto tcp --port 443 192.0.2.50`: hop findings contain `"via_agent":"testagent"`, `"engine":"agent"` and `"mpls":[`; one `probe.traceroute.analysis` with `"via_agent":"testagent"`; the fake agent's recorded request has `"method":"tcp"`.
  - `--via testagent probe traceroute --mode dublin 192.0.2.50` against the Dublin fixture: findings carry `flow_id` and `via_agent`.
  - A via request that includes `--agent-socket /tmp/elsewhere`: the recorded request still arrives at the listener's own fake agent (the argument was dropped).
  - Driver started with `PS_AGENT_SOCKET=none`: the via trace still returns (library fallback) with `"engine":"local"`, or skips (77) where the library tracer lacks privilege, exactly as `test_via_traceroute.sh` gates today.
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `ctest -R "via"`; expect pass (existing via tests included).
- [ ] **Step 5: Commit** `feat(agent): via traceroute uses the remote agent's trace engine`.

---

### Task 13: Documentation and live verification

**Files:**
- Modify: `CHANGELOG.md`; the frame documentation wherever `traceroute.hop` is described (`grep -rn "traceroute.hop" docs README.md clients`); root `CMakeLists.txt` (`PS_VERSION_STR` patch bump, per `docs/build.md`)

- [ ] **Step 1: Document.** CHANGELOG entry and frame docs: the new optional hop keys, the `traceroute.analysis` frame, the `hop_ping` request field, the `probe traceroute` flags (`--engine`, `--agent-socket`, `--hop-wait`, `--no-hop-ping`), the `probe.traceroute.analysis` finding, and that consumers must key hops by `hop_number` and replace on `correction`. Copy the JSON examples from the spec's section 5.
- [ ] **Step 2: Full test run.** `./build.sh && cd build && ctest --output-on-failure`, then the sanitizer build's `ctest -R "trace|reply_meta|mpls|priv_protocol"`. Expected: all pass, no sanitizer reports.
- [ ] **Step 3: Live check (needs Bill: the agent restart is sudo).** After Bill restarts the agent on the new binary, through the user-owned agent socket run ICMP, UDP and TCP traces to three or more destinations on different carriers, with `psctl --json trace <dest>`. Record for each: whether `reply`/`quote` keys appear on every answered hop, whether any `mpls` labels appear and match `traceroute -e <dest>` / `mtr -e` from the same host, the `pings` reply rate, and any `mpls_segments`. Then repeat one trace per method (icmp, paris, udp, tcp, dublin) with `packetsonde --jsonl --via <agent> probe traceroute …` against one of Bill's remote agents and confirm the findings carry `"engine":"agent"`, the metadata keys, `via_agent`, and a `probe.traceroute.analysis` finding. Also run 20 concurrent traces and compare the count of silent hops with `hop_ping` on and off; the counts must not differ by more than run-to-run noise (anti-goal: pings must not cause new silent hops).
- [ ] **Step 4: Report** the live results to Bill verbatim, including anything that did not match. Do not tune thresholds silently; propose changes.
- [ ] **Step 5: Commit** `docs: traceroute reply metadata, traceroute.analysis frame, hop_ping`.
