/*
 * traceroute_policy.h -- timing and stop rules shared by the traceroute modules.
 *
 * These were duplicated per module and drifted apart (3 s vs 800 ms waits, a
 * dead-gap stop in only two of four). Keep the numbers here.
 */
#ifndef PS_TRACEROUTE_POLICY_H
#define PS_TRACEROUTE_POLICY_H

/* Stop once this many consecutive hops go dark after the path has replied.
 * 12 (not 4): normal internet paths have interior gaps of 4-8 silent hops
 * (MPLS/firewalls that forward but send no time-exceeded); a small threshold
 * cuts reachable targets short. 12 only trips on a genuine long dead tail. */
#define PS_TR_MAX_DEAD_GAP 12

/* Per-hop wait for the methods that probe one hop at a time (tcp, udp).
 * 1.5 s is over twice the worst first-probe latency measured on a cellular
 * hotspot (about 700 ms) and half the old 3 s. ICMP waits 800 ms per window
 * of four TTLs and Dublin 800 ms per probe: both overlap or parallelise their
 * waits differently, so they keep their own values. */
#define PS_TR_SEQ_HOP_TIMEOUT_USEC (1500 * 1000ULL)

#endif /* PS_TRACEROUTE_POLICY_H */
