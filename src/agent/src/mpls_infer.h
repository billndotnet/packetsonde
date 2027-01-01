#ifndef PS_MPLS_INFER_H
#define PS_MPLS_INFER_H

/*
 * mpls_infer.h -- MPLS tunnels inferred from what a trace's replies said.
 *
 * A pure function over per-hop facts (reply TTLs, quoted TTL, label stacks,
 * echo-ping TTLs). It reports segments; it never adds hops. Kinds and
 * signals follow Donnet et al. ("Revealing MPLS tunnels obscured from
 * traceroute") and Vanaubel et al. ("Through the Wormhole", IMC 2017; "TNT,
 * Watch me Explode", arXiv 1901.10156):
 *
 *   explicit   routers show their label stack (RFC 4950). Nothing hidden.
 *   implicit   no labels, but the quoted TTL is above 1 (the tunnel copied
 *              the IP TTL), or time-exceeded replies take a longer way back
 *              than echo replies and the gap shrinks hop by hop ("u-turn").
 *              Nothing hidden.
 *   opaque     one labelled hop whose label TTL is just under 255: the
 *              tunnel did not copy the IP TTL, so its other routers did not
 *              answer. About 255 - label TTL routers are hidden before it.
 *   invisible  no labels at all. Measured: on a router whose time-exceeded
 *              starts at TTL 255 and echo reply at 64 (Junos), the two
 *              return path lengths differ by the length of the return
 *              tunnel. Suspected: the return path grows by several hops
 *              more than the forward path between two adjacent hops.
 *
 * The thresholds are this project's; the papers' tuned values were not
 * available when this was written. Counts for hidden routers are estimates
 * (hidden_exact = 0) unless stated.
 */

enum ps_mpls_kind { PS_MPLS_EXPLICIT = 1, PS_MPLS_IMPLICIT, PS_MPLS_OPAQUE, PS_MPLS_INVISIBLE };
enum ps_mpls_conf { PS_MPLS_LOW = 1, PS_MPLS_MEDIUM, PS_MPLS_HIGH };

#define PS_MPLS_EV_LABELS         0x01   /* "labels" */
#define PS_MPLS_EV_QTTL_RUN       0x02   /* "qttl_run" */
#define PS_MPLS_EV_UTURN          0x04   /* "uturn" */
#define PS_MPLS_EV_LSE_TTL        0x08   /* "lse_ttl" */
#define PS_MPLS_EV_TE255_ECHO64   0x10   /* "te_init_255_echo_init_64" */
#define PS_MPLS_EV_RETURN_GAP     0x20   /* "return_len_gap" */
#define PS_MPLS_EV_RETURN_JUMP    0x40   /* "return_len_jump" */

/* A labelled hop is opaque when 255 - label TTL is 1..PS_MPLS_OPAQUE_MAX_HIDDEN. */
#define PS_MPLS_OPAQUE_MAX_HIDDEN 32
/* Suspected invisible tunnel: the return path grows this much more than the
 * forward path (one hop) between two adjacent answered hops. */
#define PS_MPLS_JUMP_MIN_EXCESS   3

struct ps_mpls_hop {              /* one per probed TTL, in ascending TTL order */
    int ttl;
    int answered;                 /* replied with time-exceeded */
    int have_te;   int te_init, te_return;       /* from the time-exceeded's reply TTL */
    int have_echo; int echo_init, echo_return;   /* from the echo ping's reply TTL */
    int have_qttl; int q_ttl;                    /* quoted TTL */
    int n_labels;  int lse_ttl;                  /* label stack depth; TTL of the top label */
};

struct ps_mpls_segment {
    int kind;                     /* enum ps_mpls_kind */
    int from_ttl, to_ttl;         /* the tunnel's hops (explicit / implicit), or the two
                                   * TTLs the hidden routers sit between */
    int hidden_hops;
    int hidden_exact;
    int confidence;               /* enum ps_mpls_conf */
    unsigned evidence;            /* PS_MPLS_EV_* */
};

/* Returns the number of segments written (at most max_out), ordered by from_ttl. */
int ps_mpls_infer(const struct ps_mpls_hop *hops, int n,
                  struct ps_mpls_segment *out, int max_out);

const char *ps_mpls_kind_str(int kind);          /* explicit | implicit | opaque | invisible */
const char *ps_mpls_conf_str(int conf);          /* low | medium | high */
/* Names of the evidence bits set in `ev`; returns how many were written. */
int ps_mpls_evidence_names(unsigned ev, const char **names, int max);

#endif /* PS_MPLS_INFER_H */
