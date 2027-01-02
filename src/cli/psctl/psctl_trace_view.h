#ifndef PSCTL_TRACE_VIEW_H
#define PSCTL_TRACE_VIEW_H

/*
 * psctl_trace_view.h -- turns the agent's traceroute frames into psctl's
 * trace output. Hops are kept by TTL, so a corrected hop replaces the one
 * shown before; the analysis frame adds MPLS hidden-hop lines.
 */

#include <stdio.h>
#include "psctl_format.h"

#define PSCTL_TV_MAX_HOPS          64
#define PSCTL_TV_MAX_LABELS        4
#define PSCTL_TV_MAX_SEGMENTS      16
#define PSCTL_TV_ANALYSIS_GRACE_MS 2500

struct psctl_tv_hop {
    int    have, printed, filtered, have_rtt, nat, tos;
    double rtt;
    char   addr[64];
    char   host[128];
    int    n_labels;
    struct { long label; long ttl; } labels[PSCTL_TV_MAX_LABELS];
};

struct psctl_tv_seg { int from_ttl, hidden, exact; char kind[16], conf[12]; };

struct psctl_trace_view {
    char           job_id[64];
    enum psctl_fmt fmt;
    int            wait_analysis;
    FILE          *out;
    struct psctl_tv_hop hops[PSCTL_TV_MAX_HOPS + 1];    /* index = TTL */
    int            next_print;          /* text: lowest TTL not yet printed live */
    int            nat_shown, tos_shown;
    int            complete, analysis, finished;
    int            changed_after_print; /* a hop shown live was replaced, or one arrived late */
    struct psctl_tv_seg segs[PSCTL_TV_MAX_SEGMENTS];
    int            n_segs;
};

void psctl_tv_init(struct psctl_trace_view *v, const char *job_id, enum psctl_fmt fmt,
                   int wait_analysis, FILE *out);
/* Feed one frame. Prints live output as appropriate. Returns 1 when the
 * trace is finished (analysis received; or complete received and
 * wait_analysis == 0). */
int  psctl_tv_feed(struct psctl_trace_view *v, const char *channel, const char *payload);
int  psctl_tv_complete_seen(const struct psctl_trace_view *v);
/* Call once when the wait ends (finished, grace expired, or timeout). */
void psctl_tv_finish(struct psctl_trace_view *v);
int  psctl_tv_hop_count(const struct psctl_trace_view *v);   /* distinct TTLs seen */

#endif /* PSCTL_TRACE_VIEW_H */
