/*
 * psctl_trace_view.c -- see psctl_trace_view.h.
 */

#include "psctl_trace_view.h"

#include <string.h>

#include "json_scan.h"

void psctl_tv_init(struct psctl_trace_view *v, const char *job_id, enum psctl_fmt fmt,
                   int wait_analysis, FILE *out)
{
    memset(v, 0, sizeof(*v));
    snprintf(v->job_id, sizeof(v->job_id), "%s", job_id ? job_id : "");
    v->fmt           = fmt;
    v->wait_analysis = wait_analysis;
    v->out           = out ? out : stdout;
    v->next_print    = 1;
}

int psctl_tv_complete_seen(const struct psctl_trace_view *v) { return v->complete; }

int psctl_tv_hop_count(const struct psctl_trace_view *v)
{
    int n = 0;
    for (int t = 1; t <= PSCTL_TV_MAX_HOPS; t++) n += v->hops[t].have;
    return n;
}

/* Names come from the network (reverse DNS): keep them from driving the terminal. */
static void printable(char *s)
{
    for (; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = '?';
}

static void print_hop(struct psctl_trace_view *v, int ttl, int *nat_shown, int *tos_shown)
{
    const struct psctl_tv_hop *h = &v->hops[ttl];
    char rtt[32] = "*";
    if (h->have_rtt) snprintf(rtt, sizeof(rtt), "%.2f ms", h->rtt);
    fprintf(v->out, " %3d  %-40s %-40s %s", ttl, h->host[0] ? h->host : "*", h->addr[0] ? h->addr : "*", rtt);
    for (int i = 0; i < h->n_labels; i++)
        fprintf(v->out, " [MPLS %ld ttl=%ld]", h->labels[i].label, h->labels[i].ttl);
    if (h->nat && !*nat_shown) { fputs(" [NAT]", v->out); *nat_shown = 1; }
    if (h->tos && !*tos_shown) { fputs(" [TOS rewritten]", v->out); *tos_shown = 1; }
    fputc('\n', v->out);
}

/* Text: print stored hops in TTL order; stop at the first unseen TTL unless `all`. */
static void flush_live(struct psctl_trace_view *v, int all)
{
    for (int t = v->next_print; t <= PSCTL_TV_MAX_HOPS; t++) {
        struct psctl_tv_hop *h = &v->hops[t];
        if (!h->have) { if (all) continue; break; }
        if (!h->printed) { print_hop(v, t, &v->nat_shown, &v->tos_shown); h->printed = 1; }
        v->next_print = t + 1;
    }
    if (all) v->next_print = PSCTL_TV_MAX_HOPS + 1;
}

static void on_hop(struct psctl_trace_view *v, const char *payload)
{
    long ttl = 0;
    if (ps_jscan_key_long(payload, "hop_number", &ttl) != 0 || ttl < 1 || ttl > PSCTL_TV_MAX_HOPS) return;
    if (!ps_jscan_key(payload, "address")) return;

    struct psctl_tv_hop n;
    memset(&n, 0, sizeof(n));
    n.have = 1;
    if (ps_jscan_key_str(payload, "address", n.addr, sizeof(n.addr)) < 0) n.addr[0] = '\0';
    if (ps_jscan_key_str(payload, "hostname", n.host, sizeof(n.host)) < 0) n.host[0] = '\0';
    printable(n.addr);
    printable(n.host);
    (void)ps_jscan_key_bool(payload, "is_filtered", &n.filtered);
    const char *r = ps_jscan_first(ps_jscan_key(payload, "rtts"));
    if (r && ps_jscan_double(r, &n.rtt) == 0) n.have_rtt = 1;
    for (const char *e = ps_jscan_first(ps_jscan_key(payload, "mpls")); e && n.n_labels < PSCTL_TV_MAX_LABELS; e = ps_jscan_next(e)) {
        long label = 0, lttl = 0;
        if (ps_jscan_key_long(e, "label", &label) != 0) continue;
        (void)ps_jscan_key_long(e, "ttl", &lttl);
        n.labels[n.n_labels].label = label;
        n.labels[n.n_labels].ttl   = lttl;
        n.n_labels++;
    }
    const char *q = ps_jscan_key(payload, "quote");
    if (q) {
        int b = 0;
        if (ps_jscan_key_bool(q, "dst_changed", &b) == 0 && b) n.nat = 1;
        if (ps_jscan_key_bool(q, "src_changed", &b) == 0 && b) n.nat = 1;
        if (ps_jscan_key_bool(q, "tos_changed", &b) == 0 && b) n.tos = 1;
    }

    struct psctl_tv_hop *h = &v->hops[ttl];
    if (h->printed || ttl < v->next_print) v->changed_after_print = 1;
    *h = n;
    if (v->fmt == PSCTL_FMT_TEXT && !v->changed_after_print) flush_live(v, 0);
}

static void on_analysis(struct psctl_trace_view *v, const char *payload)
{
    v->n_segs = 0;
    for (const char *e = ps_jscan_first(ps_jscan_key(payload, "mpls_segments")); e && v->n_segs < PSCTL_TV_MAX_SEGMENTS; e = ps_jscan_next(e)) {
        long from = -1, hidden = 0;
        int exact = 0;
        struct psctl_tv_seg s;
        memset(&s, 0, sizeof(s));
        if (ps_jscan_key_long(e, "from_ttl", &from) != 0 || from < 0 || from > PSCTL_TV_MAX_HOPS) continue;
        if (ps_jscan_key_long(e, "hidden_hops", &hidden) != 0 || hidden < 1 || hidden > 255) continue;
        (void)ps_jscan_key_bool(e, "hidden_exact", &exact);
        if (ps_jscan_key_str(e, "kind", s.kind, sizeof(s.kind)) < 0) snprintf(s.kind, sizeof(s.kind), "unknown");
        if (ps_jscan_key_str(e, "confidence", s.conf, sizeof(s.conf)) < 0) snprintf(s.conf, sizeof(s.conf), "low");
        printable(s.kind);
        printable(s.conf);
        s.from_ttl = (int)from; s.hidden = (int)hidden; s.exact = exact;
        v->segs[v->n_segs++] = s;
    }
}

int psctl_tv_feed(struct psctl_trace_view *v, const char *channel, const char *payload)
{
    if (!channel || !payload || v->finished) return 0;
    const int is_hop      = strcmp(channel, "traceroute.hop") == 0;
    const int is_complete = strcmp(channel, "traceroute.complete") == 0;
    const int is_analysis = strcmp(channel, "traceroute.analysis") == 0;
    if (!is_hop && !is_complete && !is_analysis) return 0;

    char id[sizeof(v->job_id)];
    if (ps_jscan_key_str(payload, "job_id", id, sizeof(id)) < 0 || strcmp(id, v->job_id) != 0) return 0;

    if (v->fmt == PSCTL_FMT_JSON) fprintf(v->out, "%s\n", payload);

    if (is_hop) {
        on_hop(v, payload);
        return 0;
    }
    if (is_complete) {
        if (v->complete) return 0;
        v->complete = 1;
        if (v->fmt == PSCTL_FMT_TEXT) {
            flush_live(v, 1);
            fprintf(v->out, "Trace complete (%d hops)\n", psctl_tv_hop_count(v));
        }
        return v->wait_analysis ? 0 : 1;
    }
    v->analysis = 1;
    on_analysis(v, payload);
    return v->complete ? 1 : 0;
}

static void print_segments_at(struct psctl_trace_view *v, int ttl)
{
    for (int i = 0; i < v->n_segs; i++) {
        const struct psctl_tv_seg *s = &v->segs[i];
        if (s->from_ttl != ttl) continue;
        if (strcmp(s->conf, "low") == 0) continue;   /* a guess, not a finding */
        fprintf(v->out, "      %s%d hidden hop%s (MPLS tunnel, %s, %s confidence)\n",
                s->exact ? "" : "~", s->hidden, s->hidden == 1 ? "" : "s", s->kind, s->conf);
    }
}

void psctl_tv_finish(struct psctl_trace_view *v)
{
    if (v->finished) return;
    v->finished = 1;

    if (v->fmt == PSCTL_FMT_QUIET) {
        for (int t = 1; t <= PSCTL_TV_MAX_HOPS; t++) {
            const struct psctl_tv_hop *h = &v->hops[t];
            if (!h->have) continue;
            if (h->have_rtt) fprintf(v->out, "%d\t%s\t%.2f\n", t, h->addr[0] ? h->addr : "*", h->rtt);
            else             fprintf(v->out, "%d\t%s\t*\n", t, h->addr[0] ? h->addr : "*");
        }
        return;
    }
    if (v->fmt != PSCTL_FMT_TEXT) return;

    if (!v->changed_after_print && v->n_segs == 0) {
        flush_live(v, 1);                /* a timeout can leave hops waiting for lower TTLs */
        return;
    }
    fputs("Path with analysis:\n", v->out);
    int nat = 0, tos = 0;
    print_segments_at(v, 0);
    for (int t = 1; t <= PSCTL_TV_MAX_HOPS; t++) {
        if (v->hops[t].have) print_hop(v, t, &nat, &tos);
        print_segments_at(v, t);
    }
}
