/*
 * mpls_infer.c -- MPLS tunnels inferred from hop facts. See mpls_infer.h.
 */

#include "mpls_infer.h"

#include <stddef.h>

#define MAX_HOPS 256
#define MAX_SEGS 256

struct segs { struct ps_mpls_segment s[MAX_SEGS]; int n; };

static void add(struct segs *g, int kind, int from, int to, int hidden, int exact, int conf, unsigned ev)
{
    if (g->n >= MAX_SEGS) return;
    struct ps_mpls_segment *s = &g->s[g->n++];
    s->kind = kind; s->from_ttl = from; s->to_ttl = to;
    s->hidden_hops = hidden; s->hidden_exact = exact; s->confidence = conf; s->evidence = ev;
}

static int has_labels(const struct ps_mpls_hop *h)
{
    return h->answered && h->n_labels > 0;
}

/* Opaque: a lone labelled hop whose label TTL is just under 255. A labelled
 * hop next to another labelled hop is part of a tunnel whose routers show
 * themselves, whatever its label TTL. */
static int is_opaque(const struct ps_mpls_hop *hops, int n, int i)
{
    const struct ps_mpls_hop *h = &hops[i];
    if (!has_labels(h)) return 0;
    if (i > 0 && has_labels(&hops[i - 1]) && hops[i - 1].ttl + 1 == h->ttl) return 0;
    if (i + 1 < n && has_labels(&hops[i + 1]) && h->ttl + 1 == hops[i + 1].ttl) return 0;
    const int hidden = 255 - h->lse_ttl;
    return hidden >= 1 && hidden <= PS_MPLS_OPAQUE_MAX_HIDDEN;
}

static int is_labelled(const struct ps_mpls_hop *hops, int n, int i)
{
    return has_labels(&hops[i]) && !is_opaque(hops, n, i);
}

/* Time-exceeded return length minus echo return length, on a router whose
 * two reply types start from the same TTL (so not Junos, which has its own
 * rule). *ok = 0 when the hop has no such pair. */
static int uturn_gap(const struct ps_mpls_hop *h, int *ok)
{
    *ok = h->answered && h->have_te && h->have_echo && h->te_init == h->echo_init;
    return *ok ? h->te_return - h->echo_return : 0;
}

static int adjacent(const struct ps_mpls_hop *a, const struct ps_mpls_hop *b)
{
    return b->ttl == a->ttl + 1;
}

int ps_mpls_infer(const struct ps_mpls_hop *hops, int n,
                  struct ps_mpls_segment *out, int max_out)
{
    if (!hops || n <= 0 || !out || max_out <= 0) return 0;
    if (n > MAX_HOPS) n = MAX_HOPS;

    struct segs g;
    g.n = 0;
    unsigned char used[MAX_HOPS] = { 0 };   /* hop belongs to a tunnel whose routers are visible */

    /* Explicit: runs of labelled hops at consecutive TTLs. Opaque: each
     * labelled hop whose label TTL is just under 255. */
    for (int i = 0; i < n; ) {
        if (is_opaque(hops, n, i)) {
            add(&g, PS_MPLS_OPAQUE, hops[i].ttl - 1, hops[i].ttl, 255 - hops[i].lse_ttl, 0,
                PS_MPLS_HIGH, PS_MPLS_EV_LABELS | PS_MPLS_EV_LSE_TTL);
            used[i++] = 1;
            continue;
        }
        if (!is_labelled(hops, n, i)) { i++; continue; }
        int j = i;
        used[i] = 1;
        while (j + 1 < n && is_labelled(hops, n, j + 1) && adjacent(&hops[j], &hops[j + 1])) used[++j] = 1;
        add(&g, PS_MPLS_EXPLICIT, hops[i].ttl, hops[j].ttl, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS);
        i = j + 1;
    }

    /* Implicit: runs of unlabelled hops whose quoted TTL is above 1, or whose
     * time-exceeded takes a longer way back than the echo reply. */
    for (int i = 0; i < n; ) {
        int ok;
        const int q0 = !used[i] && hops[i].answered && hops[i].have_qttl && hops[i].q_ttl > 1;
        const int u0 = !used[i] && uturn_gap(&hops[i], &ok) > 0;
        if (!q0 && !u0) { i++; continue; }

        int j = i, any_q = q0, q_hops = q0;
        int shrink = 0;               /* consecutive pairs where the gap shrinks */
        for (;;) {
            if (j + 1 >= n || used[j + 1] || !adjacent(&hops[j], &hops[j + 1])) break;
            const struct ps_mpls_hop *nx = &hops[j + 1];
            int ok2;
            const int q = nx->answered && nx->have_qttl && nx->q_ttl > 1;
            const int gap2 = uturn_gap(nx, &ok2);
            if (!q && !(gap2 > 0)) break;
            int ok1;
            const int gap1 = uturn_gap(&hops[j], &ok1);
            if (ok1 && ok2 && gap1 > 0 && gap2 > 0 && gap2 < gap1) shrink++;
            if (q) { any_q = 1; q_hops++; }
            j++;
        }
        const int uturn = shrink >= 1;
        if (any_q || uturn) {
            unsigned ev = 0;
            if (any_q) ev |= PS_MPLS_EV_QTTL_RUN;
            if (uturn) ev |= PS_MPLS_EV_UTURN;
            const int conf = (any_q && uturn) ? PS_MPLS_HIGH
                           : (uturn || q_hops >= 2) ? PS_MPLS_MEDIUM : PS_MPLS_LOW;
            add(&g, PS_MPLS_IMPLICIT, hops[i].ttl, hops[j].ttl, 0, 1, conf, ev);
            for (int k = i; k <= j; k++) used[k] = 1;
        }
        i = j + 1;
    }

    /* Invisible, measured: on a router whose time-exceeded starts at 255 and
     * echo reply at 64, the return tunnel shows as the difference of the two
     * return lengths. Every such router behind the tunnel shows it too, so
     * only an increase over the largest difference seen so far counts (a
     * difference that dips and comes back is path noise, not a new tunnel). */
    unsigned char measured_to[MAX_HOPS] = { 0 };
    int prev = -1, prev_gap = 0;
    for (int i = 0; i < n; i++) {
        const struct ps_mpls_hop *h = &hops[i];
        if (used[i] || !h->answered || !h->have_te || !h->have_echo ||
            h->te_init != 255 || h->echo_init != 64) continue;
        int gap = h->te_return - h->echo_return;
        if (gap < 0) gap = 0;
        if (gap > prev_gap) {
            const int direct = prev >= 0 && i > 0 && prev == i - 1 && adjacent(&hops[prev], h);
            const int from = direct ? hops[prev].ttl : prev >= 0 ? hops[prev].ttl : h->ttl - 1;
            add(&g, PS_MPLS_INVISIBLE, from, h->ttl, gap - prev_gap, 0,
                direct ? PS_MPLS_MEDIUM : PS_MPLS_LOW,
                PS_MPLS_EV_TE255_ECHO64 | PS_MPLS_EV_RETURN_GAP);
            measured_to[i] = 1;
        }
        prev = i;
        if (gap > prev_gap) prev_gap = gap;
    }

    /* Invisible, suspected: the return path grows several hops more than the
     * forward path between two adjacent answered hops. */
    for (int i = 0; i + 1 < n; i++) {
        const struct ps_mpls_hop *a = &hops[i], *b = &hops[i + 1];
        if (used[i] || used[i + 1] || measured_to[i + 1]) continue;
        if (!a->answered || !b->answered || !a->have_te || !b->have_te) continue;
        if (!adjacent(a, b) || a->te_init != b->te_init) continue;
        const int rise = b->te_return - a->te_return;
        if (rise - 1 < PS_MPLS_JUMP_MIN_EXCESS) continue;
        add(&g, PS_MPLS_INVISIBLE, a->ttl, b->ttl, rise - 1, 0, PS_MPLS_LOW, PS_MPLS_EV_RETURN_JUMP);
    }

    /* Order by from_ttl (stable), then hand out as many as fit. */
    for (int i = 1; i < g.n; i++) {
        const struct ps_mpls_segment key = g.s[i];
        int j = i - 1;
        while (j >= 0 && (g.s[j].from_ttl > key.from_ttl ||
                          (g.s[j].from_ttl == key.from_ttl && g.s[j].to_ttl > key.to_ttl))) {
            g.s[j + 1] = g.s[j];
            j--;
        }
        g.s[j + 1] = key;
    }
    const int m = g.n < max_out ? g.n : max_out;
    for (int i = 0; i < m; i++) out[i] = g.s[i];
    return m;
}

const char *ps_mpls_kind_str(int kind)
{
    switch (kind) {
    case PS_MPLS_EXPLICIT:  return "explicit";
    case PS_MPLS_IMPLICIT:  return "implicit";
    case PS_MPLS_OPAQUE:    return "opaque";
    case PS_MPLS_INVISIBLE: return "invisible";
    default:                return "unknown";
    }
}

const char *ps_mpls_conf_str(int conf)
{
    switch (conf) {
    case PS_MPLS_HIGH:   return "high";
    case PS_MPLS_MEDIUM: return "medium";
    default:             return "low";
    }
}

int ps_mpls_evidence_names(unsigned ev, const char **names, int max)
{
    static const struct { unsigned bit; const char *name; } k[] = {
        { PS_MPLS_EV_LABELS,       "labels" },
        { PS_MPLS_EV_QTTL_RUN,     "qttl_run" },
        { PS_MPLS_EV_UTURN,        "uturn" },
        { PS_MPLS_EV_LSE_TTL,      "lse_ttl" },
        { PS_MPLS_EV_TE255_ECHO64, "te_init_255_echo_init_64" },
        { PS_MPLS_EV_RETURN_GAP,   "return_len_gap" },
        { PS_MPLS_EV_RETURN_JUMP,  "return_len_jump" },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]) && n < max; i++)
        if (ev & k[i].bit) names[n++] = k[i].name;
    return n;
}
