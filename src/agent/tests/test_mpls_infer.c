/*
 * test_mpls_infer.c -- MPLS tunnel inference from hop facts. Pure tables.
 */

#include "ps_test_assert.h"
#include <stdio.h>
#include <string.h>

#include "mpls_infer.h"

static int tests_run    = 0;
static int tests_passed = 0;

#define CHECK(cond, msg) do { \
    tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else      { printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } \
} while (0)

/* A plain answered hop: time-exceeded from a router `ret` hops back (initial TTL 255). */
static struct ps_mpls_hop hop(int ttl, int ret)
{
    struct ps_mpls_hop h;
    memset(&h, 0, sizeof(h));
    h.ttl = ttl; h.answered = 1;
    h.have_te = 1; h.te_init = 255; h.te_return = ret;
    h.have_qttl = 1; h.q_ttl = 1;
    return h;
}
static struct ps_mpls_hop silent(int ttl)
{
    struct ps_mpls_hop h;
    memset(&h, 0, sizeof(h));
    h.ttl = ttl;
    return h;
}
static struct ps_mpls_hop labelled(int ttl, int ret, int lse_ttl)
{
    struct ps_mpls_hop h = hop(ttl, ret);
    h.n_labels = 1; h.lse_ttl = lse_ttl;
    return h;
}
static void echo(struct ps_mpls_hop *h, int init, int ret)
{ h->have_echo = 1; h->echo_init = init; h->echo_return = ret; }

static int seg_is(const struct ps_mpls_segment *s, int kind, int from, int to, int hidden, int exact, int conf, unsigned ev)
{
    return s->kind == kind && s->from_ttl == from && s->to_ttl == to && s->hidden_hops == hidden &&
           s->hidden_exact == exact && s->confidence == conf && s->evidence == ev;
}

static void test_explicit(void)
{
    printf("test_explicit\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop h[] = { hop(1, 1), hop(2, 2), labelled(3, 3, 1), labelled(4, 4, 1), labelled(5, 5, 1), hop(6, 6) };
    int n = ps_mpls_infer(h, 6, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_EXPLICIT, 3, 5, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS),
          "three labelled hops: one explicit segment 3-5, nothing hidden");

    struct ps_mpls_hop one[] = { hop(3, 3), labelled(4, 4, 1), hop(5, 5) };
    n = ps_mpls_infer(one, 3, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_EXPLICIT, 4, 4, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS),
          "a lone labelled hop with label TTL 1: a one-router explicit tunnel");

    struct ps_mpls_hop low[] = { hop(3, 3), labelled(4, 4, 7), labelled(5, 5, 6), hop(6, 6) };
    n = ps_mpls_infer(low, 4, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_EXPLICIT, 4, 5, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS),
          "label TTLs far below 255 are explicit, not opaque");

    struct ps_mpls_hop full[] = { hop(3, 3), labelled(4, 4, 255), hop(5, 5) };
    n = ps_mpls_infer(full, 3, out, 8);
    CHECK(n == 1 && out[0].kind == PS_MPLS_EXPLICIT && out[0].hidden_hops == 0,
          "label TTL 255: explicit, nothing hidden");

    struct ps_mpls_hop gap[] = { labelled(3, 3, 1), silent(4), labelled(5, 5, 1) };
    n = ps_mpls_infer(gap, 3, out, 8);
    CHECK(n == 2 && out[0].from_ttl == 3 && out[0].to_ttl == 3 && out[1].from_ttl == 5,
          "a silent hop splits a labelled run in two");
}

static void test_opaque(void)
{
    printf("test_opaque\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop h[] = { hop(4, 4), hop(5, 5), labelled(6, 6, 252), hop(7, 7) };
    int n = ps_mpls_infer(h, 4, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_OPAQUE, 5, 6, 3, 0, PS_MPLS_HIGH, PS_MPLS_EV_LABELS | PS_MPLS_EV_LSE_TTL),
          "label TTL 252: opaque, about 3 routers hidden between TTL 5 and 6");

    struct ps_mpls_hop first[] = { labelled(1, 4, 254), hop(2, 5) };
    n = ps_mpls_infer(first, 2, out, 8);
    CHECK(n == 1 && out[0].kind == PS_MPLS_OPAQUE && out[0].from_ttl == 0 && out[0].to_ttl == 1 && out[0].hidden_hops == 1,
          "opaque at TTL 1: hidden routers sit before the first hop");
}

static void test_implicit(void)
{
    printf("test_implicit\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop h[] = { hop(3, 3), hop(4, 4), hop(5, 5), hop(6, 6), hop(7, 7) };
    h[1].q_ttl = 2; h[2].q_ttl = 3; h[3].q_ttl = 4;
    int n = ps_mpls_infer(h, 5, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_IMPLICIT, 4, 6, 0, 1, PS_MPLS_MEDIUM, PS_MPLS_EV_QTTL_RUN),
          "quoted TTL 2,3,4: implicit segment 4-6, medium");

    /* Same, and time-exceeded comes back 6, 4, 2 hops longer than the echo reply. */
    echo(&h[1], 255, 4 - 6 + 6); h[1].te_return = 10; h[1].echo_return = 4;
    echo(&h[2], 255, 5);         h[2].te_return = 9;
    echo(&h[3], 255, 6);         h[3].te_return = 8;
    n = ps_mpls_infer(h, 5, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_IMPLICIT, 4, 6, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_QTTL_RUN | PS_MPLS_EV_UTURN),
          "quoted TTL run and u-turn together: high");

    /* U-turn alone. */
    h[1].q_ttl = 1; h[2].q_ttl = 1; h[3].q_ttl = 1;
    n = ps_mpls_infer(h, 5, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_IMPLICIT, 4, 6, 0, 1, PS_MPLS_MEDIUM, PS_MPLS_EV_UTURN),
          "u-turn alone (gap 6,4,2): implicit, medium");

    struct ps_mpls_hop single[] = { hop(3, 3), hop(4, 4), hop(5, 5) };
    single[1].q_ttl = 2;
    n = ps_mpls_infer(single, 3, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_IMPLICIT, 4, 4, 0, 1, PS_MPLS_LOW, PS_MPLS_EV_QTTL_RUN),
          "a single hop with quoted TTL 2: implicit, low");

    /* A constant return-path difference is ordinary asymmetry, not a u-turn. */
    struct ps_mpls_hop flat[] = { hop(3, 6), hop(4, 7), hop(5, 8) };
    echo(&flat[0], 255, 3); echo(&flat[1], 255, 4); echo(&flat[2], 255, 5);
    n = ps_mpls_infer(flat, 3, out, 8);
    CHECK(n == 0, "constant TE/echo difference: no segment");
}

static void test_invisible_measured(void)
{
    printf("test_invisible_measured\n");
    struct ps_mpls_segment out[8];
    const unsigned ev = PS_MPLS_EV_TE255_ECHO64 | PS_MPLS_EV_RETURN_GAP;
    struct ps_mpls_hop h[] = { hop(5, 6), hop(6, 11), hop(7, 12) };
    echo(&h[0], 64, 6); echo(&h[1], 64, 7); echo(&h[2], 64, 8);
    int n = ps_mpls_infer(h, 3, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_INVISIBLE, 5, 6, 4, 0, PS_MPLS_MEDIUM, ev),
          "Junos signature, gap 0 then 4 then 4: one segment between 5 and 6, 4 hidden, medium");

    /* The hop in front did not answer the ping: attribute to the last measurable hop, low. */
    struct ps_mpls_hop g[] = { hop(4, 5), hop(5, 6), hop(6, 11) };
    echo(&g[0], 64, 5); echo(&g[2], 64, 7);
    n = ps_mpls_infer(g, 3, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_INVISIBLE, 4, 6, 4, 0, PS_MPLS_LOW, ev),
          "previous hop not measurable: segment spans 4-6, low");

    /* Measured wins over suspected for the same pair. */
    CHECK(n == 1, "no second (suspected) segment for the same jump");

    /* Two tunnels in a row: each increase is its own segment. */
    struct ps_mpls_hop two[] = { hop(3, 3), hop(4, 6), hop(5, 7), hop(6, 10) };
    echo(&two[0], 64, 3); echo(&two[1], 64, 4); echo(&two[2], 64, 5); echo(&two[3], 64, 6);
    n = ps_mpls_infer(two, 4, out, 8);
    CHECK(n == 2 && out[0].from_ttl == 3 && out[0].hidden_hops == 2 && out[1].from_ttl == 5 && out[1].hidden_hops == 2,
          "gap 0,2,2,4: two segments of 2");

    /* Cisco signature (255/255) with no gap: nothing. */
    struct ps_mpls_hop c[] = { hop(3, 3), hop(4, 4), hop(5, 5) };
    echo(&c[0], 255, 3); echo(&c[1], 255, 4); echo(&c[2], 255, 5);
    CHECK(ps_mpls_infer(c, 3, out, 8) == 0, "255/255 signature, no gap: no segment");
}

static void test_invisible_suspected(void)
{
    printf("test_invisible_suspected\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop h[] = { hop(3, 3), hop(4, 4), hop(5, 9), hop(6, 10) };
    int n = ps_mpls_infer(h, 4, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_INVISIBLE, 4, 5, 4, 0, PS_MPLS_LOW, PS_MPLS_EV_RETURN_JUMP),
          "return path 4 -> 9 between adjacent hops: suspected, 4 hidden, low");

    struct ps_mpls_hop asym[] = { hop(3, 4), hop(4, 5), hop(5, 7), hop(6, 8) };
    CHECK(ps_mpls_infer(asym, 4, out, 8) == 0, "return path 4,5,7,8: ordinary asymmetry, no segment");

    struct ps_mpls_hop edge[] = { hop(3, 4), hop(4, 7) };
    CHECK(ps_mpls_infer(edge, 2, out, 8) == 0, "rise of 3 (2 more than expected): below the threshold");

    struct ps_mpls_hop gap[] = { hop(4, 4), silent(5), hop(6, 10) };
    CHECK(ps_mpls_infer(gap, 3, out, 8) == 0, "a silent hop in between: no segment");

    struct ps_mpls_hop init[] = { hop(4, 4), hop(5, 9) };
    init[0].te_init = 64;
    CHECK(ps_mpls_infer(init, 2, out, 8) == 0, "different initial TTLs: not comparable, no segment");

    struct ps_mpls_hop nottl[] = { hop(4, 4), hop(5, 9) };
    nottl[1].have_te = 0;
    CHECK(ps_mpls_infer(nottl, 2, out, 8) == 0, "no reply TTL (IPv6 hop limit unknown): no segment");
}

static void test_limits_and_names(void)
{
    printf("test_limits_and_names\n");
    struct ps_mpls_segment out[8];
    CHECK(ps_mpls_infer(NULL, 0, out, 8) == 0, "no hops: no segments");

    struct ps_mpls_hop h[10];
    for (int i = 0; i < 10; i++) h[i] = (i % 2) ? labelled(i + 1, i + 1, 1) : hop(i + 1, i + 1);
    struct ps_mpls_segment two[2];
    int n = ps_mpls_infer(h, 10, two, 2);
    CHECK(n == 2 && two[0].from_ttl == 2 && two[1].from_ttl == 4, "five tunnels, room for two: the first two, in order");
    CHECK(ps_mpls_infer(h, 10, out, 0) == 0, "max_out 0: nothing written");

    /* Mixed path: ordered by from_ttl. */
    struct ps_mpls_hop m[] = { hop(1, 1), hop(2, 6), labelled(3, 7, 1), labelled(4, 8, 1), hop(5, 9), labelled(6, 10, 253) };
    n = ps_mpls_infer(m, 6, out, 8);
    CHECK(n == 3 && out[0].kind == PS_MPLS_INVISIBLE && out[0].from_ttl == 1 &&
          out[1].kind == PS_MPLS_EXPLICIT && out[1].from_ttl == 3 &&
          out[2].kind == PS_MPLS_OPAQUE && out[2].from_ttl == 5 && out[2].hidden_hops == 2,
          "suspected + explicit + opaque on one path, in TTL order");

    CHECK(strcmp(ps_mpls_kind_str(PS_MPLS_EXPLICIT), "explicit") == 0 && strcmp(ps_mpls_kind_str(PS_MPLS_IMPLICIT), "implicit") == 0 &&
          strcmp(ps_mpls_kind_str(PS_MPLS_OPAQUE), "opaque") == 0 && strcmp(ps_mpls_kind_str(PS_MPLS_INVISIBLE), "invisible") == 0,
          "kind names");
    CHECK(strcmp(ps_mpls_conf_str(PS_MPLS_LOW), "low") == 0 && strcmp(ps_mpls_conf_str(PS_MPLS_MEDIUM), "medium") == 0 &&
          strcmp(ps_mpls_conf_str(PS_MPLS_HIGH), "high") == 0, "confidence names");
    const char *names[8];
    int k = ps_mpls_evidence_names(PS_MPLS_EV_TE255_ECHO64 | PS_MPLS_EV_RETURN_GAP, names, 8);
    CHECK(k == 2 && strcmp(names[0], "te_init_255_echo_init_64") == 0 && strcmp(names[1], "return_len_gap") == 0,
          "evidence names");
    k = ps_mpls_evidence_names(0x7f, names, 3);
    CHECK(k == 3 && strcmp(names[0], "labels") == 0 && strcmp(names[1], "qttl_run") == 0 && strcmp(names[2], "uturn") == 0,
          "evidence names respect max");
}

/* Review findings: routers that are visibly adjacent hide nothing between them. */
static void test_opaque_needs_a_lone_hop(void)
{
    printf("test_opaque_needs_a_lone_hop\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop a[] = { hop(1, 1), hop(2, 2), labelled(3, 3, 254), labelled(4, 4, 253), hop(5, 5) };
    int n = ps_mpls_infer(a, 5, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_EXPLICIT, 3, 4, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS),
          "adjacent labelled hops with label TTLs 254, 253: one explicit segment, nothing hidden");
    struct ps_mpls_hop b[] = { hop(1, 1), labelled(2, 2, 1), labelled(3, 3, 1), labelled(4, 4, 252), hop(5, 5) };
    n = ps_mpls_infer(b, 5, out, 8);
    CHECK(n == 1 && seg_is(&out[0], PS_MPLS_EXPLICIT, 2, 4, 0, 1, PS_MPLS_HIGH, PS_MPLS_EV_LABELS),
          "a high label TTL at the end of a labelled run stays explicit");
    struct ps_mpls_hop c[] = { hop(1, 1), labelled(2, 2, 252), silent(3), labelled(4, 4, 1), hop(5, 5) };
    n = ps_mpls_infer(c, 5, out, 8);
    CHECK(n == 2 && seg_is(&out[0], PS_MPLS_OPAQUE, 1, 2, 3, 0, PS_MPLS_HIGH, PS_MPLS_EV_LABELS | PS_MPLS_EV_LSE_TTL),
          "a labelled hop two TTLs away does not make it part of a run");
}

static void test_measured_uses_the_largest_gap_so_far(void)
{
    printf("test_measured_uses_the_largest_gap_so_far\n");
    struct ps_mpls_segment out[8];
    struct ps_mpls_hop h[5];
    const int gaps[] = { 0, 1, 0, 1, 3 };
    for (int i = 0; i < 5; i++) { h[i] = hop(i + 1, i + 1 + gaps[i]); echo(&h[i], 64, i + 1); }
    int n = ps_mpls_infer(h, 5, out, 8);
    CHECK(n == 2, "return gaps 0,1,0,1,3: the repeat of 1 is not a second tunnel");
    CHECK(n == 2 && out[0].from_ttl == 1 && out[0].to_ttl == 2 && out[0].hidden_hops == 1, "first rise: 1 hidden after hop 1");
    CHECK(n == 2 && out[1].from_ttl == 4 && out[1].to_ttl == 5 && out[1].hidden_hops == 2, "later rise counts only what exceeds the largest so far");
}

int main(void)
{
    test_explicit();
    test_opaque();
    test_implicit();
    test_invisible_measured();
    test_invisible_suspected();
    test_limits_and_names();
    test_opaque_needs_a_lone_hop();
    test_measured_uses_the_largest_gap_so_far();
    printf("\n%d/%d checks passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
