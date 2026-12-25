/*
 * test_dublin_traceroute.c -- state-machine tests for the Dublin module,
 * driven through a fake module context (no sockets, no privileges).
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "../src/modules/dublin_traceroute.c"

static int tests_run, tests_passed;
#define CHECK(cond, msg) do { tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } while (0)

#define MAX_SENT 512
static struct { uint16_t sport, dport, ip_id; uint8_t ttl; } g_sent[MAX_SENT];
static int g_sent_n, g_next_handle, g_pub_n;
static struct { char ch[64]; char json[2048]; } g_pub[256];

static int fake_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return g_next_handle++; }
static int fake_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                         const uint8_t *pkt, uint32_t len)
{
    (void)c; (void)h; (void)d;
    if (len >= 28 && g_sent_n < MAX_SENT) {
        uint16_t id, sp, dp;
        memcpy(&id, pkt + 4, 2); memcpy(&sp, pkt + 20, 2); memcpy(&dp, pkt + 22, 2);
        g_sent[g_sent_n].ip_id = ntohs(id);
        g_sent[g_sent_n].sport = ntohs(sp);
        g_sent[g_sent_n].dport = ntohs(dp);
        g_sent[g_sent_n].ttl   = ttl;
        g_sent_n++;
    }
    return 0;
}
static int fake_publish(ps_module_ctx_t *c, const char *ch, const char *json, uint32_t n)
{
    (void)c;
    if (g_pub_n < 256) {
        snprintf(g_pub[g_pub_n].ch, sizeof(g_pub[0].ch), "%s", ch);
        size_t k = n < sizeof(g_pub[0].json) - 1 ? n : sizeof(g_pub[0].json) - 1;
        memcpy(g_pub[g_pub_n].json, json, k); g_pub[g_pub_n].json[k] = '\0';
        g_pub_n++;
    }
    return 1;
}
static void fake_ctx_init(ps_module_ctx_t *c)
{
    memset(c, 0, sizeof(*c));
    c->create_raw_socket = fake_create_raw;
    c->send_raw = fake_send_raw;
    c->publish  = fake_publish;
    g_sent_n = g_next_handle = g_pub_n = 0;
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
}
static int count_pub(const char *ch, const char *needle)
{
    int n = 0;
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].ch, ch) == 0 && (!needle || strstr(g_pub[i].json, needle))) n++;
    return n;
}
static struct dublin_trace_job *djob(struct dublin_state *st, const char *id)
{
    for (int i = 0; i < DUBLIN_MAX_JOBS; i++)
        if (st->jobs[i].active && strcmp(st->jobs[i].job_id, id) == 0) return &st->jobs[i];
    return NULL;
}
static struct ps_job dreq(const char *id, const char *dst)
{
    struct ps_job j; memset(&j, 0, sizeof(j));
    snprintf(j.job_id, sizeof(j.job_id), "%s", id);
    snprintf(j.destination, sizeof(j.destination), "%s", dst);
    snprintf(j.method, sizeof(j.method), "dublin");
    j.max_hops = 30; j.af = 4;
    return j;
}
/* Hop the quoted probe was sent at when the IP ID is 0 (a translator zeroed it). */
static int g_mk_hop = 1;
/* ICMP reply quoting a probe (sport, ip_id) to target. The quoted UDP length
 * is 12 + hop, as the probe's is: that is how a reply proves its hop when the
 * IP ID is gone. */
static uint32_t mk(uint8_t *pkt, const char *from, const char *target, uint8_t type, uint8_t code,
                   uint16_t sport, uint16_t ip_id)
{
    memset(pkt, 0, 56);
    pkt[0] = 0x45; pkt[9] = IPPROTO_ICMP;
    struct in_addr a;
    inet_pton(AF_INET, from, &a); memcpy(pkt + 12, &a, 4);
    pkt[20] = type; pkt[21] = code;
    pkt[28] = 0x45; pkt[37] = IPPROTO_UDP;
    uint16_t idn = htons(ip_id); memcpy(pkt + 32, &idn, 2);
    inet_pton(AF_INET, target, &a); memcpy(pkt + 44, &a, 4);
    uint16_t sp = htons(sport), dp = htons(DUBLIN_BASE_DST_PORT);
    int hop = (ip_id & 0xFF) ? (ip_id & 0xFF) : g_mk_hop;
    uint16_t ul = htons((uint16_t)(12 + hop));
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2); memcpy(pkt + 52, &ul, 2);
    return 56;
}

/* H11: within a flow the 5-tuple is constant across TTLs; TTL rides in the IP ID. */
static void test_flow_constant_across_ttls(void)
{
    printf("test_flow_constant_across_ttls:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("D", "192.0.2.80");
    CHECK(dublin_on_job(&ctx, &r) == 0, "dublin: job starts");
    struct dublin_trace_job *j = djob(st, "D");

    /* Let every hop's window expire three times. */
    for (int k = 0; k < 3; k++) {
        j = djob(st, "D");
        dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
    }
    int dport_const = 1, flow0_sport_const = 1, ttl_in_id = 1;
    for (int k = 0; k < g_sent_n; k++) {
        if (g_sent[k].dport != DUBLIN_BASE_DST_PORT) dport_const = 0;
        if ((g_sent[k].ip_id & 0xFF) != g_sent[k].ttl) ttl_in_id = 0;
        if (k % j->flow_count == 0 && g_sent[k].sport != g_sent[0].sport) flow0_sport_const = 0;
    }
    CHECK(g_sent_n >= 3 * DUBLIN_DEFAULT_FLOWS, "dublin: probes sent for 3 hops");
    CHECK(dport_const, "dublin: destination port fixed across TTLs and flows");
    CHECK(flow0_sport_const, "dublin: flow 0 source port fixed across TTLs");
    CHECK(ttl_in_id, "dublin: TTL encoded in IP ID low byte");
    dublin_shutdown(&ctx);
}

/* H7: two concurrent Dublin jobs have disjoint source ports and replies
 * go to the right job. */
static void test_concurrent_demux(void)
{
    printf("test_concurrent_demux:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job ra = dreq("A", "192.0.2.81"), rb = dreq("B", "192.0.2.81");
    dublin_on_job(&ctx, &ra); dublin_on_job(&ctx, &rb);
    struct dublin_trace_job *a = djob(st, "A"), *b = djob(st, "B");
    int disjoint = 1;
    for (int f = 0; f < a->flow_count; f++)
        for (int g = 0; g < b->flow_count; g++)
            if (a->flows[f].src_port == b->flows[g].src_port) disjoint = 0;
    CHECK(disjoint, "dublin demux: source ports disjoint across jobs");

    uint8_t pkt[64];
    uint32_t n = mk(pkt, "10.0.0.1", "192.0.2.81", ICMP_TYPE_TIME_EXCEEDED, 0,
                    b->flows[0].src_port, dublin_ip_id(b->job_index, 1));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(b->flows[0].answered && !a->flows[0].answered, "dublin demux: B's reply answered B's flow only");
    for (int f = 1; f < b->flow_count; f++) {
        n = mk(pkt, "10.0.0.1", "192.0.2.81", ICMP_TYPE_TIME_EXCEEDED, 0,
               b->flows[f].src_port, dublin_ip_id(b->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    CHECK(b->cur_hop == 2 && a->cur_hop == 1, "dublin demux: B's hop closed, A's did not");
    CHECK(count_pub("traceroute.hop", "\"job_id\":\"B\"") == b->flow_count, "dublin demux: hop frames published for B");

    /* A reply with A's port but a stale TTL in the IP ID is ignored. */
    n = mk(pkt, "10.0.0.1", "192.0.2.81", ICMP_TYPE_TIME_EXCEEDED, 0,
           a->flows[0].src_port, dublin_ip_id(a->job_index, 7));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(!a->flows[0].answered, "dublin demux: wrong-TTL reply ignored");
    dublin_shutdown(&ctx);
}

/* Carrier translators (464XLAT / NAT64 at 192.0.0.1) zero the quoted IP ID.
 * The reply must still be matched by ports + destination, and when the
 * quoted UDP payload (flow, hop) is present it must disambiguate. */
static void test_translated_ip_id(void)
{
    printf("test_translated_ip_id:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("T", "192.0.2.90");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "T");

    uint8_t pkt[64];
    uint32_t n = mk(pkt, "192.0.0.1", "192.0.2.90", ICMP_TYPE_TIME_EXCEEDED, 0,
                    j->flows[0].src_port, 0 /* translator zeroed the IP ID */);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(j->flows[0].answered, "translated: zero IP ID, no payload -> matched by ports");
    CHECK(strcmp(j->flows[0].addr, "192.0.0.1") == 0, "translated: the translator address is recorded");
    dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
    CHECK(count_pub("traceroute.hop", "\"address\":\"192.0.0.1\"") >= 1,
          "translated: a hop frame is published for the translator address");

    /* Quoted payload present: (flow, hop) must agree with the probe in flight. */
    uint16_t fl = htons(1), wrong = htons(9), right = htons((uint16_t)j->cur_hop);
    n = mk(pkt, "192.0.0.1", "192.0.2.90", ICMP_TYPE_TIME_EXCEEDED, 0, j->flows[1].src_port, 0);
    /* payload sits right after the 8-byte inner UDP header at offset 56 */
    uint8_t big[64]; memcpy(big, pkt, 56); memcpy(big + 56, &fl, 2); memcpy(big + 58, &wrong, 2);
    dublin_on_response(&ctx, big, 60, 0, st->recv_sock4);
    CHECK(!j->flows[1].answered, "translated: quoted payload with wrong hop is ignored");
    memcpy(big + 58, &right, 2);
    dublin_on_response(&ctx, big, 60, 0, st->recv_sock4);
    CHECK(j->flows[1].answered, "translated: quoted payload with right flow/hop accepted");
    dublin_shutdown(&ctx);
}

/* Some routers quote only IP+8 bytes and zero-pad the quote (RFC 4884 style).
 * The padding must not be mistaken for a (flow, hop) payload: a reply whose
 * quoted IP ID is right must still match, and hop 0 is never a real TTL. */
static void test_zero_padded_quote(void)
{
    printf("test_zero_padded_quote:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("Z", "192.0.2.91");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "Z");

    uint8_t pkt[160];
    memset(pkt, 0, sizeof(pkt));
    uint32_t n = mk(pkt, "10.0.0.1", "192.0.2.91", ICMP_TYPE_TIME_EXCEEDED, 0,
                    j->flows[0].src_port, dublin_ip_id(j->job_index, 1));
    (void)n;                      /* quote is zero-padded out to 156 bytes */
    dublin_on_response(&ctx, pkt, 156, 0, st->recv_sock4);
    CHECK(j->flows[0].answered, "padded quote: correct IP ID still matches");

    memset(pkt, 0, sizeof(pkt));
    mk(pkt, "192.0.0.1", "192.0.2.91", ICMP_TYPE_TIME_EXCEEDED, 0, j->flows[1].src_port, 0);
    dublin_on_response(&ctx, pkt, 156, 0, st->recv_sock4);
    CHECK(j->flows[1].answered, "padded quote: zero IP ID with zero payload matches on ports");
    dublin_shutdown(&ctx);
}

/* ---- Parallel flows: every flow probes a hop at once, one shared window ---- */

static int sent_at_ttl(int ttl)
{
    int n = 0;
    for (int k = 0; k < g_sent_n; k++) if (g_sent[k].ttl == ttl) n++;
    return n;
}
static int hop_frames(const char *job, int hop)
{
    char a[64], b[64];
    snprintf(a, sizeof(a), "\"job_id\":\"%s\"", job);
    snprintf(b, sizeof(b), "\"hop_number\":%d,", hop);
    int n = 0;
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].ch, "traceroute.hop") == 0 && strstr(g_pub[i].json, a) && strstr(g_pub[i].json, b)) n++;
    return n;
}

static void test_parallel_send(void)
{
    printf("test_parallel_send:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("PS", "192.0.2.100");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "PS");
    CHECK(g_sent_n == DUBLIN_DEFAULT_FLOWS, "parallel: one probe per flow goes out at job start");
    int distinct = 1, same_ttl = 1;
    for (int a = 0; a < g_sent_n; a++) {
        if (g_sent[a].ttl != 1) same_ttl = 0;
        for (int b = a + 1; b < g_sent_n; b++) if (g_sent[a].sport == g_sent[b].sport) distinct = 0;
    }
    CHECK(same_ttl, "parallel: all first probes use TTL 1");
    CHECK(distinct, "parallel: each flow has its own source port");
    int stamped = j->hop_sent_usec != 0;
    for (int f = 0; f < j->flow_count; f++) if (j->flows[f].sent_usec == 0) stamped = 0;
    CHECK(stamped, "parallel: the window start and every flow's send time are recorded");
    dublin_shutdown(&ctx);
}

static void test_hop_closes_when_all_answered(void)
{
    printf("test_hop_closes_when_all_answered:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("HA", "192.0.2.101");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "HA");
    uint8_t pkt[64];
    for (int f = 0; f < DUBLIN_DEFAULT_FLOWS - 1; f++) {
        uint32_t n = mk(pkt, "10.9.9.1", "192.0.2.101", ICMP_TYPE_TIME_EXCEEDED, 0,
                        j->flows[f].src_port, dublin_ip_id(j->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    CHECK(j->cur_hop == 1 && hop_frames("HA", 1) == 0, "parallel: hop waits while a flow is outstanding");
    uint32_t n = mk(pkt, "10.9.9.1", "192.0.2.101", ICMP_TYPE_TIME_EXCEEDED, 0,
                    j->flows[DUBLIN_DEFAULT_FLOWS - 1].src_port, dublin_ip_id(j->job_index, 1));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(j->cur_hop == 2, "parallel: the last answer closes the hop at once");
    CHECK(hop_frames("HA", 1) == DUBLIN_DEFAULT_FLOWS, "parallel: one hop frame per flow");
    CHECK(sent_at_ttl(2) == DUBLIN_DEFAULT_FLOWS, "parallel: next hop probed on every flow");
    int order = 1, k = 0;
    for (int i = 0; i < g_pub_n; i++) {
        if (strcmp(g_pub[i].ch, "traceroute.hop") != 0) continue;
        char want[32]; snprintf(want, sizeof(want), "\"flow_id\":%d,", k);
        if (!strstr(g_pub[i].json, want)) order = 0;
        k++;
    }
    CHECK(order && k == DUBLIN_DEFAULT_FLOWS, "parallel: frames are published in flow order, one per flow");
    dublin_shutdown(&ctx);
}

static void test_one_window_for_silent_flows(void)
{
    printf("test_one_window_for_silent_flows:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("W1", "192.0.2.102");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "W1");
    uint8_t pkt[64];
    for (int f = 0; f < 2; f++) {
        uint32_t n = mk(pkt, "10.9.9.2", "192.0.2.102", ICMP_TYPE_TIME_EXCEEDED, 0,
                        j->flows[f].src_port, dublin_ip_id(j->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    uint64_t t0 = j->hop_sent_usec;
    dublin_tick(&ctx, t0 + 700000ULL);
    CHECK(j->cur_hop == 1, "parallel: 700 ms in, the window is still open");
    dublin_tick(&ctx, t0 + 900000ULL);
    CHECK(j->cur_hop == 2, "parallel: one 800 ms window closes the hop for every silent flow");
    CHECK(hop_frames("W1", 1) == DUBLIN_DEFAULT_FLOWS, "parallel: answered and silent flows each get a frame");
    int filtered = 0;
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].ch, "traceroute.hop") == 0 && strstr(g_pub[i].json, "\"hop_number\":1,") &&
            strstr(g_pub[i].json, "\"is_filtered\":true")) filtered++;
    CHECK(filtered == DUBLIN_DEFAULT_FLOWS - 2, "parallel: the four silent flows are marked filtered");
    dublin_shutdown(&ctx);
}

static void test_dead_gap_costs_one_window_per_hop(void)
{
    printf("test_dead_gap_costs_one_window_per_hop:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("DG", "192.0.2.103");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "DG");
    uint8_t pkt[64];
    uint32_t n = mk(pkt, "10.9.9.3", "192.0.2.103", ICMP_TYPE_TIME_EXCEEDED, 0,
                    j->flows[0].src_port, dublin_ip_id(j->job_index, 1));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);          /* hop 1: one flow answers */
    uint64_t t = j->hop_sent_usec;
    dublin_tick(&ctx, t + 900000ULL);                              /* close hop 1 */
    int windows = 1;
    while (djob(st, "DG") && windows < 40) {
        j = djob(st, "DG");
        dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
        windows++;
    }
    CHECK(djob(st, "DG") == NULL, "parallel: a dark tail ends the job");
    CHECK(windows == 1 + DUBLIN_MAX_DEAD_GAP, "parallel: it takes one window per silent hop, not one per flow per hop");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"dead_gap\"") == 1, "parallel: reason is dead_gap");
    dublin_shutdown(&ctx);
}

/* ---- Review follow-ups: attribution, partial flows, termination ---- */

static void test_late_untagged_reply_rejected(void)
{
    printf("test_late_untagged_reply_rejected:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("LT", "192.0.2.110");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "LT");
    dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);        /* hop 1 expires silent; hop 2 now pending */
    CHECK(j->cur_hop == 2, "late: hop 1 closed, hop 2 pending");

    uint8_t pkt[64];
    g_mk_hop = 1;                                            /* a hop-1 reply, late, ID zeroed by a translator */
    uint32_t n = mk(pkt, "192.0.0.1", "192.0.2.110", ICMP_TYPE_TIME_EXCEEDED, 0, j->flows[0].src_port, 0);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(!j->flows[0].answered, "late: a stale hop-1 reply is not taken for hop 2");

    g_mk_hop = 2;                                            /* the real hop-2 reply, same zeroed ID */
    n = mk(pkt, "192.0.0.1", "192.0.2.110", ICMP_TYPE_TIME_EXCEEDED, 0, j->flows[0].src_port, 0);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(j->flows[0].answered, "late: the hop-2 reply is accepted");
    g_mk_hop = 1;
    dublin_shutdown(&ctx);
}

static void test_duplicate_reply_ignored(void)
{
    printf("test_duplicate_reply_ignored:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("DR", "192.0.2.111");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "DR");
    uint8_t pkt[64]; uint32_t n = 0;
    for (int f = 0; f < DUBLIN_DEFAULT_FLOWS; f++) {
        n = mk(pkt, "10.9.9.9", "192.0.2.111", ICMP_TYPE_TIME_EXCEEDED, 0,
               j->flows[f].src_port, dublin_ip_id(j->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    CHECK(j->cur_hop == 2, "dup: hop 1 closed by the answers");
    int frames = hop_frames("DR", 2);
    g_mk_hop = 1;                                            /* a duplicate of a hop-1 reply, ID zeroed */
    n = mk(pkt, "10.9.9.9", "192.0.2.111", ICMP_TYPE_TIME_EXCEEDED, 0, j->flows[0].src_port, 0);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(!j->flows[0].answered && j->cur_hop == 2 && hop_frames("DR", 2) == frames,
          "dup: a duplicate hop-1 reply does not answer hop 2");
    dublin_tick(&ctx, ps_platform_now_usec());               /* a tick right after must not re-close the hop */
    CHECK(j->cur_hop == 2, "dup: a fresh-clock tick does not re-close the hop a reply just opened");
    dublin_shutdown(&ctx);
}

static void test_partial_flows_continue(void)
{
    printf("test_partial_flows_continue:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("PF", "192.0.2.112");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "PF");
    uint8_t pkt[64];
    uint32_t n = mk(pkt, "192.0.2.112", "192.0.2.112", ICMP_TYPE_DEST_UNREACHABLE, 3,
                    j->flows[0].src_port, dublin_ip_id(j->job_index, 1));        /* flow 0 reaches the host */
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    for (int f = 1; f < DUBLIN_DEFAULT_FLOWS; f++) {
        n = mk(pkt, "10.9.9.4", "192.0.2.112", ICMP_TYPE_TIME_EXCEEDED, 0,
               j->flows[f].src_port, dublin_ip_id(j->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    CHECK(djob(st, "PF") != NULL && j->cur_hop == 2, "partial: the job goes on while some flows are unfinished");
    CHECK(sent_at_ttl(2) == DUBLIN_DEFAULT_FLOWS - 1, "partial: the finished flow is not probed again");
    dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
    CHECK(hop_frames("PF", 2) == DUBLIN_DEFAULT_FLOWS - 1, "partial: hop 2 has a frame for each of the five live flows");
    dublin_shutdown(&ctx);
}

static void test_max_hops_ends_job(void)
{
    printf("test_max_hops_ends_job:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("MH", "192.0.2.113");
    r.max_hops = 2;
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "MH");
    dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
    j = djob(st, "MH");
    CHECK(j != NULL && j->cur_hop == 2, "max_hops: hop 2 is the last hop probed");
    dublin_tick(&ctx, j->hop_sent_usec + 900000ULL);
    CHECK(djob(st, "MH") == NULL, "max_hops: the job ends after hop 2");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"max_hops\"") == 1, "max_hops: reason max_hops");
    CHECK(g_sent_n == 2 * DUBLIN_DEFAULT_FLOWS, "max_hops: no probes beyond hop 2");
    dublin_shutdown(&ctx);
}

static void test_rtt_stamped_after_send(void)
{
    printf("test_rtt_stamped_after_send:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("RT", "192.0.2.114");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "RT");
    int ok = 1;
    for (int f = 0; f < j->flow_count; f++)
        if (j->flows[f].sent_usec == 0 || j->flows[f].sent_usec > j->hop_sent_usec) ok = 0;
    CHECK(ok, "rtt: every flow's send time is set and not after the window start");
    dublin_shutdown(&ctx);
}

/* Reached flows stop being probed; completion is also published on
 * traceroute.complete; admin-prohibited ends a flow (H12). */
static void test_completion_and_unreach(void)
{
    printf("test_completion_and_unreach:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("C", "192.0.2.82");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "C");
    uint8_t pkt[64];

    /* Hop 1: flow 0 gets port-unreachable from the destination; flows 1..5
     * get admin-prohibited from a firewall. */
    uint32_t n = mk(pkt, "192.0.2.82", "192.0.2.82", ICMP_TYPE_DEST_UNREACHABLE, 3,
                    j->flows[0].src_port, dublin_ip_id(j->job_index, 1));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    int sent_before = g_sent_n;
    for (int f = 1; f < DUBLIN_DEFAULT_FLOWS; f++) {
        n = mk(pkt, "10.5.5.5", "192.0.2.82", ICMP_TYPE_DEST_UNREACHABLE, 13,
               j->flows[f].src_port, dublin_ip_id(j->job_index, 1));
        dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    }
    CHECK(djob(st, "C") == NULL, "dublin: job ends when every flow is finished");
    CHECK(g_sent_n == sent_before, "dublin: no probes sent at hop 2 once every flow is finished");
    CHECK(count_pub("traceroute.hop", "\"job_id\":\"C\"") == DUBLIN_DEFAULT_FLOWS, "dublin: one hop-1 frame per flow");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"reached\"") == 1, "dublin: reason reached");
    CHECK(count_pub("dublin.complete", NULL) == 1, "dublin: dublin.complete still published");
    CHECK(count_pub("traceroute.complete", "\"job_id\":\"C\"") == 1, "dublin: traceroute.complete published");
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "dublin: reached (flow 0)");
    CHECK(count_pub("traceroute.complete", "\"hop_count\":1") == 1, "dublin: hop_count");
    dublin_shutdown(&ctx);
}


/* A job the module claims but cannot start must still end on
 * traceroute.complete (reason=error), or the client waits forever. */
static void test_failed_start_completes_dublin(void)
{
    printf("test_failed_start_completes_dublin:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    for (int i = 0; i < DUBLIN_MAX_JOBS; i++) {
        char id[16]; snprintf(id, sizeof(id), "F%d", i);
        struct ps_job f = dreq(id, "192.0.2.62");
        dublin_on_job(&ctx, &f);
    }
    struct ps_job over = dreq("OVER", "192.0.2.62");
    CHECK(dublin_on_job(&ctx, &over) == -1, "dublin fail: no free slot returns -1");
    CHECK(count_pub("traceroute.complete", "\"job_id\":\"OVER\"") == 1, "dublin fail: complete published");
    CHECK(count_pub("traceroute.complete", "\"reason\":\"error\",\"error\":\"no_job_slots\"") == 1,
          "dublin fail: reason=error, error=no_job_slots");
    CHECK(count_pub("dublin.complete", "\"job_id\":\"OVER\"") == 1, "dublin fail: dublin.complete published too");
    dublin_shutdown(&ctx);
}


static int fail_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return -1; }

static void test_failed_start_causes_dublin(void)
{
    printf("test_failed_start_causes_dublin:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    char longname[96]; memset(longname, 'a', 70); strcpy(longname + 70, ".example");
    struct ps_job d = dreq("DNS", longname);
    CHECK(dublin_on_job(&ctx, &d) == -1, "dublin dns: returns -1");
    CHECK(count_pub("traceroute.complete", "\"error\":\"dns_failed\"") == 1, "dublin dns: error=dns_failed");
    CHECK(count_pub("dublin.complete", "\"error\":\"dns_failed\"") == 1, "dublin dns: dublin.complete too");
    dublin_shutdown(&ctx);

    fake_ctx_init(&ctx); ctx.create_raw_socket = fail_create_raw;
    dublin_init(&ctx);
    struct ps_job s = dreq("SOCK", "192.0.2.72");
    CHECK(dublin_on_job(&ctx, &s) == -1, "dublin sock: returns -1");
    CHECK(count_pub("traceroute.complete", "\"error\":\"no_socket\"") == 1, "dublin sock: error=no_socket");
    dublin_shutdown(&ctx);
}

int main(void)
{
    printf("=== test_dublin_traceroute ===\n");
    test_failed_start_causes_dublin();
    test_failed_start_completes_dublin();
    test_flow_constant_across_ttls();
    test_concurrent_demux();
    test_translated_ip_id();
    test_parallel_send();
    test_hop_closes_when_all_answered();
    test_one_window_for_silent_flows();
    test_dead_gap_costs_one_window_per_hop();
    test_late_untagged_reply_rejected();
    test_duplicate_reply_ignored();
    test_partial_flows_continue();
    test_max_hops_ends_job();
    test_rtt_stamped_after_send();
    test_zero_padded_quote();
    test_completion_and_unreach();
    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    if (tests_passed != tests_run) { printf("SOME TESTS FAILED\n"); return 1; }
    printf("All tests passed.\n");
    return 0;
}
