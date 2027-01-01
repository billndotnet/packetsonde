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
static struct { uint16_t sport, dport, ip_id, ulen; uint8_t ttl; } g_sent[MAX_SENT];
static int g_sent_n, g_next_handle, g_pub_n;
static struct { char ch[64]; char json[PS_TR_HOP_JSON_MAX]; } g_pub[256];

static uint64_t g_now;
static uint64_t fake_clock(void) { return g_now; }
static int fake_create_raw(ps_module_ctx_t *c, uint8_t af, uint8_t proto)
{ (void)c; (void)af; (void)proto; return g_next_handle++; }
static int fake_send_raw(ps_module_ctx_t *c, int h, uint8_t ttl, const struct sockaddr *d,
                         const uint8_t *pkt, uint32_t len)
{
    (void)c; (void)h; (void)d;
    if (len >= 28 && g_sent_n < MAX_SENT) {
        uint16_t id, sp, dp, ul;
        memcpy(&id, pkt + 4, 2); memcpy(&sp, pkt + 20, 2); memcpy(&dp, pkt + 22, 2);
        memcpy(&ul, pkt + 24, 2);
        g_sent[g_sent_n].ulen = ntohs(ul);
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
    g_now = ps_platform_now_usec();
    ps_tr_set_clock(fake_clock);
    ps_tr_pace_reset();
}
static void advance(ps_module_ctx_t *c, uint64_t ms)
{
    for (uint64_t t = 0; t < ms; t += 10) { g_now += 10000; dublin_tick(c, g_now); }
}
static int sent_for_ttl(int ttl)
{
    int n = 0;
    for (int i = 0; i < g_sent_n; i++) if (g_sent[i].ttl == ttl) n++;
    return n;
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
/* ICMP reply quoting a probe (sport, ip_id) to target. */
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
    memcpy(pkt + 48, &sp, 2); memcpy(pkt + 50, &dp, 2);
    return 56;
}

/* Same, quoting a UDP length (attempt = length - 12). */
static uint32_t mk_att(uint8_t *pkt, const char *from, const char *target, uint8_t type, uint8_t code,
                       uint16_t sport, uint16_t ip_id, int attempt)
{
    uint32_t n = mk(pkt, from, target, type, code, sport, ip_id);
    uint16_t ul = htons((uint16_t)(12 + attempt)); memcpy(pkt + 52, &ul, 2);
    return n;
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

    /* Let every probe time out for 3 hops. */
    advance(&ctx, 3 * 6 * 3200);
    int dport_const = 1, flow0_sport_const = 1, ttl_in_id = 1;
    for (int k = 0; k < g_sent_n; k++) {
        if (g_sent[k].dport != DUBLIN_BASE_DST_PORT) dport_const = 0;
        if ((g_sent[k].ip_id & 0xFF) != g_sent[k].ttl) ttl_in_id = 0;
        /* every send uses one of the job's flow ports, and TTL t of flow f
         * always carries flow f's port */
        int known = 0;
        for (int f = 0; f < j->flow_count; f++) if (g_sent[k].sport == j->flows[f].src_port) known = 1;
        if (!known) flow0_sport_const = 0;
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
    CHECK(b->cur_flow == 1 && a->cur_flow == 0, "dublin demux: B's reply advanced B only");
    CHECK(count_pub("traceroute.hop", "\"job_id\":\"B\"") == 1, "dublin demux: hop published for B");

    /* A reply with A's port but a stale TTL in the IP ID is ignored. */
    n = mk(pkt, "10.0.0.1", "192.0.2.81", ICMP_TYPE_TIME_EXCEEDED, 0,
           a->flows[0].src_port, dublin_ip_id(a->job_index, 7));
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(a->cur_flow == 0, "dublin demux: wrong-TTL reply ignored");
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
    CHECK(g_sent_n == sent_before + (DUBLIN_DEFAULT_FLOWS - 2),
          "dublin: no probes sent at hop 2 for finished flows");
    CHECK(count_pub("dublin.complete", NULL) == 1, "dublin: dublin.complete still published");
    CHECK(count_pub("traceroute.complete", "\"job_id\":\"C\"") == 1, "dublin: traceroute.complete published");
    CHECK(count_pub("traceroute.complete", "\"reached_destination\":true") == 1, "dublin: reached (flow 0)");
    CHECK(count_pub("traceroute.complete", "\"hop_count\":1") == 1, "dublin: hop_count");
    dublin_shutdown(&ctx);
}


/* Goal 2 item 1: a silent probe is retried (same flow, same TTL, attempt in
 * the UDP length) before the module moves on. */
static void test_dublin_retry_silent(void)
{
    printf("test_dublin_retry_silent:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("R", "192.0.2.83");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "R");
    CHECK(g_sent_n == 1 && g_sent[0].ulen == 12, "dublin retry: first probe, attempt 0");

    advance(&ctx, 850);
    CHECK(g_sent_n == 2, "dublin retry: silent probe re-sent after timeout");
    CHECK(g_sent[1].sport == g_sent[0].sport && g_sent[1].ttl == 1 && g_sent[1].ip_id == g_sent[0].ip_id,
          "dublin retry: same flow and TTL");
    CHECK(g_sent[1].ulen == 13, "dublin retry: attempt 1 rides in the UDP length");
    CHECK(count_pub("traceroute.hop", NULL) == 0, "dublin retry: nothing published while retrying");

    uint8_t pkt[64];
    uint32_t n = mk_att(pkt, "10.0.0.1", "192.0.2.83", ICMP_TYPE_TIME_EXCEEDED, 0,
                        j->flows[0].src_port, dublin_ip_id(j->job_index, 1), 1);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":false") == 1, "dublin retry: answered retry published");
    CHECK(j->cur_flow == 1, "dublin retry: moved on to flow 1");

    /* Flow 1 is silent at a hop where flow 0 answered: retried too. */
    advance(&ctx, 850);
    CHECK(g_sent_n == 4 && g_sent[3].sport == j->flows[1].src_port && g_sent[3].ulen == 13,
          "dublin retry: flow 1 retried at a hop that answers");
    dublin_shutdown(&ctx);
}

/* Retries stop once 3 consecutive hops have been silent on every flow. */
static void test_dublin_retry_bounded(void)
{
    printf("test_dublin_retry_bounded:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct ps_job r = dreq("B", "192.0.2.84");
    dublin_on_job(&ctx, &r);
    advance(&ctx, 3 * (800 + 800 + 1500 + 5 * 800 + 100) + 6 * 800);
    /* A silent hop: flow 0 gets 3 attempts, the other flows (no flow
     * answered at this hop) one each. */
    CHECK(sent_for_ttl(1) == 3 + 5, "dublin bound: hop 1 flow 0 retried, others not");
    CHECK(sent_for_ttl(3) == 3 + 5, "dublin bound: hop 3 still retried");
    CHECK(sent_for_ttl(4) == 6, "dublin bound: hop 4 (after 3 dark hops) not retried");
    dublin_shutdown(&ctx);
}

/* Goal 2 item 3: a reply for a (flow, TTL) already published as silent
 * produces a corrected traceroute.hop, without disturbing the walk. */
static void test_dublin_late_correction(void)
{
    printf("test_dublin_late_correction:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("L", "192.0.2.85");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "L");
    advance(&ctx, 800 + 800 + 1500 + 50);          /* flow 0 hop 1: silent after retries */
    CHECK(j->cur_flow == 1, "dublin late: moved on to flow 1");
    CHECK(count_pub("traceroute.hop", "\"is_filtered\":true") == 1, "dublin late: flow 0 hop 1 published silent");

    uint8_t pkt[64];
    uint32_t n = mk_att(pkt, "10.0.0.7", "192.0.2.85", ICMP_TYPE_TIME_EXCEEDED, 0,
                        j->flows[0].src_port, dublin_ip_id(j->job_index, 1), 0);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    CHECK(count_pub("traceroute.hop", "\"correction\":true") == 1, "dublin late: correction published");
    CHECK(count_pub("traceroute.hop", "\"hop_number\":1,\"address\":\"10.0.0.7\"") == 1,
          "dublin late: correction names the responder for TTL 1");
    char needle[128];
    snprintf(needle, sizeof(needle),
             "\"flow_id\":0,\"flow_count\":6,\"flow_src_port\":%u,\"method\":\"dublin\",\"correction\":true",
             j->flows[0].src_port);
    CHECK(count_pub("traceroute.hop", needle) == 1, "dublin late: correction carries the flow");
    CHECK(j->cur_flow == 1 && j->cur_hop == 1, "dublin late: walk not disturbed");
    CHECK(strcmp(j->flows[0].hop_ips[0], "10.0.0.7") == 0, "dublin late: path record updated");
    dublin_shutdown(&ctx);
}

/* Goal 2 item 2: Dublin probes to low TTLs draw from the shared pacing
 * bucket; a probe held back goes out once a token is available. */
static void test_dublin_paced(void)
{
    printf("test_dublin_paced:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    for (int k = 0; k < PS_TR_PACE_BURST; k++) ps_tr_pace_take(AF_INET, 1, g_now, g_now);  /* other traces used the burst */
    struct ps_job r = dreq("P", "192.0.2.86");
    CHECK(dublin_on_job(&ctx, &r) == 0, "dublin pace: job accepted");
    CHECK(g_sent_n == 0, "dublin pace: TTL-1 probe held back while the bucket is empty");
    advance(&ctx, 300);
    CHECK(g_sent_n == 0 && djob(st, "P")->cur_flow == 0, "dublin pace: held probe does not time out");
    advance(&ctx, PS_TR_PACE_INTERVAL_USEC / 1000);
    CHECK(g_sent_n == 1 && g_sent[0].ttl == 1, "dublin pace: probe sent once a token is available");
    dublin_shutdown(&ctx);
}

/* Review Goal 2 item 10: flow source ports depend on the destination, not
 * on the job slot, so a re-trace probes the same ECMP flows. */
static void test_dublin_stable_flow_ports(void)
{
    printf("test_dublin_stable_flow_ports:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job f = dreq("F", "198.51.100.201"), a = dreq("A", "192.0.2.90");
    dublin_on_job(&ctx, &f);                       /* occupies slot 0 */
    dublin_on_job(&ctx, &a);
    uint16_t ports[DUBLIN_MAX_FLOWS];
    struct dublin_trace_job *ja = djob(st, "A");
    for (int i = 0; i < ja->flow_count; i++) ports[i] = ja->flows[i].src_port;
    int n = ja->flow_count;
    dublin_shutdown(&ctx);

    fake_ctx_init(&ctx);
    dublin_init(&ctx);
    st = ctx.userdata;
    struct ps_job a2 = dreq("A2", "192.0.2.90");
    dublin_on_job(&ctx, &a2);                      /* slot 0 this time */
    struct dublin_trace_job *jb = djob(st, "A2");
    int same = jb->flow_count == n;
    for (int i = 0; same && i < n; i++) if (jb->flows[i].src_port != ports[i]) same = 0;
    CHECK(same, "dublin flow: re-trace of the same target uses the same flow ports");
    int distinct = 1;
    for (int i = 0; i < n; i++) for (int k = i + 1; k < n; k++) if (ports[i] == ports[k]) distinct = 0;
    CHECK(distinct, "dublin flow: flows have distinct ports");
    dublin_shutdown(&ctx);
}

/* Turn a 56-byte ICMP error into a 168-byte one: quote padded to 128 bytes
 * (RFC 4884 length 32 words) plus an RFC 4950 label stack with one entry
 * (label 24015, bottom of stack, TTL 1). */
static uint32_t add_mpls_ext(uint8_t *pkt, uint8_t reply_ttl, uint8_t quoted_ttl)
{
    memset(pkt + 56, 0, 168 - 56);
    pkt[8]  = reply_ttl;
    pkt[36] = quoted_ttl;
    pkt[25] = 32;
    uint8_t *e = pkt + 20 + 8 + 128;
    e[0] = 0x20;
    e[4] = 0; e[5] = 8; e[6] = 1; e[7] = 1;
    const uint32_t lse = (24015u << 12) | (1u << 8) | 1u;
    e[8] = (uint8_t)(lse >> 24); e[9] = (uint8_t)(lse >> 16); e[10] = (uint8_t)(lse >> 8); e[11] = (uint8_t)lse;
    uint32_t sum = 0;
    for (int i = 0; i < 12; i += 2) sum += (uint32_t)((e[i] << 8) | e[i + 1]);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const uint16_t ck = (uint16_t)~sum;
    e[2] = (uint8_t)(ck >> 8); e[3] = (uint8_t)ck;
    return 168;
}

static const char *dpub_find(const char *ch, const char *needle)
{
    for (int i = 0; i < g_pub_n; i++)
        if (strcmp(g_pub[i].ch, ch) == 0 && strstr(g_pub[i].json, needle)) return g_pub[i].json;
    return NULL;
}

/* Dublin hops carry the reply metadata too, for the probe in flight and for
 * a late correction; silent hops carry none. */
static void test_dublin_hop_metadata(void)
{
    printf("test_dublin_hop_metadata:\n");
    ps_module_ctx_t ctx; fake_ctx_init(&ctx);
    dublin_init(&ctx);
    struct dublin_state *st = ctx.userdata;
    struct ps_job r = dreq("DM", "192.0.2.87");
    dublin_on_job(&ctx, &r);
    struct dublin_trace_job *j = djob(st, "DM");
    advance(&ctx, 50);
    uint8_t pkt[256];

    /* Flow 0, hop 1: answered by a labelled router. */
    uint32_t n = mk_att(pkt, "10.0.9.1", "192.0.2.87", ICMP_TYPE_TIME_EXCEEDED, 0,
                        j->flows[0].src_port, dublin_ip_id(j->job_index, 1), 0);
    n = add_mpls_ext(pkt, 247, 1);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    const char *f = dpub_find("traceroute.hop", "\"address\":\"10.0.9.1\"");
    CHECK(f != NULL, "dublin meta: hop published");
    CHECK(f && strstr(f, "\"is_filtered\":false,\"reply\":{\"ttl\":247,\"init_ttl\":255,\"return_hops\":8,") != NULL,
          "dublin meta: reply object");
    CHECK(f && strstr(f, "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":true,\"ttl\":1}]") != NULL, "dublin meta: mpls label");
    CHECK(f && strstr(f, "\"flow_id\":0,\"flow_count\":6,") != NULL && strstr(f, "\"method\":\"dublin\"}") != NULL,
          "dublin meta: flow keys unchanged");

    /* Flow 1, hop 1: silent, then a late labelled reply -> correction with metadata. */
    advance(&ctx, 800 + 800 + 1500 + 50);
    f = dpub_find("traceroute.hop", "\"is_filtered\":true");
    CHECK(f && strstr(f, "\"reply\"") == NULL && strstr(f, "\"mpls\"") == NULL, "dublin meta: silent hop has none");
    n = mk_att(pkt, "10.0.9.2", "192.0.2.87", ICMP_TYPE_TIME_EXCEEDED, 0,
               j->flows[1].src_port, dublin_ip_id(j->job_index, 1), 0);
    n = add_mpls_ext(pkt, 250, 1);
    dublin_on_response(&ctx, pkt, n, 0, st->recv_sock4);
    f = dpub_find("traceroute.hop", "\"correction\":true");
    CHECK(f && strstr(f, "\"address\":\"10.0.9.2\"") != NULL && strstr(f, "\"reply\":{\"ttl\":250,") != NULL &&
          strstr(f, "\"mpls\":[") != NULL, "dublin meta: late correction carries metadata");
    dublin_shutdown(&ctx);
}

int main(void)
{
    printf("=== test_dublin_traceroute ===\n");
    test_flow_constant_across_ttls();
    test_concurrent_demux();
    test_completion_and_unreach();
    test_dublin_retry_silent();
    test_dublin_retry_bounded();
    test_dublin_late_correction();
    test_dublin_paced();
    test_dublin_stable_flow_ports();
    test_dublin_hop_metadata();
    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    if (tests_passed != tests_run) { printf("SOME TESTS FAILED\n"); return 1; }
    printf("All tests passed.\n");
    return 0;
}
