/*
 * trace_analysis.c -- hop ping packets, the ping reply matcher, and the
 * traceroute.analysis payload. See trace_analysis.h.
 */

#include "trace_analysis.h"

#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "json.h"
#include "mpls_infer.h"
#include "reply_meta.h"

#define MAX_SEGMENTS 32

int ps_trace_ping_build(int af, uint16_t seq, uint8_t *buf, size_t cap)
{
    if (!buf || cap < PS_TR_PING_LEN) return 0;
    memset(buf, 0, PS_TR_PING_LEN);
    buf[0] = af == AF_INET6 ? 128 : 8;
    buf[4] = (uint8_t)(PS_TR_PING_ICMP_ID >> 8);
    buf[5] = (uint8_t)(PS_TR_PING_ICMP_ID & 0xff);
    buf[6] = (uint8_t)(seq >> 8);
    buf[7] = (uint8_t)(seq & 0xff);
    memcpy(buf + 8, "PSHOPING", 8);
    if (af != AF_INET6) {
        uint32_t sum = 0;
        for (int i = 0; i < PS_TR_PING_LEN; i += 2) sum += (uint32_t)((buf[i] << 8) | buf[i + 1]);
        while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
        const uint16_t c = (uint16_t)~sum;
        buf[2] = (uint8_t)(c >> 8);
        buf[3] = (uint8_t)(c & 0xff);
    }
    return PS_TR_PING_LEN;
}

int ps_trace_ping_on_packet(int af, const uint8_t *pkt, uint32_t len, uint64_t rx_usec)
{
    if (!pkt) return 0;
    char addr[64];
    const uint8_t *icmp;
    int ttl;

    if (af == AF_INET) {
        if (len < 20 || (pkt[0] >> 4) != 4) return 0;
        const uint32_t ihl = (uint32_t)(pkt[0] & 0x0f) * 4;
        if (ihl < 20 || len < ihl + 8 || pkt[9] != 1) return 0;
        icmp = pkt + ihl;
        if (icmp[0] != 0 || icmp[1] != 0) return 0;
        ttl = pkt[8];
        if (!inet_ntop(AF_INET, pkt + 12, addr, sizeof(addr))) return 0;
    } else if (af == AF_INET6) {
        if (len < 40 + 8 || (pkt[0] >> 4) != 6 || pkt[6] != 58) return 0;
        icmp = pkt + 40;
        if (icmp[0] != 129 || icmp[1] != 0) return 0;
        ttl = pkt[7];
        if (!inet_ntop(AF_INET6, pkt + 8, addr, sizeof(addr))) return 0;
    } else {
        return 0;
    }
    if (((icmp[4] << 8) | icmp[5]) != PS_TR_PING_ICMP_ID) return 0;
    (void)ps_tr_ping_reply(af, addr, ttl, rx_usec);
    return 1;
}

int ps_trace_analysis_json(const struct ps_tr *t, const char *job_id,
                           const char *destination, const char *dest_ip,
                           uint64_t now, char *buf, size_t cap)
{
    if (!t || !buf || cap == 0) return -1;
    const int top = t->max_hops < PS_TR_MAX_TTL ? t->max_hops : PS_TR_MAX_TTL;

    struct ps_json j;
    ps_json_init(&j, buf, cap);
    ps_json_object_begin(&j);
    ps_json_key_string(&j, "job_id",      job_id ? job_id : "");
    ps_json_key_string(&j, "destination", destination ? destination : "");
    ps_json_key_string(&j, "dest_ip",     dest_ip ? dest_ip : "");

    /* One entry per responder that was pinged, at the first TTL it answered. */
    ps_json_array_begin(&j, "pings");
    for (int ttl = 1; ttl <= top; ttl++) {
        int cached = 0;
        const struct ps_tr_ping *p = ps_tr_hop_ping(t, ttl, &cached, now);
        if (!p) continue;
        int seen = 0;
        for (int k = 1; k < ttl && !seen; k++)
            if (ps_tr_hop_ping(t, k, NULL, now) == p) seen = 1;
        if (seen) continue;

        ps_json_object_begin(&j);
        ps_json_key_string(&j, "address", p->addr);
        ps_json_array_begin(&j, "hop_numbers");
        for (int k = ttl; k <= top; k++) {
            int c = 0;
            if (ps_tr_hop_ping(t, k, &c, now) != p) continue;
            ps_json_array_int(&j, k);
            if (!c) cached = 0;                 /* this trace sent it, at whichever TTL */
        }
        ps_json_array_end(&j);
        const int replied = p->state == PS_TR_PING_REPLIED;
        ps_json_key_bool(&j, "replied", replied);
        if (replied) {
            ps_json_key_int   (&j, "ttl",         p->reply_ttl);
            ps_json_key_int   (&j, "init_ttl",    p->init_ttl);
            ps_json_key_int   (&j, "return_hops", p->return_hops);
            ps_json_key_double(&j, "rtt_ms",      p->rtt_ms);
        }
        ps_json_key_bool(&j, "cached", cached);
        ps_json_object_end(&j);
    }
    ps_json_array_end(&j);

    /* MPLS segments from the hop facts. */
    static struct ps_mpls_hop hops[PS_TR_MAX_TTL + 1];
    int n = 0;
    for (int ttl = 1; ttl <= top; ttl++) {
        const struct ps_tr_hop *h = &t->hops[ttl];
        struct ps_mpls_hop *m = &hops[n++];
        memset(m, 0, sizeof(*m));
        m->ttl = ttl;
        if (!h->replied || h->kind != PS_TR_KIND_TIME_EXCEEDED) continue;
        m->answered = 1;
        if (h->meta.have & PS_RM_OUTER) {
            m->have_te = 1; m->te_init = h->meta.init_ttl; m->te_return = h->meta.return_hops;
        }
        if (h->meta.have & PS_RM_QUOTE) { m->have_qttl = 1; m->q_ttl = h->meta.q_ttl; }
        if ((h->meta.have & PS_RM_MPLS) && h->meta.n_labels > 0) {
            m->n_labels = h->meta.n_labels;
            m->lse_ttl  = h->meta.labels[0].ttl;
        }
        const struct ps_tr_ping *p = ps_tr_hop_ping(t, ttl, NULL, now);
        if (p && p->state == PS_TR_PING_REPLIED) {
            m->have_echo = 1; m->echo_init = p->init_ttl; m->echo_return = p->return_hops;
        }
    }
    struct ps_mpls_segment segs[MAX_SEGMENTS];
    const int ns = ps_mpls_infer(hops, n, segs, MAX_SEGMENTS);

    ps_json_array_begin(&j, "mpls_segments");
    for (int i = 0; i < ns; i++) {
        const char *names[8];
        const int nn = ps_mpls_evidence_names(segs[i].evidence, names, 8);
        ps_json_object_begin(&j);
        ps_json_key_string(&j, "kind",         ps_mpls_kind_str(segs[i].kind));
        ps_json_key_int   (&j, "from_ttl",     segs[i].from_ttl);
        ps_json_key_int   (&j, "to_ttl",       segs[i].to_ttl);
        ps_json_key_int   (&j, "hidden_hops",  segs[i].hidden_hops);
        ps_json_key_bool  (&j, "hidden_exact", segs[i].hidden_exact);
        ps_json_key_string(&j, "confidence",   ps_mpls_conf_str(segs[i].confidence));
        ps_json_array_begin(&j, "evidence");
        for (int k = 0; k < nn; k++) ps_json_array_string(&j, names[k]);
        ps_json_array_end(&j);
        ps_json_object_end(&j);
    }
    ps_json_array_end(&j);
    ps_json_object_end(&j);
    return ps_json_finish(&j);
}

uint64_t ps_trace_ping_send(ps_module_ctx_t *ctx, int sock, int af, const char *addr)
{
    if (!ctx || sock < 0 || !addr) return 0;
    static uint16_t seq;
    uint8_t pkt[PS_TR_PING_LEN];
    const int n = ps_trace_ping_build(af, ++seq, pkt, sizeof(pkt));
    if (n <= 0) return 0;

    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    if (af == AF_INET) {
        struct sockaddr_in *sa = (struct sockaddr_in *)&ss;
        sa->sin_family = AF_INET;
        if (inet_pton(AF_INET, addr, &sa->sin_addr) != 1) return 0;
    } else if (af == AF_INET6) {
        struct sockaddr_in6 *sa = (struct sockaddr_in6 *)&ss;
        sa->sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, addr, &sa->sin6_addr) != 1) return 0;
    } else {
        return 0;
    }
    uint64_t sent = 0;
    ps_ctx_send_raw_ts(ctx, sock, 64, (const struct sockaddr *)&ss, pkt, (uint32_t)n, &sent);
    return sent;
}

void ps_trace_analysis_publish(ps_module_ctx_t *ctx, const struct ps_tr *t, const char *job_id,
                               const char *destination, const char *dest_ip)
{
    static char buf[PS_TR_ANALYSIS_JSON_MAX];
    const int n = ps_trace_analysis_json(t, job_id, destination, dest_ip, ps_tr_now(), buf, sizeof(buf));
    if (n > 0 && ctx && ctx->publish) ctx->publish(ctx, "traceroute.analysis", buf, (uint32_t)n);
}

int ps_trace_request_hop_ping(const char *payload)
{
    if (!payload) return 1;
    const char *p = strstr(payload, "\"hop_ping\"");
    if (!p) return 1;
    p += strlen("\"hop_ping\"");
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return 1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    return !(strncmp(p, "false", 5) == 0 || *p == '0');
}
