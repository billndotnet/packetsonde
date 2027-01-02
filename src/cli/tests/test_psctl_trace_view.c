#include "../psctl/psctl_trace_view.h"

#include "ps_test_assert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int run, passed;
#define CHECK(c, m) do { run++; if (c) passed++; else printf("  FAIL: %s (line %d)\n", m, __LINE__); } while (0)

static char g_out[16384];
static FILE *g_f;
static struct psctl_trace_view v;

static void begin(enum psctl_fmt fmt, int wait)
{
    if (g_f) fclose(g_f);
    g_f = tmpfile();
    psctl_tv_init(&v, "psctl-77", fmt, wait, g_f);
}
static const char *out(void)
{
    fflush(g_f);
    rewind(g_f);
    size_t n = fread(g_out, 1, sizeof(g_out) - 1, g_f);
    g_out[n] = '\0';
    fseek(g_f, 0, SEEK_END);
    return g_out;
}
static int count(const char *hay, const char *needle)
{
    int n = 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle)) n++;
    return n;
}
#define J "\"job_id\":\"psctl-77\",\"destination\":\"example.net\",\"dest_ip\":\"192.0.2.50\","
static int hop(const char *rest)
{
    char b[1024];
    snprintf(b, sizeof(b), "{" J "%s}", rest);
    return psctl_tv_feed(&v, "traceroute.hop", b);
}
static int complete(void)
{ return psctl_tv_feed(&v, "traceroute.complete", "{" J "\"reached_destination\":true,\"hop_count\":3}"); }
static int analysis(const char *segs)
{
    char b[1024];
    snprintf(b, sizeof(b), "{" J "\"pings\":[],\"mpls_segments\":[%s]}", segs);
    return psctl_tv_feed(&v, "traceroute.analysis", b);
}
#define SILENT(n) "\"hop_number\":" #n ",\"address\":\"\",\"hostname\":\"\",\"rtts\":[],\"is_filtered\":true"

int main(void)
{
    const char *o;

    /* test_text_hop_fields */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"r1.example.net\",\"rtts\":[1.2],\"is_filtered\":false");
    hop("\"hop_number\":2,\"address\":\"192.0.2.2\",\"hostname\":\"r2.example.net\",\"rtts\":[5.25],\"is_filtered\":false");
    hop("\"hop_number\":3,\"address\":\"192.0.2.9\",\"hostname\":\"r3.example.net\",\"rtts\":[11.8,12.0],\"is_filtered\":false,\"reply_kind\":\"time_exceeded\"");
    complete();
    o = out();
    CHECK(strstr(o, "   3  r3.example.net") && strstr(o, "192.0.2.9") && strstr(o, "11.80 ms"), "text: hop number, hostname, address, rtt");
    CHECK(strstr(o, "?") == NULL, "text: no placeholder question marks");
    CHECK(strstr(o, "Trace complete (3 hops)") != NULL, "text: complete line counts distinct TTLs");
    CHECK(psctl_tv_hop_count(&v) == 3, "hop count 3");

    /* test_silent_hop */
    begin(PSCTL_FMT_TEXT, 1);
    hop(SILENT(1));
    o = out();
    char want[256];
    snprintf(want, sizeof(want), " %3d  %-40s %-40s %s\n", 1, "*", "*", "*");
    CHECK(strcmp(o, want) == 0, "silent hop: stars for host, address and rtt");

    /* test_correction_replaces + test_no_analysis pieces */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":3,\"address\":\"192.0.2.3\",\"hostname\":\"192.0.2.3\",\"rtts\":[3.0],\"is_filtered\":false");
    CHECK(out()[0] == '\0', "out of order: hop 3 waits for the lower TTLs");
    hop("\"hop_number\":2,\"address\":\"192.0.2.2\",\"hostname\":\"192.0.2.2\",\"rtts\":[2.0],\"is_filtered\":false");
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    o = out();
    const char *p1 = strstr(o, "192.0.2.1 "), *p2 = strstr(o, "192.0.2.2 "), *p3 = strstr(o, "192.0.2.3 ");
    CHECK(p1 && p2 && p3 && p1 < p2 && p2 < p3, "out of order: printed 1, 2, 3");
    hop(SILENT(4));
    CHECK(complete() == 0, "wait_analysis on: complete does not finish");
    CHECK(psctl_tv_complete_seen(&v) == 1, "complete seen");
    hop("\"hop_number\":4,\"address\":\"192.0.2.4\",\"hostname\":\"late.example.net\",\"rtts\":[44.0],\"is_filtered\":false,\"correction\":true");
    CHECK(psctl_tv_hop_count(&v) == 4, "correction: TTL 4 counted once");
    psctl_tv_finish(&v);
    o = out();
    CHECK(count(o, "Path with analysis:") == 1, "correction: the path is printed again");
    const char *hdr = strstr(o, "Path with analysis:");
    CHECK(hdr && count(hdr, "late.example.net") == 1 && count(hdr, "   1  192.0.2.1 ") == 1, "correction: reprint has the answered hop 4 and hop 1, once each");
    CHECK(strstr(o, "Trace complete (4 hops)") != NULL, "correction: complete line said 4 hops");

    /* test_mpls_tag, test_nat_tag_once, tos */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false,"
        "\"quote\":{\"ttl\":1,\"bytes\":28,\"tos_changed\":false,\"dst_changed\":false},"
        "\"mpls\":[{\"label\":24015,\"tc\":0,\"s\":false,\"ttl\":1},{\"label\":16,\"tc\":0,\"s\":true,\"ttl\":2}]");
    o = out();
    CHECK(strstr(o, "1.00 ms [MPLS 24015 ttl=1] [MPLS 16 ttl=2]\n") != NULL, "mpls: one tag per label at the end of the line");
    for (int t = 2; t <= 4; t++) {
        char b[512];
        snprintf(b, sizeof(b), "\"hop_number\":%d,\"address\":\"192.0.2.%d\",\"hostname\":\"192.0.2.%d\",\"rtts\":[1.0],\"is_filtered\":false,"
                 "\"quote\":{\"ttl\":1,\"bytes\":28,\"tos_changed\":%s,\"dst_changed\":false,\"src_changed\":true}", t, t, t, t >= 3 ? "true" : "false");
        hop(b);
    }
    o = out();
    CHECK(count(o, " [NAT]") == 1 && strstr(o, "192.0.2.2 ") && strstr(strstr(o, "192.0.2.2 "), " [NAT]\n") < strstr(o, "192.0.2.3 "), "nat: tag once, on hop 2");
    CHECK(count(o, " [TOS rewritten]") == 1 && strstr(strstr(o, "192.0.2.3 "), "[TOS rewritten]") < strstr(o, "192.0.2.4 "), "tos: tag once, on hop 3");

    /* test_segment_line */
    begin(PSCTL_FMT_TEXT, 1);
    for (int t = 1; t <= 7; t++) {
        char b[256];
        snprintf(b, sizeof(b), "\"hop_number\":%d,\"address\":\"192.0.2.%d\",\"hostname\":\"192.0.2.%d\",\"rtts\":[1.0],\"is_filtered\":false", t, t, t);
        hop(b);
    }
    complete();
    CHECK(analysis("{\"kind\":\"invisible\",\"from_ttl\":6,\"to_ttl\":7,\"hidden_hops\":4,\"hidden_exact\":false,\"confidence\":\"medium\",\"evidence\":[\"return_len_gap\"]},"
                   "{\"kind\":\"explicit\",\"from_ttl\":2,\"to_ttl\":3,\"hidden_hops\":0,\"hidden_exact\":true,\"confidence\":\"high\",\"evidence\":[\"labels\"]}") == 1,
          "analysis finishes the trace");
    psctl_tv_finish(&v);
    o = out();
    hdr = strstr(o, "Path with analysis:");
    const char *seg = hdr ? strstr(hdr, "      ~4 hidden hops (MPLS tunnel, invisible, medium confidence)\n") : NULL;
    CHECK(seg != NULL, "segment: hidden-hop line");
    CHECK(seg && strstr(hdr, "192.0.2.6 ") < seg && seg < strstr(hdr, "192.0.2.7 "), "segment: between hop 6 and hop 7");
    CHECK(count(o, "hidden hop") == 1, "segment: nothing for a segment with no hidden hops");

    /* test_segment_exact_single */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    complete();
    analysis("{\"kind\":\"opaque\",\"from_ttl\":1,\"to_ttl\":2,\"hidden_hops\":1,\"hidden_exact\":true,\"confidence\":\"high\",\"evidence\":[]}");
    psctl_tv_finish(&v);
    CHECK(strstr(out(), "      1 hidden hop (MPLS tunnel, opaque, high confidence)\n") != NULL, "segment: exact, singular");

    /* test_low_confidence_segment_not_shown */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    complete();
    analysis("{\"kind\":\"invisible\",\"from_ttl\":1,\"to_ttl\":2,\"hidden_hops\":3,\"hidden_exact\":false,\"confidence\":\"low\",\"evidence\":[\"return_len_jump\"]}");
    psctl_tv_finish(&v);
    CHECK(count(out(), "hidden hop") == 0, "segment: a low-confidence guess gets no hidden-hop line");

    /* test_no_analysis */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    CHECK(complete() == 0, "no analysis: complete returns 0");
    psctl_tv_finish(&v);
    o = out();
    CHECK(count(o, "   1  192.0.2.1 ") == 1 && strstr(o, "Path with analysis:") == NULL, "no analysis: path printed once, no header");
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    complete(); analysis(""); psctl_tv_finish(&v);
    CHECK(strstr(out(), "Path with analysis:") == NULL, "empty analysis: no second path");

    /* test_wait_analysis_off */
    begin(PSCTL_FMT_TEXT, 0);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"192.0.2.1\",\"rtts\":[1.0],\"is_filtered\":false");
    CHECK(complete() == 1, "wait_analysis off: complete finishes");

    /* test_other_job_ignored */
    begin(PSCTL_FMT_TEXT, 1);
    CHECK(psctl_tv_feed(&v, "traceroute.hop", "{\"job_id\":\"psctl-770\",\"destination\":\"psctl-77\",\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"h\",\"rtts\":[1.0]}") == 0 &&
          psctl_tv_hop_count(&v) == 0 && out()[0] == '\0', "another job's frame is ignored, even if it mentions our id");
    CHECK(psctl_tv_feed(&v, "traceroute.complete", "{\"job_id\":\"other\",\"note\":\"psctl-77\"}") == 0 && !psctl_tv_complete_seen(&v), "another job's complete is ignored");

    /* test_json_passthrough */
    begin(PSCTL_FMT_JSON, 1);
    const char *f1 = "{" J "\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"h\",\"rtts\":[1.0]}";
    const char *f2 = "{" J "\"reached_destination\":true,\"hop_count\":1}";
    const char *f3 = "{" J "\"pings\":[],\"mpls_segments\":[]}";
    psctl_tv_feed(&v, "traceroute.hop", f1);
    psctl_tv_feed(&v, "traceroute.complete", f2);
    CHECK(psctl_tv_feed(&v, "traceroute.analysis", f3) == 1, "json: analysis finishes");
    psctl_tv_finish(&v);
    snprintf(want, sizeof(want), "%s\n", f1);
    char all[2048];
    snprintf(all, sizeof(all), "%s\n%s\n%s\n", f1, f2, f3);
    CHECK(strcmp(out(), all) == 0, "json: three frames, verbatim, nothing else");

    /* test_quiet */
    begin(PSCTL_FMT_QUIET, 1);
    hop("\"hop_number\":1,\"address\":\"192.0.2.1\",\"hostname\":\"h\",\"rtts\":[1.5],\"is_filtered\":false");
    hop(SILENT(2));
    complete();
    hop("\"hop_number\":2,\"address\":\"192.0.2.2\",\"hostname\":\"h2\",\"rtts\":[7.25],\"is_filtered\":false,\"correction\":true");
    CHECK(out()[0] == '\0', "quiet: nothing until finish");
    psctl_tv_finish(&v);
    CHECK(strcmp(out(), "1\t192.0.2.1\t1.50\n2\t192.0.2.2\t7.25\n") == 0, "quiet: one line per TTL, final values");
    begin(PSCTL_FMT_QUIET, 1);
    hop(SILENT(1)); complete(); psctl_tv_finish(&v);
    CHECK(strcmp(out(), "1\t*\t*\n") == 0, "quiet: stars for a silent hop");

    /* test_bad_payload */
    begin(PSCTL_FMT_TEXT, 1);
    psctl_tv_feed(&v, "traceroute.hop", "{" J "\"hop_number\":0,\"address\":\"192.0.2.1\"}");
    psctl_tv_feed(&v, "traceroute.hop", "{" J "\"hop_number\":999,\"address\":\"192.0.2.1\"}");
    psctl_tv_feed(&v, "traceroute.hop", "{" J "\"address\":\"192.0.2.1\"}");
    psctl_tv_feed(&v, "traceroute.hop", "{" J "\"hop_number\":2,\"addre");
    psctl_tv_feed(&v, "traceroute.hop", "");
    psctl_tv_feed(&v, "traceroute.hop", NULL);
    psctl_tv_feed(&v, "other.channel", "{" J "\"hop_number\":1}");
    psctl_tv_feed(&v, "traceroute.analysis", "{" J "\"mpls_segments\":[{\"kind\":\"invisible\",\"from_ttl\":-3,\"hidden_hops\":99999");
    CHECK(psctl_tv_hop_count(&v) == 0 && out()[0] == '\0', "bad payloads are ignored");
    psctl_tv_finish(&v);

    /* timeout before complete: what arrived is still shown */
    begin(PSCTL_FMT_TEXT, 1);
    hop("\"hop_number\":2,\"address\":\"192.0.2.2\",\"hostname\":\"192.0.2.2\",\"rtts\":[2.0],\"is_filtered\":false");
    psctl_tv_finish(&v);
    CHECK(strstr(out(), "192.0.2.2 ") != NULL, "timeout: a hop still waiting for lower TTLs is printed at finish");

    fclose(g_f);
    printf("%d/%d checks passed\n", passed, run);
    return passed == run ? 0 : 1;
}
