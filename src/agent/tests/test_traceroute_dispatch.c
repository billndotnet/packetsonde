/*
 * test_traceroute_dispatch.c -- the pieces main.c uses to answer a
 * traceroute.request that no module will run: method -> module table and the
 * failure completion payload.
 */
#include <stdio.h>
#include <string.h>
#include "../src/modules/traceroute_fail.h"
#include "../../cli/psctl/psctl_trace.h"

static int tests_run, tests_passed;
#define CHECK(cond, msg) do { tests_run++; \
    if (cond) { tests_passed++; printf("  PASS: %s\n", msg); } \
    else printf("  FAIL: %s  (line %d)\n", msg, __LINE__); } while (0)

static int is(const char *method, const char *module)
{
    const char *m = ps_tr_method_module(method);
    return m && module && strcmp(m, module) == 0;
}

static void test_method_table(void)
{
    printf("test_method_table:\n");
    CHECK(is("", "icmp_traceroute"), "empty method defaults to icmp");
    CHECK(is("icmp", "icmp_traceroute") && is("icmp4", "icmp_traceroute") && is("icmp6", "icmp_traceroute"),
          "icmp family -> icmp_traceroute");
    CHECK(is("paris", "icmp_traceroute") && is("paris4", "icmp_traceroute") && is("paris6", "icmp_traceroute"),
          "paris family -> icmp_traceroute");
    CHECK(is("tcp", "tcp_traceroute"), "tcp -> tcp_traceroute");
    CHECK(is("udp", "udp_traceroute"), "udp -> udp_traceroute");
    CHECK(is("dublin", "dublin_traceroute"), "dublin -> dublin_traceroute");
    CHECK(ps_tr_method_module("udp6") == NULL, "udp6 is unknown");
    CHECK(ps_tr_method_module("mtr") == NULL, "mtr is unknown");
    CHECK(ps_tr_method_module("Dublin") == NULL, "method names are case-sensitive");
    CHECK(ps_tr_method_module("tcp ") == NULL, "trailing space is unknown");
    CHECK(ps_tr_method_module(NULL) != NULL && is(NULL, "icmp_traceroute"), "NULL method behaves like empty");
}

static void test_build_failure(void)
{
    printf("test_build_failure:\n");
    char buf[4096];
    int n = ps_tr_build_failure(buf, sizeof(buf), "job1", "example.net", "unknown_method");
    CHECK(n > 0 && (size_t)n == strlen(buf), "builds a payload and returns its length");
    CHECK(strstr(buf, "\"job_id\":\"job1\"") != NULL, "carries the job id");
    CHECK(strstr(buf, "\"destination\":\"example.net\"") != NULL, "carries the destination");
    CHECK(strstr(buf, "\"reached_destination\":false") != NULL, "not reached");
    CHECK(strstr(buf, "\"reason\":\"error\",\"error\":\"unknown_method\"") != NULL, "reason=error with the cause");
    n = ps_tr_build_failure(buf, sizeof(buf), "a\"b", "c\\d", "x");
    CHECK(n > 0 && strstr(buf, "\"job_id\":\"a\\\"b\"") && strstr(buf, "\"destination\":\"c\\\\d\""),
          "quotes and backslashes are escaped");
    char tiny[16];
    CHECK(ps_tr_build_failure(tiny, sizeof(tiny), "job1", "example.net", "x") == 0,
          "a buffer that is too small yields 0, not a truncated payload");
}

static void test_psctl_error_extraction(void)
{
    printf("test_psctl_error_extraction:\n");
    char err[64];
    CHECK(psctl_trace_error("{\"job_id\":\"x\",\"reached_destination\":false,\"hop_count\":0,"
                            "\"reason\":\"error\",\"error\":\"dns_failed\"}", err, sizeof(err)) == 1
          && strcmp(err, "dns_failed") == 0, "error completion yields its cause");
    CHECK(psctl_trace_error("{\"reached_destination\":true,\"hop_count\":9,\"reason\":\"reached\"}",
                            err, sizeof(err)) == 0, "a normal completion is not an error");
    CHECK(psctl_trace_error("{\"reason\":\"dead_gap\",\"reached_destination\":false}", err, sizeof(err)) == 0,
          "dead_gap is not an error");
    CHECK(psctl_trace_error("{\"reason\":\"error\"}", err, sizeof(err)) == 1 && strcmp(err, "unknown") == 0,
          "error without a cause reports 'unknown'");
    char shortbuf[4];
    CHECK(psctl_trace_error("{\"reason\":\"error\",\"error\":\"no_job_slots\"}", shortbuf, sizeof(shortbuf)) == 1
          && strlen(shortbuf) == 3, "the cause is truncated to fit the buffer");
}

int main(void)
{
    printf("=== test_traceroute_dispatch ===\n");
    test_method_table();
    test_build_failure();
    test_psctl_error_extraction();
    printf("\n%d/%d tests passed.\n", tests_passed, tests_run);
    if (tests_passed != tests_run) { printf("SOME TESTS FAILED\n"); return 1; }
    printf("All tests passed.\n");
    return 0;
}
