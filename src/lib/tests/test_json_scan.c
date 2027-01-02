#include "json_scan.h"
#include "ps_test_assert.h"
#include <stdio.h>
#include <string.h>

static int run, passed;
#define CHECK(c, m) do { run++; if (c) passed++; else printf("  FAIL: %s (line %d)\n", m, __LINE__); } while (0)

int main(void)
{
    const char *j = "{\"job_id\":\"a-1\",\"destination\":\"x \\\"hop_number\\\":9 {[\",\"hop_number\":3,"
                    "\"rtts\":[11.8,12.5],\"is_filtered\":false,\"reply\":{\"ttl\":247,\"hop_number\":77},"
                    "\"mpls\":[{\"label\":24015,\"ttl\":1},{\"label\":16,\"ttl\":2}],\"neg\":-4,\"e\":[],\"t\":true}";
    char s[64]; long n; double d; int b;

    CHECK(ps_jscan_key_str(j, "job_id", s, sizeof(s)) == 3 && strcmp(s, "a-1") == 0, "string value");
    CHECK(ps_jscan_key_long(j, "hop_number", &n) == 0 && n == 3, "top-level key, not the one in a string or nested");
    CHECK(ps_jscan_key_str(j, "destination", s, sizeof(s)) > 0 && strcmp(s, "x \"hop_number\":9 {[") == 0, "escapes decoded");
    CHECK(ps_jscan_key(j, "ttl") == NULL, "a nested key is not found at the top level");
    const char *reply = ps_jscan_key(j, "reply");
    CHECK(reply && ps_jscan_key_long(reply, "ttl", &n) == 0 && n == 247, "nested object read explicitly");
    const char *r = ps_jscan_first(ps_jscan_key(j, "rtts"));
    CHECK(r && ps_jscan_double(r, &d) == 0 && d > 11.79 && d < 11.81, "first array element");
    r = ps_jscan_next(r);
    CHECK(r && ps_jscan_double(r, &d) == 0 && d > 12.49 && d < 12.51, "second array element");
    CHECK(ps_jscan_next(r) == NULL, "end of array");
    CHECK(ps_jscan_first(ps_jscan_key(j, "e")) == NULL, "empty array");
    int labels = 0; long sum = 0;
    for (const char *e = ps_jscan_first(ps_jscan_key(j, "mpls")); e; e = ps_jscan_next(e))
        if (ps_jscan_key_long(e, "label", &n) == 0) { labels++; sum += n; }
    CHECK(labels == 2 && sum == 24031, "array of objects");
    CHECK(ps_jscan_key_bool(j, "is_filtered", &b) == 0 && b == 0, "false");
    CHECK(ps_jscan_key_bool(j, "t", &b) == 0 && b == 1, "true");
    CHECK(ps_jscan_key_long(j, "neg", &n) == 0 && n == -4, "negative integer");
    CHECK(ps_jscan_key_long(j, "job_id", &n) == -1, "a string is not an integer");
    CHECK(ps_jscan_key_str(j, "hop_number", s, sizeof(s)) == -1, "an integer is not a string");
    CHECK(ps_jscan_key_str(j, "destination", s, 4) == -1, "string longer than the buffer");
    CHECK(ps_jscan_key(j, "missing") == NULL && ps_jscan_key(NULL, "a") == NULL && ps_jscan_key("[1]", "a") == NULL, "missing / NULL / not an object");

    /* Every truncation of the text: no crash, no value past the end. */
    char buf[512];
    const size_t len = strlen(j);
    int ok = 1;
    for (size_t k = 0; k < len; k++) {
        memcpy(buf, j, k); buf[k] = '\0';
        const char *v = ps_jscan_key(buf, "t");
        if (v && (v < buf || v > buf + k)) ok = 0;
        (void)ps_jscan_key_str(buf, "destination", s, sizeof(s));
        for (const char *e = ps_jscan_first(ps_jscan_key(buf, "mpls")); e; e = ps_jscan_next(e)) (void)ps_jscan_key_long(e, "label", &n);
    }
    CHECK(ok, "truncated text is safe");
    CHECK(ps_jscan_key("{\"a\":\"\\u0041\\n\"}", "a") && ps_jscan_key_str("{\"a\":\"\\u0041\\n\"}", "a", s, sizeof(s)) == 2 && strcmp(s, "A\n") == 0, "\\u escape");
    CHECK(ps_jscan_key_long("{ \"a\" : 5 }", "a", &n) == 0 && n == 5, "whitespace around tokens");

    printf("%d/%d checks passed\n", passed, run);
    return passed == run ? 0 : 1;
}
