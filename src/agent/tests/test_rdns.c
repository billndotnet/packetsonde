/* Review H4: hop reverse DNS must not block the caller (the event loop). */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "rdns.h"

static int g_calls;

static int slow_resolver(int af, const char *addr, char *out, size_t outlen)
{
    (void)af;
    __sync_fetch_and_add(&g_calls, 1);
    usleep(300 * 1000);                       /* a slow / lame PTR zone */
    if (strcmp(addr, "192.0.2.1") == 0) {
        snprintf(out, outlen, "router1.example.net");
        return 0;
    }
    return -1;                                /* NXDOMAIN */
}

static long long now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int wait_for_name(int af, const char *addr, char *out, size_t n)
{
    for (int i = 0; i < 300; i++) {
        if (ps_rdns_lookup(af, addr, out, n) == 1) return 1;
        usleep(10 * 1000);
    }
    return 0;
}

static void test_async_does_not_block(void)
{
    unsetenv("PS_TRACEROUTE_RDNS");
    ps_rdns_reset();
    ps_rdns_set_resolver(slow_resolver);
    g_calls = 0;

    char name[256];
    long long t0 = now_ms();
    int rc = ps_rdns_lookup(AF_INET, "192.0.2.1", name, sizeof(name));
    long long dt = now_ms() - t0;
    assert(rc == 0);
    assert(strcmp(name, "192.0.2.1") == 0);   /* numeric fallback now */
    assert(dt < 100);                          /* did not wait for the 300 ms lookup */

    /* Repeated lookups while pending don't queue duplicates or block. */
    t0 = now_ms();
    for (int i = 0; i < 50; i++)
        assert(ps_rdns_lookup(AF_INET, "192.0.2.1", name, sizeof(name)) == 0 ||
               strcmp(name, "router1.example.net") == 0);
    assert(now_ms() - t0 < 100);

    assert(wait_for_name(AF_INET, "192.0.2.1", name, sizeof(name)) == 1);
    assert(strcmp(name, "router1.example.net") == 0);
    assert(g_calls == 1);
    printf("  PASS: async lookup returns immediately, name cached later\n");
}

static void test_negative_cached(void)
{
    char name[256];
    g_calls = 0;
    assert(ps_rdns_lookup(AF_INET, "198.51.100.7", name, sizeof(name)) == 0);
    usleep(600 * 1000);
    assert(ps_rdns_lookup(AF_INET, "198.51.100.7", name, sizeof(name)) == 0);
    assert(strcmp(name, "198.51.100.7") == 0);
    assert(g_calls == 1);                      /* NXDOMAIN cached, not re-queried */
    printf("  PASS: failed lookup cached as numeric\n");
}

static void test_off_and_sync_modes(void)
{
    char name[256];
    ps_rdns_reset();
    g_calls = 0;
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    assert(ps_rdns_lookup(AF_INET, "192.0.2.1", name, sizeof(name)) == 0);
    assert(strcmp(name, "192.0.2.1") == 0);
    usleep(400 * 1000);
    assert(g_calls == 0);

    setenv("PS_TRACEROUTE_RDNS", "sync", 1);
    assert(ps_rdns_lookup(AF_INET, "192.0.2.1", name, sizeof(name)) == 1);
    assert(strcmp(name, "router1.example.net") == 0);
    unsetenv("PS_TRACEROUTE_RDNS");
    printf("  PASS: off / sync modes\n");
}

static void test_bad_input(void)
{
    char name[16];
    assert(ps_rdns_lookup(AF_INET, "", name, sizeof(name)) == 0);
    assert(name[0] == '\0');
    /* Output truncation stays NUL-terminated. */
    ps_rdns_set_resolver(NULL);
    setenv("PS_TRACEROUTE_RDNS", "off", 1);
    assert(ps_rdns_lookup(AF_INET6, "2001:db8:ffff:ffff:ffff:ffff:ffff:1", name, sizeof(name)) == 0);
    assert(strlen(name) == sizeof(name) - 1);
    unsetenv("PS_TRACEROUTE_RDNS");
    printf("  PASS: empty / truncated input\n");
}

int main(void)
{
    printf("test_rdns:\n");
    test_async_does_not_block();
    test_negative_cached();
    test_off_and_sync_modes();
    test_bad_input();
    printf("All tests passed.\n");
    return 0;
}
