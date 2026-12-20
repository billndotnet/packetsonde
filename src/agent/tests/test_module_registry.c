#include "ps_test_assert.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "module.h"

static int mock_init_called = 0;
static int mock_shutdown_called = 0;
static int mock_tick_called = 0;

static int mock_init(struct ps_module_ctx *ctx) { (void)ctx; mock_init_called++; return 0; }
static void mock_shutdown(struct ps_module_ctx *ctx) { (void)ctx; mock_shutdown_called++; }
static void mock_tick(struct ps_module_ctx *ctx, uint64_t now) { (void)ctx; (void)now; mock_tick_called++; }

static ps_module_t mock_module = {
    .name = "mock_module",
    .description = "Test module",
    .version = "0.1",
    .flags = PS_MOD_ACTIVE | PS_MOD_NEEDS_RAW,
    .init = mock_init,
    .shutdown = mock_shutdown,
    .on_packet = NULL,
    .on_job = NULL,
    .on_response = NULL,
    .tick = mock_tick,
};

static void test_register_and_find(void)
{
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);
    assert(ps_module_registry_add(&reg, &mock_module) == 0);
    assert(reg.count == 1);
    assert(ps_module_registry_find(&reg, "mock_module") == &mock_module);
    assert(ps_module_registry_find(&reg, "nonexistent") == NULL);
    printf("  PASS: register and find\n");
}

static void test_lifecycle(void)
{
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);
    ps_module_registry_add(&reg, &mock_module);
    mock_init_called = 0; mock_shutdown_called = 0;
    ps_module_registry_init_all(&reg);
    assert(mock_init_called == 1);
    ps_module_registry_shutdown_all(&reg);
    assert(mock_shutdown_called == 1);
    printf("  PASS: lifecycle init/shutdown\n");
}

static void test_tick_all(void)
{
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);
    ps_module_registry_add(&reg, &mock_module);
    ps_module_registry_init_all(&reg);
    mock_tick_called = 0;
    ps_module_registry_tick_all(&reg, 1000000);
    assert(mock_tick_called == 1);
    ps_module_registry_shutdown_all(&reg);
    printf("  PASS: tick all\n");
}

/* discovery.control "list": the reply is bounded by the buffer it is given
 * and is complete JSON at every size (entries are left out whole). */
static int ends_with(const char *s, const char *suf)
{
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

static void test_passive_list_json(void)
{
    static ps_module_t passive[PS_MAX_MODULES];
    static char names[PS_MAX_MODULES][128];
    static ps_module_t active = { .name = "active_one", .flags = 0 };
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);

    /* Small registry: exact reply, active modules left out. */
    snprintf(names[0], sizeof names[0], "lldp");
    passive[0] = (ps_module_t){ .name = names[0], .flags = PS_MOD_PASSIVE };
    snprintf(names[1], sizeof names[1], "cdp");
    passive[1] = (ps_module_t){ .name = names[1], .flags = PS_MOD_PASSIVE };
    ps_module_registry_add(&reg, &passive[0]);
    ps_module_registry_add(&reg, &active);
    ps_module_registry_add(&reg, &passive[1]);
    reg.instances[2].enabled = 0;
    char out[256];
    int n = ps_module_registry_passive_list_json(&reg, out, sizeof out);
    assert(n == (int)strlen(out));
    assert(strcmp(out, "{\"modules\":[{\"name\":\"lldp\",\"enabled\":true},"
                       "{\"name\":\"cdp\",\"enabled\":false}]}") == 0);

    /* A full registry of long names does not fit the agent's 2048-byte reply:
     * it used to run the offset past the buffer. */
    ps_module_registry_init(&reg);
    for (int i = 0; i < PS_MAX_MODULES; i++) {
        memset(names[i], 'a' + (i % 26), 100);
        snprintf(names[i] + 100, sizeof names[i] - 100, "%02d", i);
        passive[i] = (ps_module_t){ .name = names[i], .flags = PS_MOD_PASSIVE };
        assert(ps_module_registry_add(&reg, &passive[i]) == 0);
    }
    char *big = malloc(2048);
    n = ps_module_registry_passive_list_json(&reg, big, 2048);
    assert(n > 0 && n < 2048 && n == (int)strlen(big));
    assert(ends_with(big, "}],\"truncated\":true}"));
    free(big);

    /* Every buffer size: never writes past cap (heap-exact for ASAN), and is
     * either refused (-1) or a closed reply of its returned length. */
    for (size_t cap = 0; cap <= 4500; cap++) {
        char *b = malloc(cap ? cap : 1);
        n = ps_module_registry_passive_list_json(&reg, b, cap);
        if (n >= 0) {
            assert((size_t)n < cap && n == (int)strlen(b));
            assert(strncmp(b, "{\"modules\":[", 12) == 0);
            assert(ends_with(b, "]}") || ends_with(b, "],\"truncated\":true}"));
        } else {
            assert(cap < 64);
        }
        free(b);
    }
    /* Large enough for all 32: no truncation flag. */
    big = malloc(8192);
    n = ps_module_registry_passive_list_json(&reg, big, 8192);
    assert(n > 0 && ends_with(big, "}]}"));
    free(big);
    printf("  PASS: passive list json bounded\n");
}

static int pcap_pkts, passive_pkts, active_only_pkts;
static void cap_on_packet(struct ps_module_ctx *c, const uint8_t *p, uint32_t n, uint64_t t, int h)
{ (void)c; (void)p; (void)n; (void)t; (void)h; pcap_pkts++; }
static void passive_on_packet(struct ps_module_ctx *c, const uint8_t *p, uint32_t n, uint64_t t, int h)
{ (void)c; (void)p; (void)n; (void)t; (void)h; passive_pkts++; }
static void active_on_packet(struct ps_module_ctx *c, const uint8_t *p, uint32_t n, uint64_t t, int h)
{ (void)c; (void)p; (void)n; (void)t; (void)h; active_only_pkts++; }

/* An active module that owns a pcap handle (NEEDS_PCAP) must receive captured
 * packets without being PASSIVE: PASSIVE modules are toggled by
 * discovery.control enable_all/disable_all, which must not switch off an
 * active traceroute. An active module with no pcap need must still get none. */
static void test_dispatch_to_needs_pcap(void)
{
    static ps_module_t cap_mod = { .name = "cap_mod", .flags = PS_MOD_ACTIVE | PS_MOD_NEEDS_PCAP };
    static ps_module_t pas_mod = { .name = "pas_mod", .flags = PS_MOD_PASSIVE };
    static ps_module_t act_mod = { .name = "act_mod", .flags = PS_MOD_ACTIVE | PS_MOD_NEEDS_RAW };
    cap_mod.on_packet = cap_on_packet;
    pas_mod.on_packet = passive_on_packet;
    act_mod.on_packet = active_on_packet;
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);
    ps_module_registry_add(&reg, &cap_mod);
    ps_module_registry_add(&reg, &pas_mod);
    ps_module_registry_add(&reg, &act_mod);
    pcap_pkts = passive_pkts = active_only_pkts = 0;
    uint8_t pkt[4] = {0};
    ps_module_registry_dispatch_packet(&reg, pkt, sizeof(pkt), 1, 0);
    assert(pcap_pkts == 1);
    assert(passive_pkts == 1);
    assert(active_only_pkts == 0);
    printf("  PASS: dispatch reaches NEEDS_PCAP modules, not other active modules\n");
}

/* A handle opened by an active module is that module's alone: passive modules
 * must not see its frames (they can be loopback/utun, not Ethernet). Clearing
 * the owner restores the shared behaviour. */
static void test_exclusive_handle(void)
{
    static ps_module_t cap_mod = { .name = "cap_x", .flags = PS_MOD_ACTIVE | PS_MOD_NEEDS_PCAP };
    static ps_module_t pas_mod = { .name = "pas_x", .flags = PS_MOD_PASSIVE };
    cap_mod.on_packet = cap_on_packet;
    pas_mod.on_packet = passive_on_packet;
    struct ps_module_registry reg;
    ps_module_registry_init(&reg);
    ps_module_registry_add(&reg, &cap_mod);
    ps_module_registry_add(&reg, &pas_mod);
    uint8_t pkt[4] = {0};

    ps_module_registry_set_exclusive(&reg, 3, &cap_mod);
    pcap_pkts = passive_pkts = 0;
    ps_module_registry_dispatch_packet(&reg, pkt, sizeof(pkt), 1, 3);
    assert(pcap_pkts == 1 && passive_pkts == 0);
    ps_module_registry_dispatch_packet(&reg, pkt, sizeof(pkt), 1, 4);   /* another handle: shared */
    assert(pcap_pkts == 2 && passive_pkts == 1);

    ps_module_registry_set_exclusive(&reg, 3, NULL);
    ps_module_registry_dispatch_packet(&reg, pkt, sizeof(pkt), 1, 3);
    assert(pcap_pkts == 3 && passive_pkts == 2);

    ps_module_registry_set_exclusive(&reg, 99, &cap_mod);               /* out of range: ignored */
    ps_module_registry_set_exclusive(&reg, -1, &cap_mod);
    ps_module_registry_dispatch_packet(&reg, pkt, sizeof(pkt), 1, 99);
    assert(passive_pkts == 3);
    printf("  PASS: exclusive handle goes to its owner only\n");
}

int main(void)
{
    printf("test_module_registry:\n");
    test_register_and_find();
    test_lifecycle();
    test_tick_all();
    test_passive_list_json();
    test_dispatch_to_needs_pcap();
    test_exclusive_handle();
    printf("All tests passed.\n");
    return 0;
}
