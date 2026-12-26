#include "ps_test_assert.h"
#include <string.h>
#include <stdio.h>
#include "config.h"

static void test_parse_basic(void)
{
    const char *ini =
        "[agent]\n"
        "ipc_socket = /var/run/packetsonde/agent.sock\n"
        "log_level = debug\n"
        "\n"
        "[capture]\n"
        "interfaces = en0\n"
        "promiscuous = true\n"
        "\n"
        "[export]\n"
        "collector = 127.0.0.1:2055\n"
        "source_id = 0x5053\n";

    struct ps_config cfg;
    int rc = ps_config_parse_string(&cfg, ini);
    assert(rc == 0);

    const char *sock = ps_config_get(&cfg, "agent", "ipc_socket");
    assert(sock && strcmp(sock, "/var/run/packetsonde/agent.sock") == 0);

    int promisc = ps_config_get_bool(&cfg, "capture", "promiscuous", 0);
    assert(promisc == 1);

    int src_id = ps_config_get_int(&cfg, "export", "source_id", 0);
    assert(src_id == 0x5053);

    assert(ps_config_get(&cfg, "agent", "nonexistent") == NULL);
    assert(ps_config_get_int(&cfg, "agent", "nonexistent", 42) == 42);

    ps_config_free(&cfg);
    printf("  PASS: parse basic INI\n");
}

static void test_parse_comments_and_blanks(void)
{
    const char *ini =
        "# This is a comment\n"
        "  \n"
        "[section]\n"
        "  key = value  \n"
        "# another comment\n"
        "key2=value2\n";

    struct ps_config cfg;
    int rc = ps_config_parse_string(&cfg, ini);
    assert(rc == 0);
    assert(strcmp(ps_config_get(&cfg, "section", "key"), "value") == 0);
    assert(strcmp(ps_config_get(&cfg, "section", "key2"), "value2") == 0);
    ps_config_free(&cfg);
    printf("  PASS: comments and blank lines\n");
}

/* Review Goal 1 Critical 4: quoted values and inline comments. The shipped
 * TOML quotes every value and puts comments after some of them; directly
 * read keys used to get the quotes and the comment as part of the value. */
static void test_quotes_and_inline_comments(void)
{
    const char *ini =
        "[central]   # management\n"
        "url             = \"\"            # e.g. https://central.example:8700  (empty = disabled)\n"
        "deployment_mode = \"host\"        # host | proxy | trunk | bridge\n"
        "verify          = \"1\"           ; 0 to skip TLS verify\n"
        "[network]\n"
        "listen = \"0.0.0.0:8443\"\n"
        "single = 'quoted'\n"
        "hash_inside = \"a # b ; c\"   # real comment\n"
        "fragment = http://host/path#frag\n"
        "colour = #fff\n"
        "bare = value # trailing\n"
        "tabbed = value\t# trailing after tab\n"
        "lonely_quote = \"unterminated\n"
        "[modules]\n"
        "icmp_traceroute = \"true\"\n"
        "udp_probe = 'false'  # off\n";

    struct ps_config cfg;
    assert(ps_config_parse_string(&cfg, ini) == 0);
    assert(strcmp(ps_config_get(&cfg, "central", "url"), "") == 0);
    assert(strcmp(ps_config_get(&cfg, "central", "deployment_mode"), "host") == 0);
    assert(ps_config_get_bool(&cfg, "central", "verify", 0) == 1);
    assert(strcmp(ps_config_get(&cfg, "network", "listen"), "0.0.0.0:8443") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "single"), "quoted") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "hash_inside"), "a # b ; c") == 0);
    /* '#' only starts a comment after whitespace (or at the start of the value). */
    assert(strcmp(ps_config_get(&cfg, "network", "fragment"), "http://host/path#frag") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "colour"), "") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "bare"), "value") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "tabbed"), "value") == 0);
    assert(strcmp(ps_config_get(&cfg, "network", "lonely_quote"), "\"unterminated") == 0);
    assert(ps_config_get_bool(&cfg, "modules", "icmp_traceroute", 0) == 1);
    assert(ps_config_get_bool(&cfg, "modules", "udp_probe", 1) == 0);
    ps_config_free(&cfg);
    printf("  PASS: quoted values and inline comments\n");
}

int main(void)
{
    printf("test_config:\n");
    test_parse_basic();
    test_parse_comments_and_blanks();
    test_quotes_and_inline_comments();
    printf("All tests passed.\n");
    return 0;
}
