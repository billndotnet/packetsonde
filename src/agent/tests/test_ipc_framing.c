#include "ps_test_assert.h"
#include <string.h>
#include <stdio.h>
#include "ipc_server.h"

static void test_encode_frame(void)
{
    uint8_t buf[256];
    const char *channel = "traceroute.hop";
    const char *payload = "{\"hop_number\":3}";

    int len = ps_ipc_encode_frame(buf, sizeof(buf), channel, payload, (uint32_t)strlen(payload));
    assert(len > 0);

    uint32_t ch_len;
    memcpy(&ch_len, buf, 4);
    assert(ch_len == strlen(channel));

    char decoded_ch[64];
    memcpy(decoded_ch, buf + 4, ch_len);
    decoded_ch[ch_len] = '\0';
    assert(strcmp(decoded_ch, channel) == 0);

    uint32_t pl_len;
    memcpy(&pl_len, buf + 4 + ch_len, 4);
    assert(pl_len == strlen(payload));

    char decoded_pl[256];
    memcpy(decoded_pl, buf + 4 + ch_len + 4, pl_len);
    decoded_pl[pl_len] = '\0';
    assert(strcmp(decoded_pl, payload) == 0);

    printf("  PASS: encode/decode frame\n");
}

static void test_frame_reader(void)
{
    struct ps_frame_reader reader;
    ps_frame_reader_init(&reader);

    const char *channel = "test.ch";
    const char *payload = "{\"x\":1}";

    uint8_t wire[256];
    int wire_len = ps_ipc_encode_frame(wire, sizeof(wire), channel, payload, (uint32_t)strlen(payload));
    assert(wire_len > 0);

    int got_frame = 0;
    for (int i = 0; i < wire_len; i++) {
        int rc = ps_frame_reader_feed(&reader, wire[i]);
        if (rc == 1) {
            got_frame = 1;
            assert(strcmp(reader.channel, "test.ch") == 0);
            assert(reader.payload_len == strlen(payload));
            assert(memcmp(reader.payload, payload, reader.payload_len) == 0);
        }
    }
    assert(got_frame);

    ps_frame_reader_free(&reader);
    printf("  PASS: incremental frame reader\n");
}

/* Regression (review C1): the FIRST frame on a fresh reader with an empty
 * payload used to hand the callback payload == NULL, and handlers that call
 * strstr(payload, ...) crashed. The reader must always expose a valid
 * NUL-terminated (empty) string. */
static void test_frame_reader_empty_first_payload(void)
{
    struct ps_frame_reader reader;
    ps_frame_reader_init(&reader);

    uint8_t wire[64];
    int wire_len = ps_ipc_encode_frame(wire, sizeof(wire), "traceroute.request", "", 0);
    assert(wire_len == 4 + 18 + 4);

    int got = 0;
    for (int i = 0; i < wire_len; i++) {
        int rc = ps_frame_reader_feed(&reader, wire[i]);
        assert(rc >= 0);
        if (rc == 1) {
            got = 1;
            assert(strcmp(reader.channel, "traceroute.request") == 0);
            assert(reader.payload_len == 0);
            assert(reader.payload != NULL);
            assert(reader.payload[0] == '\0');
            assert(strstr(reader.payload, "\"job_id\"") == NULL); /* must not crash */
        }
    }
    assert(got);

    /* A following non-empty frame still decodes correctly on the same reader. */
    const char *pl = "{\"job_id\":\"a\"}";
    wire_len = ps_ipc_encode_frame(wire, sizeof(wire), "x", pl, (uint32_t)strlen(pl));
    got = 0;
    for (int i = 0; i < wire_len; i++) {
        if (ps_frame_reader_feed(&reader, wire[i]) == 1) {
            got = 1;
            assert(strcmp(reader.payload, pl) == 0);
        }
    }
    assert(got);

    ps_frame_reader_free(&reader);
    printf("  PASS: empty first payload is a valid empty string\n");
}

int main(void)
{
    printf("test_ipc_framing:\n");
    test_encode_frame();
    test_frame_reader();
    test_frame_reader_empty_first_payload();
    printf("All tests passed.\n");
    return 0;
}
