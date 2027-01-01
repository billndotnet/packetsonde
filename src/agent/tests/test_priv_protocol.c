#include "ps_test_assert.h"
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "priv_protocol.h"

static void test_header_size(void)
{
    assert(sizeof(struct ps_priv_msg) == 8);
    printf("  PASS: header size is 8 bytes\n");
}

static void test_encode_decode_open_pcap(void)
{
    uint8_t buf[512];
    const char *iface = "en0";
    const char *filter = "arp";
    uint32_t snaplen = 96;

    size_t len = ps_priv_encode_open_pcap(buf, sizeof(buf), iface, filter, snaplen);
    assert(len > 0);

    struct ps_priv_msg hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    assert(hdr.opcode == PS_OP_OPEN_PCAP);
    assert(hdr.payload_len == len - sizeof(hdr));

    const uint8_t *p = buf + sizeof(hdr);
    assert(strcmp((const char *)p, "en0") == 0);
    p += strlen("en0") + 1;
    assert(strcmp((const char *)p, "arp") == 0);
    p += strlen("arp") + 1;
    uint32_t decoded_snaplen;
    memcpy(&decoded_snaplen, p, 4);
    assert(decoded_snaplen == 96);

    printf("  PASS: encode/decode OPEN_PCAP\n");
}

static void test_encode_decode_send_raw(void)
{
    uint8_t buf[512];
    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = 0x08080808;

    uint8_t pkt[] = { 0x08, 0x00, 0xab, 0xcd };
    size_t len = ps_priv_encode_send_raw(buf, sizeof(buf), 3, 5,
                                          (struct sockaddr *)&dest, sizeof(dest),
                                          pkt, sizeof(pkt));
    assert(len > 0);

    struct ps_priv_msg hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    assert(hdr.opcode == PS_OP_SEND_RAW);
    assert(hdr.handle_id == 3);

    printf("  PASS: encode/decode SEND_RAW\n");
}

static void test_encode_create_raw_socket_v6(void)
{
    uint8_t buf[64];
    size_t len = ps_priv_encode_create_raw_socket(buf, sizeof(buf), AF_INET6, 58); /* IPPROTO_ICMPV6 = 58 */
    assert(len > 0);

    struct ps_priv_msg hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    assert(hdr.opcode == PS_OP_CREATE_RAW_SOCKET);
    assert(hdr.payload_len == 2);

    const uint8_t *p = buf + sizeof(hdr);
    assert(p[0] == AF_INET6);
    assert(p[1] == 58);

    printf("  PASS: encode CREATE_RAW_SOCKET IPv6\n");
}

/* Goal 2 item 4: CREATE_RAW_SOCKET carries options (send-only, inbound
 * destination-port filter); the old 2-byte form still decodes. */
static void test_create_raw_socket_ex_roundtrip(void)
{
    uint8_t buf[64];
    size_t len = ps_priv_encode_create_raw_socket_ex(buf, sizeof(buf), AF_INET, IPPROTO_TCP,
                                                     PS_RAW_F_DPORT_FILTER, 24576, 25599);
    assert(len == sizeof(struct ps_priv_msg) + PS_RAW_REQ_LEN);
    struct ps_priv_msg hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    assert(hdr.opcode == PS_OP_CREATE_RAW_SOCKET);
    struct ps_raw_socket_req req;
    assert(ps_priv_decode_create_raw_socket(buf + sizeof(hdr), hdr.payload_len, &req) == 0);
    assert(req.af == AF_INET && req.proto == IPPROTO_TCP);
    assert(req.flags == PS_RAW_F_DPORT_FILTER && req.dport_lo == 24576 && req.dport_hi == 25599);

    len = ps_priv_encode_create_raw_socket(buf, sizeof(buf), AF_INET, IPPROTO_ICMP);
    memcpy(&hdr, buf, sizeof(hdr));
    assert(ps_priv_decode_create_raw_socket(buf + sizeof(hdr), hdr.payload_len, &req) == 0);
    assert(req.af == AF_INET && req.proto == IPPROTO_ICMP && req.flags == 0);
    assert(ps_priv_decode_create_raw_socket(buf + sizeof(hdr), 1, &req) < 0);
    printf("  PASS: CREATE_RAW_SOCKET options round trip (and legacy form)\n");
}

/* Minimal classic-BPF interpreter for the instructions the filter uses. */
static uint32_t run_bpf(const struct ps_bpf_insn *prog, int n, const uint8_t *pkt, uint32_t len)
{
    uint32_t A = 0, X = 0;
    for (int pc = 0; pc < n; pc++) {
        const struct ps_bpf_insn *in = &prog[pc];
        switch (in->code) {
        case PS_BPF_LDX_B_MSH:
            if (in->k >= len) return 0;
            X = 4u * (pkt[in->k] & 0x0f);
            break;
        case PS_BPF_LD_H_IND:
            if (X + in->k + 2 > len) return 0;
            A = ((uint32_t)pkt[X + in->k] << 8) | pkt[X + in->k + 1];
            break;
        case PS_BPF_JGE_K: pc += (A >= in->k) ? in->jt : in->jf; break;
        case PS_BPF_JGT_K: pc += (A >  in->k) ? in->jt : in->jf; break;
        case PS_BPF_RET_K: return in->k;
        default: return 0xdead;
        }
    }
    return 0xdead;
}

static uint32_t filter_pkt(const struct ps_bpf_insn *prog, int n, int ihl_words, uint16_t dport)
{
    uint8_t pkt[80];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = (uint8_t)(0x40 | ihl_words);
    pkt[9] = IPPROTO_TCP;
    uint8_t *tcp = pkt + 4 * ihl_words;
    tcp[2] = (uint8_t)(dport >> 8);
    tcp[3] = (uint8_t)(dport & 0xff);
    return run_bpf(prog, n, pkt, (uint32_t)(4 * ihl_words + 20));
}

static void test_dport_filter_program(void)
{
    struct ps_bpf_insn prog[PS_BPF_DPORT_FILTER_LEN];
    int n = ps_bpf_dport_filter(prog, 24576, 25599);
    assert(n == PS_BPF_DPORT_FILTER_LEN);
    assert(filter_pkt(prog, n, 5, 24576) != 0);
    assert(filter_pkt(prog, n, 5, 25000) != 0);
    assert(filter_pkt(prog, n, 5, 25599) != 0);
    assert(filter_pkt(prog, n, 5, 24575) == 0);
    assert(filter_pkt(prog, n, 5, 25600) == 0);
    assert(filter_pkt(prog, n, 5, 22) == 0);          /* the SSH tunnel's traffic */
    assert(filter_pkt(prog, n, 6, 25000) != 0);       /* IP options: header length honoured */
    assert(filter_pkt(prog, n, 6, 22) == 0);
    printf("  PASS: destination-port BPF filter accepts only the range\n");
}

/* Goal 2 item 7: RAW_RESPONSE carries the kernel receive time (wall clock,
 * usec) ahead of the packet, like PACKET_DATA. */
static void test_raw_response_timestamp_roundtrip(void)
{
    uint8_t buf[256];
    uint8_t pkt[] = { 0x45, 0, 0, 28, 1, 2, 3, 4 };
    size_t len = ps_priv_encode_raw_response(buf, sizeof(buf), 7, 1700000000123456ULL, pkt, sizeof(pkt));
    assert(len == sizeof(struct ps_priv_msg) + 8 + sizeof(pkt));
    struct ps_priv_msg hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    assert(hdr.opcode == PS_OP_RAW_RESPONSE && hdr.handle_id == 7 && hdr.payload_len == 8 + sizeof(pkt));
    uint64_t ts;
    memcpy(&ts, buf + sizeof(hdr), 8);
    assert(ts == 1700000000123456ULL);
    assert(memcmp(buf + sizeof(hdr) + 8, pkt, sizeof(pkt)) == 0);
    printf("  PASS: RAW_RESPONSE timestamp round trip\n");
}

/* Wall-clock stamps from the worker map onto the agent's monotonic clock by
 * their age. */
static void test_wall_to_mono(void)
{
    const uint64_t real_now = 1700000000000000ULL, mono_now = 5000000000ULL;
    assert(ps_priv_wall_to_mono(real_now - 1500, real_now, mono_now) == mono_now - 1500);
    assert(ps_priv_wall_to_mono(0, real_now, mono_now) == 0);                    /* unknown */
    assert(ps_priv_wall_to_mono(real_now + 50, real_now, mono_now) == mono_now);  /* future: clamp */
    assert(ps_priv_wall_to_mono(real_now - 60000000ULL, real_now, mono_now) == 0); /* implausibly old */
    printf("  PASS: wall-clock stamp to monotonic\n");
}

/* The synthetic IPv6 header carries the reply's hop limit in byte 7. */
static void test_v6_synth_hdr_hop_limit(void)
{
    uint8_t out[PS_PRIV_V6_SYNTH_HDR_LEN];
    struct in6_addr src;
    inet_pton(AF_INET6, "2001:db8::9", &src);

    memset(out, 0xaa, sizeof(out));
    assert(ps_priv_build_v6_synth_hdr(out, &src, 58, 0x0123, 58) == PS_PRIV_V6_SYNTH_HDR_LEN);
    assert(out[0] == 0x60);
    assert(out[4] == 0x01 && out[5] == 0x23);
    assert(out[6] == 58);
    assert(out[7] == 58);
    assert(memcmp(out + 8, &src, 16) == 0);

    ps_priv_build_v6_synth_hdr(out, &src, 58, 8, 0);
    assert(out[7] == 0);                                   /* unknown */
    assert(ps_priv_build_v6_synth_hdr(NULL, &src, 58, 8, 64) == 0);
}

/* The hop limit is read from the IPV6_HOPLIMIT control message. */
static void test_hop_limit_from_cmsg(void)
{
    union { struct cmsghdr align; uint8_t buf[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct timeval))]; } ctl;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    memset(&ctl, 0, sizeof(ctl));

    assert(ps_priv_hop_limit_from_cmsg(&msg) == 0);        /* no control data */

    msg.msg_control    = ctl.buf;
    msg.msg_controllen = CMSG_SPACE(sizeof(struct timeval)) + CMSG_SPACE(sizeof(int));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_TIMESTAMP; c->cmsg_len = CMSG_LEN(sizeof(struct timeval));
    c = CMSG_NXTHDR(&msg, c);
    assert(c != NULL);
    c->cmsg_level = IPPROTO_IPV6; c->cmsg_type = PS_PRIV_IPV6_HOPLIMIT; c->cmsg_len = CMSG_LEN(sizeof(int));
    int hl = 58;
    memcpy(CMSG_DATA(c), &hl, sizeof(hl));
    assert(ps_priv_hop_limit_from_cmsg(&msg) == 58);

    hl = 999;                                              /* out of range: unknown */
    memcpy(CMSG_DATA(c), &hl, sizeof(hl));
    assert(ps_priv_hop_limit_from_cmsg(&msg) == 0);

    msg.msg_controllen = CMSG_SPACE(sizeof(struct timeval));   /* only the timestamp */
    assert(ps_priv_hop_limit_from_cmsg(&msg) == 0);
}

int main(void)
{
    printf("test_priv_protocol:\n");
    test_header_size();
    test_encode_decode_open_pcap();
    test_encode_decode_send_raw();
    test_encode_create_raw_socket_v6();
    test_create_raw_socket_ex_roundtrip();
    test_dport_filter_program();
    test_raw_response_timestamp_roundtrip();
    test_wall_to_mono();
    test_v6_synth_hdr_hop_limit();
    test_hop_limit_from_cmsg();

    /* activity async frame encode round-trip */
    {
        uint8_t ab[256];
        const char *j = "{\"v\":1}";
        size_t an = ps_priv_encode_activity(ab, sizeof ab, j, strlen(j));
        assert(an == sizeof(struct ps_priv_msg) + strlen(j));
        struct ps_priv_msg ahdr;
        memcpy(&ahdr, ab, sizeof ahdr);
        assert(ahdr.opcode == PS_OP_ACTIVITY_DATA);
        assert(ahdr.payload_len == strlen(j));
        assert(memcmp(ab + sizeof ahdr, j, strlen(j)) == 0);
    }

    printf("All tests passed.\n");
    return 0;
}
