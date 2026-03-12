/**
 * Example 02 — IPv4 Packet Parser
 *
 * Covers:
 *   • Casting raw bytes to protocol headers
 *   • Bit-field extraction (version, IHL, flags)
 *   • IP checksum verification
 *   • TCP / UDP header parsing
 *
 * SD-WAN relevance:
 *   The datapath first step is always parsing
 *   incoming packets to extract the 5-tuple and
 *   classify flows.
 */

#include "network_common.h"
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <arpa/inet.h>

// ─────────────────────────────────────────────
//  IP checksum
// ─────────────────────────────────────────────

uint16_t ip_checksum(const void* data, size_t len)
{
    const uint16_t* ptr = reinterpret_cast<const uint16_t*>(data);
    uint32_t sum = 0;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len == 1)
        sum += *reinterpret_cast<const uint8_t*>(ptr);

    // Fold 32 → 16 bits
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return static_cast<uint16_t>(~sum);
}

// ─────────────────────────────────────────────
//  Parsed packet result
// ─────────────────────────────────────────────

struct ParsedPacket {
    // IP layer
    uint8_t  ip_version    = 0;
    uint8_t  ip_ihl        = 0;   // header length in bytes
    uint8_t  ip_tos        = 0;
    uint16_t ip_total_len  = 0;
    uint8_t  ip_ttl        = 0;
    uint8_t  ip_protocol   = 0;   // 6=TCP, 17=UDP, 1=ICMP
    uint32_t ip_src        = 0;   // host order
    uint32_t ip_dst        = 0;   // host order
    bool     checksum_ok   = false;

    // Transport layer
    uint16_t src_port      = 0;
    uint16_t dst_port      = 0;

    // Payload pointer and length
    const uint8_t* payload = nullptr;
    size_t         payload_len = 0;

    std::string protocol_name() const {
        switch (ip_protocol) {
            case 1:  return "ICMP";
            case 6:  return "TCP";
            case 17: return "UDP";
            case 47: return "GRE";
            case 50: return "ESP";
            case 51: return "AH";
            default: return "UNKNOWN(" + std::to_string(ip_protocol) + ")";
        }
    }
};

// ─────────────────────────────────────────────
//  Parser
// ─────────────────────────────────────────────

enum class ParseResult { OK, TOO_SHORT, BAD_VERSION, BAD_CHECKSUM };

ParseResult parse_packet(const uint8_t* buf,
                          size_t         len,
                          ParsedPacket&  out)
{
    // Minimum IPv4 header
    if (len < 20) return ParseResult::TOO_SHORT;

    const IPv4Header* ip = reinterpret_cast<const IPv4Header*>(buf);

    if (ip->version() != 4) return ParseResult::BAD_VERSION;

    size_t ihl = ip->ihl();
    if (len < ihl) return ParseResult::TOO_SHORT;

    // Verify checksum
    {
        uint16_t saved = ip->checksum;
        // Temporarily zero checksum field for calculation
        uint8_t tmp[60];
        std::memcpy(tmp, buf, ihl);
        reinterpret_cast<IPv4Header*>(tmp)->checksum = 0;
        uint16_t calc = ip_checksum(tmp, ihl);
        if (calc != saved) return ParseResult::BAD_CHECKSUM;
    }

    out.ip_version   = ip->version();
    out.ip_ihl       = static_cast<uint8_t>(ihl);
    out.ip_tos       = ip->tos;
    out.ip_total_len = ip->total_len();
    out.ip_ttl       = ip->ttl;
    out.ip_protocol  = ip->protocol;
    out.ip_src       = ip->src();
    out.ip_dst       = ip->dst();
    out.checksum_ok  = true;

    // Parse transport header
    const uint8_t* transport = buf + ihl;
    size_t         trans_len = len - ihl;

    if (ip->protocol == 6 && trans_len >= 20) {      // TCP
        const TCPHeader* tcp = reinterpret_cast<const TCPHeader*>(transport);
        out.src_port    = tcp->sport();
        out.dst_port    = tcp->dport();
        size_t tcp_hlen = (tcp->data_offset >> 4) * 4;
        out.payload     = transport + tcp_hlen;
        out.payload_len = trans_len > tcp_hlen ? trans_len - tcp_hlen : 0;
    }
    else if (ip->protocol == 17 && trans_len >= 8) { // UDP
        const UDPHeader* udp = reinterpret_cast<const UDPHeader*>(transport);
        out.src_port    = udp->sport();
        out.dst_port    = udp->dport();
        out.payload     = transport + 8;
        out.payload_len = trans_len > 8 ? trans_len - 8 : 0;
    }

    return ParseResult::OK;
}

// ─────────────────────────────────────────────
//  Packet builder helpers (for tests)
// ─────────────────────────────────────────────

std::vector<uint8_t> build_ipv4_tcp(
    uint32_t src_ip, uint32_t dst_ip,
    uint16_t sport,  uint16_t dport,
    const uint8_t* payload = nullptr, size_t pay_len = 0)
{
    size_t total = 20 + 20 + pay_len;
    std::vector<uint8_t> pkt(total, 0);

    // IP header
    IPv4Header* ip = reinterpret_cast<IPv4Header*>(pkt.data());
    ip->version_ihl   = 0x45;   // ver=4, ihl=5 (20 bytes)
    ip->tos           = 0;
    ip->total_length  = htons(static_cast<uint16_t>(total));
    ip->id            = htons(0x1234);
    ip->flags_frag_offset = 0;
    ip->ttl           = 64;
    ip->protocol      = 6;      // TCP
    ip->checksum      = 0;
    ip->src_ip        = htonl(src_ip);
    ip->dst_ip        = htonl(dst_ip);
    ip->checksum      = ip_checksum(ip, 20);

    // TCP header
    TCPHeader* tcp = reinterpret_cast<TCPHeader*>(pkt.data() + 20);
    tcp->src_port  = htons(sport);
    tcp->dst_port  = htons(dport);
    tcp->seq_num   = htonl(1);
    tcp->ack_num   = 0;
    tcp->data_offset = 0x50;    // 5 * 4 = 20 bytes
    tcp->flags       = 0x02;    // SYN
    tcp->window_size = htons(65535);
    tcp->checksum    = 0;

    if (payload && pay_len)
        std::memcpy(pkt.data() + 40, payload, pay_len);

    return pkt;
}

std::vector<uint8_t> build_ipv4_udp(
    uint32_t src_ip, uint32_t dst_ip,
    uint16_t sport,  uint16_t dport,
    const uint8_t* payload = nullptr, size_t pay_len = 0)
{
    size_t total = 20 + 8 + pay_len;
    std::vector<uint8_t> pkt(total, 0);

    IPv4Header* ip = reinterpret_cast<IPv4Header*>(pkt.data());
    ip->version_ihl   = 0x45;
    ip->total_length  = htons(static_cast<uint16_t>(total));
    ip->ttl           = 64;
    ip->protocol      = 17;     // UDP
    ip->src_ip        = htonl(src_ip);
    ip->dst_ip        = htonl(dst_ip);
    ip->checksum      = ip_checksum(ip, 20);

    UDPHeader* udp = reinterpret_cast<UDPHeader*>(pkt.data() + 20);
    udp->src_port = htons(sport);
    udp->dst_port = htons(dport);
    udp->length   = htons(static_cast<uint16_t>(8 + pay_len));
    udp->checksum = 0;

    if (payload && pay_len)
        std::memcpy(pkt.data() + 28, payload, pay_len);

    return pkt;
}

// ─────────────────────────────────────────────
//  IP ↔ string helpers (local, no external dep)
// ─────────────────────────────────────────────

std::string ip_str(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                  (ip >>  8) & 0xFF,  ip         & 0xFF);
    return buf;
}

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

TEST(test_tcp_packet_parse)
{
    auto pkt = build_ipv4_tcp(0xC0A80101, 0xC0A80102, 12345, 443);
    ParsedPacket p;
    auto res = parse_packet(pkt.data(), pkt.size(), p);

    EXPECT_EQ(static_cast<int>(res), static_cast<int>(ParseResult::OK));
    EXPECT_EQ(p.ip_version,  4);
    EXPECT_EQ(p.ip_protocol, 6);
    EXPECT_EQ(p.ip_src,      0xC0A80101u);
    EXPECT_EQ(p.ip_dst,      0xC0A80102u);
    EXPECT_EQ(p.src_port,    12345u);
    EXPECT_EQ(p.dst_port,    443u);
    EXPECT_TRUE(p.checksum_ok);
}

TEST(test_udp_packet_parse)
{
    auto pkt = build_ipv4_udp(0x0A000001, 0x08080808, 54321, 53);
    ParsedPacket p;
    auto res = parse_packet(pkt.data(), pkt.size(), p);

    EXPECT_EQ(static_cast<int>(res), static_cast<int>(ParseResult::OK));
    EXPECT_EQ(p.ip_protocol, 17);
    EXPECT_EQ(p.src_port,    54321u);
    EXPECT_EQ(p.dst_port,    53u);       // DNS
}

TEST(test_bad_checksum)
{
    auto pkt = build_ipv4_tcp(0xC0A80101, 0xC0A80102, 1000, 80);
    pkt[11] ^= 0xFF;  // corrupt checksum byte
    ParsedPacket p;
    auto res = parse_packet(pkt.data(), pkt.size(), p);
    EXPECT_EQ(static_cast<int>(res),
              static_cast<int>(ParseResult::BAD_CHECKSUM));
}

TEST(test_too_short)
{
    uint8_t tiny[10] = {};
    ParsedPacket p;
    auto res = parse_packet(tiny, sizeof(tiny), p);
    EXPECT_EQ(static_cast<int>(res),
              static_cast<int>(ParseResult::TOO_SHORT));
}

TEST(test_payload_extraction)
{
    const char* msg = "Hello SD-WAN";
    auto pkt = build_ipv4_udp(0x01010101, 0x02020202, 1234, 5678,
                               reinterpret_cast<const uint8_t*>(msg),
                               std::strlen(msg));
    ParsedPacket p;
    parse_packet(pkt.data(), pkt.size(), p);
    EXPECT_EQ(p.payload_len, std::strlen(msg));
    EXPECT_EQ(std::memcmp(p.payload, msg, p.payload_len), 0);
}

TEST(test_ip_checksum_zero)
{
    // A correctly formed packet should have checksum verify to 0xFFFF
    // after including the checksum field itself
    auto pkt = build_ipv4_tcp(0xC0A80101, 0xC0A80102, 80, 443);
    // Just verify our parser accepts it
    ParsedPacket p;
    EXPECT_EQ(static_cast<int>(parse_packet(pkt.data(), pkt.size(), p)),
              static_cast<int>(ParseResult::OK));
}

TEST(test_protocol_names)
{
    ParsedPacket p;
    p.ip_protocol = 6;  EXPECT_EQ(p.protocol_name(), "TCP");
    p.ip_protocol = 17; EXPECT_EQ(p.protocol_name(), "UDP");
    p.ip_protocol = 1;  EXPECT_EQ(p.protocol_name(), "ICMP");
    p.ip_protocol = 50; EXPECT_EQ(p.protocol_name(), "ESP");
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 02: IPv4 Packet Parser ===\n\n";

    // Demo: parse a real packet
    auto pkt = build_ipv4_tcp(0xC0A80101, 0x08080808, 54321, 443);
    ParsedPacket p;
    parse_packet(pkt.data(), pkt.size(), p);

    std::printf("Parsed Packet:\n");
    std::printf("  %s → %s\n",     ip_str(p.ip_src).c_str(),
                                    ip_str(p.ip_dst).c_str());
    std::printf("  Protocol: %s\n", p.protocol_name().c_str());
    std::printf("  Ports: %u → %u\n", p.src_port, p.dst_port);
    std::printf("  TTL: %u\n",      p.ip_ttl);
    std::printf("  Checksum OK: %s\n\n", p.checksum_ok ? "yes" : "no");

    PRINT_TEST_SUMMARY();
}
