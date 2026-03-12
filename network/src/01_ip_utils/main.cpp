/**
 * Example 01 — IP Address Utilities
 *
 * Covers:
 *   • IPv4 / IPv6 string ↔ integer conversion
 *   • Subnet mask creation and matching
 *   • CIDR notation parsing
 *   • Byte-order awareness (ntohl / htonl)
 *
 * SD-WAN relevance:
 *   Every routing-table lookup, ACL match, and
 *   flow-table key operation starts with these
 *   primitives.
 */

#include "network_common.h"
#include <cstdio>
#include <stdexcept>
#include <string>
#include <sstream>
#include <vector>
#include <cstdint>
#include <arpa/inet.h>

// ─────────────────────────────────────────────
//  Core IP utilities
// ─────────────────────────────────────────────

/// Convert dotted-decimal string → 32-bit host-order integer
uint32_t ip_to_int(const std::string& ip)
{
    uint32_t result = 0;
    std::istringstream ss(ip);
    std::string octet;
    int parts = 0;

    while (std::getline(ss, octet, '.')) {
        int val = std::stoi(octet);
        if (val < 0 || val > 255)
            throw std::invalid_argument("Octet out of range: " + octet);
        result = (result << 8) | static_cast<uint32_t>(val);
        ++parts;
    }
    if (parts != 4)
        throw std::invalid_argument("Invalid IPv4 address: " + ip);
    return result;
}

/// Convert 32-bit host-order integer → dotted-decimal string
std::string int_to_ip(uint32_t ip)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFF,
                  (ip >> 16) & 0xFF,
                  (ip >>  8) & 0xFF,
                   ip        & 0xFF);
    return buf;
}

/// Build a subnet mask from a prefix length (0-32)
uint32_t prefix_to_mask(int prefix_len)
{
    if (prefix_len < 0 || prefix_len > 32)
        throw std::invalid_argument("Prefix length must be 0-32");
    if (prefix_len == 0) return 0u;
    return (~0u) << (32 - prefix_len);
}

/// True if `ip` belongs to `network/prefix_len`
bool ip_in_subnet(uint32_t ip, uint32_t network, int prefix_len)
{
    uint32_t mask = prefix_to_mask(prefix_len);
    return (ip & mask) == (network & mask);
}

/// Parse "192.168.1.0/24" into {network, prefix_len}
std::pair<uint32_t, int> parse_cidr(const std::string& cidr)
{
    auto slash = cidr.find('/');
    if (slash == std::string::npos)
        throw std::invalid_argument("No prefix length in: " + cidr);

    std::string net_str = cidr.substr(0, slash);
    int prefix = std::stoi(cidr.substr(slash + 1));
    return { ip_to_int(net_str), prefix };
}

/// Network address of subnet (host bits zeroed)
uint32_t network_address(uint32_t ip, int prefix_len)
{
    return ip & prefix_to_mask(prefix_len);
}

/// Broadcast address of subnet (host bits set)
uint32_t broadcast_address(uint32_t ip, int prefix_len)
{
    uint32_t mask = prefix_to_mask(prefix_len);
    return (ip & mask) | (~mask);
}

/// Number of host addresses in a /prefix subnet
uint64_t subnet_size(int prefix_len)
{
    if (prefix_len == 32) return 1;
    if (prefix_len == 0)  return 0x100000000ULL;
    return 1ULL << (32 - prefix_len);
}

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

TEST(test_ip_to_int_basic)
{
    EXPECT_EQ(ip_to_int("0.0.0.0"),         0x00000000u);
    EXPECT_EQ(ip_to_int("255.255.255.255"), 0xFFFFFFFFu);
    EXPECT_EQ(ip_to_int("192.168.1.1"),    0xC0A80101u);
    EXPECT_EQ(ip_to_int("10.0.0.1"),       0x0A000001u);
}

TEST(test_int_to_ip_basic)
{
    EXPECT_EQ(int_to_ip(0x00000000u), "0.0.0.0");
    EXPECT_EQ(int_to_ip(0xFFFFFFFFu), "255.255.255.255");
    EXPECT_EQ(int_to_ip(0xC0A80101u), "192.168.1.1");
}

TEST(test_round_trip)
{
    std::vector<std::string> ips = {
        "10.20.30.40", "172.16.0.1", "8.8.8.8", "1.2.3.4"
    };
    for (auto& ip : ips)
        EXPECT_EQ(int_to_ip(ip_to_int(ip)), ip);
}

TEST(test_prefix_to_mask)
{
    EXPECT_EQ(prefix_to_mask(0),  0x00000000u);
    EXPECT_EQ(prefix_to_mask(8),  0xFF000000u);
    EXPECT_EQ(prefix_to_mask(16), 0xFFFF0000u);
    EXPECT_EQ(prefix_to_mask(24), 0xFFFFFF00u);
    EXPECT_EQ(prefix_to_mask(32), 0xFFFFFFFFu);
}

TEST(test_ip_in_subnet)
{
    uint32_t net = ip_to_int("192.168.1.0");

    EXPECT_TRUE (ip_in_subnet(ip_to_int("192.168.1.0"),   net, 24));
    EXPECT_TRUE (ip_in_subnet(ip_to_int("192.168.1.127"), net, 24));
    EXPECT_TRUE (ip_in_subnet(ip_to_int("192.168.1.255"), net, 24));
    EXPECT_FALSE(ip_in_subnet(ip_to_int("192.168.2.1"),   net, 24));
    EXPECT_FALSE(ip_in_subnet(ip_to_int("10.0.0.1"),      net, 24));

    // /25 splits 192.168.1.0/24 in half
    EXPECT_TRUE (ip_in_subnet(ip_to_int("192.168.1.1"),   net, 25));
    EXPECT_TRUE (ip_in_subnet(ip_to_int("192.168.1.127"), net, 25));
    EXPECT_FALSE(ip_in_subnet(ip_to_int("192.168.1.128"), net, 25));
}

TEST(test_parse_cidr)
{
    auto [net, prefix] = parse_cidr("10.0.0.0/8");
    EXPECT_EQ(net,    ip_to_int("10.0.0.0"));
    EXPECT_EQ(prefix, 8);

    auto [net2, prefix2] = parse_cidr("192.168.100.0/24");
    EXPECT_EQ(net2,    ip_to_int("192.168.100.0"));
    EXPECT_EQ(prefix2, 24);
}

TEST(test_network_broadcast)
{
    uint32_t ip = ip_to_int("192.168.1.50");

    EXPECT_EQ(int_to_ip(network_address(ip, 24)),   "192.168.1.0");
    EXPECT_EQ(int_to_ip(broadcast_address(ip, 24)), "192.168.1.255");
    EXPECT_EQ(int_to_ip(network_address(ip, 16)),   "192.168.0.0");
    EXPECT_EQ(int_to_ip(broadcast_address(ip, 16)), "192.168.255.255");
}

TEST(test_subnet_size)
{
    EXPECT_EQ(subnet_size(32),  1ULL);
    EXPECT_EQ(subnet_size(24),  256ULL);
    EXPECT_EQ(subnet_size(16),  65536ULL);
    EXPECT_EQ(subnet_size(8),   16777216ULL);
}

TEST(test_invalid_ip)
{
    bool threw = false;
    try { ip_to_int("999.0.0.1"); }
    catch(const std::exception&) { threw = true; }
    EXPECT_TRUE(threw);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 01: IP Address Utilities ===\n\n";

    // Demo output
    std::string test_ip = "192.168.1.100";
    uint32_t    ip      = ip_to_int(test_ip);
    std::printf("IP:        %s\n",         test_ip.c_str());
    std::printf("Integer:   0x%08X\n",     ip);
    std::printf("Back:      %s\n",         int_to_ip(ip).c_str());
    std::printf("In /24?    %s\n",         ip_in_subnet(ip, ip_to_int("192.168.1.0"), 24) ? "yes" : "no");
    std::printf("Network:   %s\n",         int_to_ip(network_address(ip, 24)).c_str());
    std::printf("Broadcast: %s\n\n",       int_to_ip(broadcast_address(ip, 24)).c_str());

    PRINT_TEST_SUMMARY();
}
