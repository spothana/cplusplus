/**
 * Example 06 — Routing Table (Longest Prefix Match)
 *
 * Covers:
 *   • Trie-based LPM lookup (O(32) worst case)
 *   • Linear-scan LPM (simpler, good for small tables)
 *   • Default route (/0), host route (/32)
 *   • ECMP (Equal-Cost Multi-Path) support
 *   • Route add / delete / dump
 *
 * SD-WAN relevance:
 *   Every forwarded packet requires an LPM lookup to
 *   find its next-hop.  At 10 Mpps this must be
 *   sub-microsecond — hence the trie implementation.
 */

#include "network_common.h"
#include <vector>
#include <array>
#include <memory>
#include <cstdio>
#include <algorithm>
#include <optional>

// ─────────────────────────────────────────────
//  Route entry
// ─────────────────────────────────────────────

struct NextHop {
    uint32_t    ip;         // next-hop IP (host order)
    uint8_t     wan_link;   // outgoing WAN link index
    uint8_t     metric;     // lower = preferred
};

struct RouteEntry {
    uint32_t           network;       // host order
    int                prefix_len;
    std::vector<NextHop> next_hops;  // ECMP list
    int                metric   = 0;
    bool               active   = true;
};

// ─────────────────────────────────────────────
//  Helper
// ─────────────────────────────────────────────

static uint32_t make_mask(int prefix_len) {
    if (prefix_len == 0)  return 0u;
    if (prefix_len == 32) return 0xFFFFFFFFu;
    return (~0u) << (32 - prefix_len);
}

static std::string ip_str(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip>>24)&0xFF,(ip>>16)&0xFF,(ip>>8)&0xFF,ip&0xFF);
    return buf;
}

// ─────────────────────────────────────────────
//  Linear-scan LPM (simple, correct reference)
// ─────────────────────────────────────────────

class LinearRoutingTable {
    std::vector<RouteEntry> routes_;

public:
    void add_route(uint32_t network, int prefix_len,
                   uint32_t nh_ip, uint8_t wan_link = 0,
                   uint8_t metric = 0) {
        uint32_t mask = make_mask(prefix_len);
        network &= mask;   // normalise

        // Check if route already exists
        for (auto& r : routes_) {
            if (r.network == network && r.prefix_len == prefix_len) {
                r.next_hops.push_back({nh_ip, wan_link, metric});
                return;
            }
        }
        RouteEntry e{};
        e.network    = network;
        e.prefix_len = prefix_len;
        e.next_hops  = {{nh_ip, wan_link, metric}};
        routes_.push_back(e);
    }

    void delete_route(uint32_t network, int prefix_len) {
        uint32_t mask = make_mask(prefix_len);
        network &= mask;
        routes_.erase(
            std::remove_if(routes_.begin(), routes_.end(),
                [&](const RouteEntry& r) {
                    return r.network == network &&
                           r.prefix_len == prefix_len;
                }),
            routes_.end());
    }

    /// Returns nullptr if no route found
    const NextHop* lookup(uint32_t dst_ip) const {
        const RouteEntry* best = nullptr;

        for (const auto& r : routes_) {
            uint32_t mask = make_mask(r.prefix_len);
            if ((dst_ip & mask) == r.network) {
                if (!best || r.prefix_len > best->prefix_len)
                    best = &r;
            }
        }
        if (!best || best->next_hops.empty()) return nullptr;
        // Return lowest-metric next-hop
        const NextHop* nh = &best->next_hops[0];
        for (const auto& h : best->next_hops)
            if (h.metric < nh->metric) nh = &h;
        return nh;
    }

    size_t size() const { return routes_.size(); }

    void dump() const {
        std::printf("  %-20s %-16s  Link  Metric\n",
                    "Prefix", "Next-Hop");
        for (const auto& r : routes_) {
            for (const auto& h : r.next_hops) {
                std::printf("  %s/%-2d              %-16s  %-4u  %u\n",
                            ip_str(r.network).c_str(), r.prefix_len,
                            ip_str(h.ip).c_str(),
                            h.wan_link, h.metric);
            }
        }
    }
};

// ─────────────────────────────────────────────
//  Binary-trie LPM (faster for large tables)
// ─────────────────────────────────────────────

struct TrieNode {
    std::unique_ptr<TrieNode> child[2];
    bool      has_route   = false;
    uint32_t  next_hop_ip = 0;
    uint8_t   wan_link    = 0;
    int       prefix_len  = 0;
};

class TrieRoutingTable {
    TrieNode root_;
    size_t   count_ = 0;

public:
    void add_route(uint32_t network, int prefix_len,
                   uint32_t nh_ip, uint8_t wan_link = 0) {
        TrieNode* node = &root_;
        for (int bit = 31; bit >= (32 - prefix_len); --bit) {
            int idx = (network >> bit) & 1;
            if (!node->child[idx])
                node->child[idx] = std::make_unique<TrieNode>();
            node = node->child[idx].get();
        }
        if (!node->has_route) ++count_;
        node->has_route    = true;
        node->next_hop_ip  = nh_ip;
        node->wan_link     = wan_link;
        node->prefix_len   = prefix_len;
    }

    const TrieNode* lookup(uint32_t dst_ip) const {
        const TrieNode* node  = &root_;
        const TrieNode* best  = nullptr;

        if (root_.has_route) best = &root_;

        for (int bit = 31; bit >= 0; --bit) {
            int idx = (dst_ip >> bit) & 1;
            if (!node->child[idx]) break;
            node = node->child[idx].get();
            if (node->has_route) best = node;
        }
        return best;
    }

    size_t size() const { return count_; }
};

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

static uint32_t ip(const char* s) {
    unsigned a,b,c,d;
    std::sscanf(s, "%u.%u.%u.%u",&a,&b,&c,&d);
    return (a<<24)|(b<<16)|(c<<8)|d;
}

TEST(test_linear_basic_lookup)
{
    LinearRoutingTable rt;
    rt.add_route(ip("0.0.0.0"),     0,  ip("1.1.1.1"), 1);  // default
    rt.add_route(ip("192.168.0.0"), 16, ip("10.0.0.1"), 0);
    rt.add_route(ip("192.168.1.0"), 24, ip("10.0.0.2"), 0);

    // Most specific match
    auto* nh = rt.lookup(ip("192.168.1.5"));
    EXPECT_NE(nh, nullptr);
    EXPECT_EQ(nh->ip, ip("10.0.0.2"));

    // Summary match
    nh = rt.lookup(ip("192.168.2.5"));
    EXPECT_NE(nh, nullptr);
    EXPECT_EQ(nh->ip, ip("10.0.0.1"));

    // Default route
    nh = rt.lookup(ip("8.8.8.8"));
    EXPECT_NE(nh, nullptr);
    EXPECT_EQ(nh->ip, ip("1.1.1.1"));
}

TEST(test_linear_host_route)
{
    LinearRoutingTable rt;
    rt.add_route(ip("0.0.0.0"),       0,  ip("1.1.1.1"), 1);
    rt.add_route(ip("10.20.30.40"),   32, ip("10.0.0.9"), 0); // host

    auto* nh = rt.lookup(ip("10.20.30.40"));
    EXPECT_NE(nh, nullptr);
    EXPECT_EQ(nh->ip, ip("10.0.0.9"));

    // Different host uses default
    nh = rt.lookup(ip("10.20.30.41"));
    EXPECT_EQ(nh->ip, ip("1.1.1.1"));
}

TEST(test_linear_no_route)
{
    LinearRoutingTable rt;
    rt.add_route(ip("10.0.0.0"), 8, ip("10.0.0.1"), 0);
    auto* nh = rt.lookup(ip("192.168.1.1"));
    EXPECT_EQ(nh, nullptr);
}

TEST(test_linear_delete_route)
{
    LinearRoutingTable rt;
    rt.add_route(ip("0.0.0.0"),     0,  ip("1.1.1.1"), 1);
    rt.add_route(ip("10.0.0.0"),    8,  ip("10.0.0.1"), 0);

    rt.delete_route(ip("10.0.0.0"), 8);
    EXPECT_EQ(rt.size(), 1u);

    auto* nh = rt.lookup(ip("10.1.2.3"));
    EXPECT_EQ(nh->ip, ip("1.1.1.1")); // falls to default
}

TEST(test_linear_ecmp)
{
    LinearRoutingTable rt;
    rt.add_route(ip("10.0.0.0"), 8, ip("10.0.0.1"), 0, 10);
    rt.add_route(ip("10.0.0.0"), 8, ip("10.0.0.2"), 1, 5);  // lower metric

    auto* nh = rt.lookup(ip("10.1.2.3"));
    EXPECT_NE(nh, nullptr);
    EXPECT_EQ(nh->ip, ip("10.0.0.2")); // lower metric wins
}

TEST(test_trie_basic)
{
    TrieRoutingTable tr;
    tr.add_route(ip("0.0.0.0"),     0,  ip("1.1.1.1"), 1);
    tr.add_route(ip("192.168.0.0"), 16, ip("10.0.0.1"), 0);
    tr.add_route(ip("192.168.1.0"), 24, ip("10.0.0.2"), 0);

    auto* n = tr.lookup(ip("192.168.1.5"));
    EXPECT_NE(n, nullptr);
    EXPECT_EQ(n->next_hop_ip, ip("10.0.0.2"));
    EXPECT_EQ(n->prefix_len,  24);

    n = tr.lookup(ip("8.8.8.8"));
    EXPECT_NE(n, nullptr);
    EXPECT_EQ(n->next_hop_ip, ip("1.1.1.1"));
}

TEST(test_trie_and_linear_agree)
{
    // Both implementations must return same next-hop
    LinearRoutingTable lr;
    TrieRoutingTable   tr;

    struct R { const char* net; int pl; const char* nh; };
    R routes[] = {
        {"0.0.0.0",     0,  "1.1.1.1"},
        {"10.0.0.0",    8,  "10.0.0.1"},
        {"10.10.0.0",   16, "10.10.0.1"},
        {"10.10.10.0",  24, "10.10.10.1"},
        {"10.10.10.10", 32, "10.10.10.2"},
    };
    for (auto& r : routes) {
        lr.add_route(ip(r.net), r.pl, ip(r.nh));
        tr.add_route(ip(r.net), r.pl, ip(r.nh));
    }

    const char* dsts[] = {
        "10.10.10.10", "10.10.10.5", "10.10.1.1",
        "10.5.0.0", "8.8.8.8"
    };
    for (auto* d : dsts) {
        auto* lnh = lr.lookup(ip(d));
        auto* tnh = tr.lookup(ip(d));
        EXPECT_NE(lnh, nullptr);
        EXPECT_NE(tnh, nullptr);
        EXPECT_EQ(lnh->ip, tnh->next_hop_ip);
    }
}

TEST(test_wan_link_assignment)
{
    LinearRoutingTable rt;
    rt.add_route(ip("10.0.0.0"), 8, ip("10.0.0.1"), 0);  // link 0 = MPLS
    rt.add_route(ip("0.0.0.0"),  0, ip("1.1.1.1"),  1);  // link 1 = broadband

    auto* nh_mpls = rt.lookup(ip("10.5.0.1"));
    EXPECT_EQ(nh_mpls->wan_link, 0u);

    auto* nh_bband = rt.lookup(ip("8.8.8.8"));
    EXPECT_EQ(nh_bband->wan_link, 1u);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 06: Routing Table (LPM) ===\n\n";

    LinearRoutingTable rt;
    rt.add_route(ip("0.0.0.0"),     0,  ip("203.0.113.1"), 1);
    rt.add_route(ip("10.0.0.0"),    8,  ip("10.255.0.1"),  0);
    rt.add_route(ip("10.10.0.0"),   16, ip("10.10.255.1"), 0);
    rt.add_route(ip("10.10.10.0"),  24, ip("10.10.10.254"),0);

    std::printf("Routing table (%zu entries):\n", rt.size());
    rt.dump();
    std::printf("\nLookup results:\n");

    const char* dsts[] = {"10.10.10.5","10.10.2.1","10.1.0.1","8.8.8.8"};
    for (auto* d : dsts) {
        auto* nh = rt.lookup(ip(d));
        std::printf("  %-16s → %s (link %u)\n",
                    d, nh ? ip_str(nh->ip).c_str() : "DROP",
                    nh ? nh->wan_link : 255u);
    }
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
