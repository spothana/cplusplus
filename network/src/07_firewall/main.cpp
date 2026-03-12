/**
 * Example 07 — Firewall Rule Engine
 *
 * Covers:
 *   • Stateless ACL: 5-tuple match with wildcard fields
 *   • First-match semantics (like iptables)
 *   • Stateful connection tracking (SYN/FIN/RST)
 *   • Rule priority ordering and default-deny
 *   • Hit counters per rule
 *
 * SD-WAN relevance:
 *   Versa VOS applies firewall policy inline on the
 *   packet datapath before forwarding.  Zone-based
 *   policies evaluate these rule chains per flow.
 */

#include "network_common.h"
#include <vector>
#include <string>
#include <cstdio>
#include <unordered_map>
#include <functional>

// ─────────────────────────────────────────────
//  Wildcard matcher helpers
// ─────────────────────────────────────────────

static bool ip_matches(uint32_t pkt_ip,
                        uint32_t rule_ip,
                        uint32_t rule_mask)
{
    // mask == 0 means "any"
    if (rule_mask == 0) return true;
    return (pkt_ip & rule_mask) == (rule_ip & rule_mask);
}

static bool port_matches(uint16_t pkt_port,
                          uint16_t rule_lo,
                          uint16_t rule_hi)
{
    // rule_lo == rule_hi == 0 means "any"
    if (rule_lo == 0 && rule_hi == 0) return true;
    return pkt_port >= rule_lo && pkt_port <= rule_hi;
}

// ─────────────────────────────────────────────
//  Stateless ACL
// ─────────────────────────────────────────────

enum class RuleAction { ALLOW, DENY, LOG_AND_ALLOW, LOG_AND_DENY };

struct AclRule {
    std::string name;

    // Source
    uint32_t src_ip   = 0;
    uint32_t src_mask = 0;      // 0 = any
    uint16_t src_lo   = 0;      // port range low
    uint16_t src_hi   = 0;      // port range high (0,0 = any)

    // Destination
    uint32_t dst_ip   = 0;
    uint32_t dst_mask = 0;
    uint16_t dst_lo   = 0;
    uint16_t dst_hi   = 0;

    uint8_t    protocol  = 0;   // 0 = any
    RuleAction action    = RuleAction::DENY;

    // Statistics
    mutable uint64_t hit_count = 0;

    bool matches(uint32_t sip, uint32_t dip,
                 uint16_t sp,  uint16_t dp,
                 uint8_t  proto) const
    {
        if (protocol != 0 && protocol != proto) return false;
        if (!ip_matches(sip, src_ip, src_mask))  return false;
        if (!ip_matches(dip, dst_ip, dst_mask))  return false;
        if (!port_matches(sp, src_lo, src_hi))   return false;
        if (!port_matches(dp, dst_lo, dst_hi))   return false;
        return true;
    }
};

class StatelessFirewall {
    std::vector<AclRule> rules_;
    mutable uint64_t    total_packets_ = 0;
    mutable uint64_t    denied_        = 0;

public:
    void add_rule(AclRule r) { rules_.push_back(std::move(r)); }

    RuleAction evaluate(uint32_t sip, uint32_t dip,
                         uint16_t sp,  uint16_t dp,
                         uint8_t  proto) const
    {
        ++total_packets_;
        for (const auto& r : rules_) {
            if (r.matches(sip, dip, sp, dp, proto)) {
                ++r.hit_count;
                if (r.action == RuleAction::DENY ||
                    r.action == RuleAction::LOG_AND_DENY)
                    ++denied_;
                return r.action;
            }
        }
        // Default deny — no matching rule
        ++denied_;
        return RuleAction::DENY;
    }

    bool allow(uint32_t sip, uint32_t dip,
               uint16_t sp,  uint16_t dp,
               uint8_t  proto) const
    {
        auto a = evaluate(sip, dip, sp, dp, proto);
        return a == RuleAction::ALLOW || a == RuleAction::LOG_AND_ALLOW;
    }

    size_t   rule_count()     const { return rules_.size();   }
    uint64_t total_packets()  const { return total_packets_;  }
    uint64_t denied_packets() const { return denied_;         }

    void dump_stats() const {
        std::printf("  %-30s  %s\n", "Rule", "Hits");
        for (const auto& r : rules_)
            std::printf("  %-30s  %llu\n",
                        r.name.c_str(),
                        (unsigned long long)r.hit_count);
    }
};

// ─────────────────────────────────────────────
//  Connection state (for stateful tracking)
// ─────────────────────────────────────────────

enum class ConnState { SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED };

struct ConnKey {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    bool operator==(const ConnKey& o) const {
        return src_ip==o.src_ip && dst_ip==o.dst_ip &&
               src_port==o.src_port && dst_port==o.dst_port;
    }
};

struct ConnKeyHash {
    size_t operator()(const ConnKey& k) const noexcept {
        size_t h = k.src_ip;
        h ^= k.dst_ip   * 0x9e3779b9ULL;
        h ^= k.src_port * 0x517cc1b727220a95ULL;
        h ^= k.dst_port * 0x6c62272e07bb0142ULL;
        return h;
    }
};

// TCP flags
static constexpr uint8_t TCP_FIN = 0x01;
static constexpr uint8_t TCP_SYN = 0x02;
static constexpr uint8_t TCP_RST = 0x04;
static constexpr uint8_t TCP_ACK = 0x10;

class StatefulFirewall {
    StatelessFirewall          acl_;
    std::unordered_map<ConnKey, ConnState, ConnKeyHash> conns_;

    // Normalise: always store smaller IP first so reverse
    // direction maps to same entry
    static ConnKey normalise(uint32_t sip, uint32_t dip,
                              uint16_t sp,  uint16_t dp)
    {
        if (sip < dip || (sip == dip && sp <= dp))
            return {sip, dip, sp, dp};
        return {dip, sip, dp, sp};
    }

public:
    explicit StatefulFirewall(StatelessFirewall acl)
        : acl_(std::move(acl)) {}

    bool process_tcp(uint32_t sip, uint32_t dip,
                     uint16_t sp,  uint16_t dp,
                     uint8_t  flags)
    {
        ConnKey ck = normalise(sip, dip, sp, dp);
        auto    it = conns_.find(ck);

        if (flags & TCP_RST) {
            conns_.erase(ck);
            return true;    // always allow RST through
        }

        if (flags & TCP_SYN && !(flags & TCP_ACK)) {
            // New connection attempt — check ACL
            if (!acl_.allow(sip, dip, sp, dp, 6)) return false;
            conns_[ck] = ConnState::SYN_SENT;
            return true;
        }

        if (it == conns_.end()) return false; // no matching state

        if (flags & TCP_FIN) {
            it->second = ConnState::FIN_WAIT;
            return true;
        }

        if (flags & TCP_ACK) {
            if (it->second == ConnState::SYN_SENT)
                it->second = ConnState::ESTABLISHED;
            return true;
        }

        return it->second == ConnState::ESTABLISHED;
    }

    size_t active_connections() const { return conns_.size(); }
};

// ─────────────────────────────────────────────
//  Builder helpers
// ─────────────────────────────────────────────

static uint32_t ip(const char* s) {
    unsigned a,b,c,d;
    std::sscanf(s,"%u.%u.%u.%u",&a,&b,&c,&d);
    return (a<<24)|(b<<16)|(c<<8)|d;
}

static uint32_t prefix_mask(int pl) {
    return pl ? (~0u) << (32-pl) : 0u;
}

// ─────────────────────────────────────────────
//  Tests — stateless ACL
// ─────────────────────────────────────────────

TEST(test_acl_allow_https)
{
    StatelessFirewall fw;
    AclRule r;
    r.name    = "allow-https";
    r.dst_lo  = r.dst_hi = 443;
    r.protocol = 6;
    r.action  = RuleAction::ALLOW;
    fw.add_rule(r);

    EXPECT_TRUE (fw.allow(ip("192.168.1.5"), ip("8.8.8.8"), 54321, 443, 6));
    EXPECT_FALSE(fw.allow(ip("192.168.1.5"), ip("8.8.8.8"), 54321,  80, 6));
}

TEST(test_acl_deny_by_subnet)
{
    StatelessFirewall fw;
    AclRule deny_rfc1918;
    deny_rfc1918.name     = "block-10/8";
    deny_rfc1918.src_ip   = ip("10.0.0.0");
    deny_rfc1918.src_mask = prefix_mask(8);
    deny_rfc1918.action   = RuleAction::DENY;
    fw.add_rule(deny_rfc1918);

    AclRule allow_all;
    allow_all.name   = "allow-all";
    allow_all.action = RuleAction::ALLOW;
    fw.add_rule(allow_all);

    EXPECT_FALSE(fw.allow(ip("10.5.6.7"), ip("8.8.8.8"), 1000, 80, 6));
    EXPECT_TRUE (fw.allow(ip("172.16.0.1"), ip("8.8.8.8"), 1000, 80, 6));
}

TEST(test_acl_first_match_wins)
{
    StatelessFirewall fw;

    // Rule 1: allow SSH from trusted host
    AclRule r1;
    r1.name     = "allow-ssh-trusted";
    r1.src_ip   = ip("192.168.1.100");
    r1.src_mask = 0xFFFFFFFF;
    r1.dst_lo   = r1.dst_hi = 22;
    r1.protocol = 6;
    r1.action   = RuleAction::ALLOW;
    fw.add_rule(r1);

    // Rule 2: deny SSH from everyone else
    AclRule r2;
    r2.name     = "deny-ssh";
    r2.dst_lo   = r2.dst_hi = 22;
    r2.protocol = 6;
    r2.action   = RuleAction::DENY;
    fw.add_rule(r2);

    EXPECT_TRUE (fw.allow(ip("192.168.1.100"), ip("10.0.0.1"), 1234, 22, 6));
    EXPECT_FALSE(fw.allow(ip("192.168.1.200"), ip("10.0.0.1"), 1234, 22, 6));
}

TEST(test_acl_protocol_wildcard)
{
    StatelessFirewall fw;
    AclRule r;
    r.name    = "allow-dns";
    r.dst_lo  = r.dst_hi = 53;
    r.protocol = 0;   // any protocol
    r.action  = RuleAction::ALLOW;
    fw.add_rule(r);

    EXPECT_TRUE(fw.allow(ip("1.2.3.4"), ip("8.8.8.8"), 1000, 53, 17)); // UDP
    EXPECT_TRUE(fw.allow(ip("1.2.3.4"), ip("8.8.8.8"), 1000, 53,  6)); // TCP
}

TEST(test_acl_port_range)
{
    StatelessFirewall fw;
    AclRule r;
    r.name    = "allow-ephemeral";
    r.src_lo  = 1024;
    r.src_hi  = 65535;
    r.protocol = 6;
    r.action  = RuleAction::ALLOW;
    fw.add_rule(r);

    EXPECT_TRUE (fw.allow(ip("1.1.1.1"), ip("2.2.2.2"), 50000, 443, 6));
    EXPECT_FALSE(fw.allow(ip("1.1.1.1"), ip("2.2.2.2"),   80,  443, 6)); // src port < 1024
}

TEST(test_acl_hit_counters)
{
    StatelessFirewall fw;
    AclRule r;
    r.name    = "allow-http";
    r.dst_lo  = r.dst_hi = 80;
    r.protocol = 6;
    r.action  = RuleAction::ALLOW;
    fw.add_rule(r);

    for (int i = 0; i < 5; ++i)
        fw.allow(ip("1.2.3.4"), ip("5.6.7.8"), 10000+i, 80, 6);

    EXPECT_EQ(fw.rule_count(),    1u);
    EXPECT_EQ(fw.total_packets(), 5u);
}

// ─────────────────────────────────────────────
//  Tests — stateful firewall
// ─────────────────────────────────────────────

TEST(test_stateful_tcp_handshake)
{
    StatelessFirewall acl;
    AclRule r;
    r.name     = "allow-https-out";
    r.dst_lo   = r.dst_hi = 443;
    r.protocol = 6;
    r.action   = RuleAction::ALLOW;
    acl.add_rule(r);

    StatefulFirewall sfw(acl);

    uint32_t client = ip("192.168.1.5");
    uint32_t server = ip("1.2.3.4");

    // SYN — new connection
    EXPECT_TRUE(sfw.process_tcp(client, server, 12345, 443, TCP_SYN));
    EXPECT_EQ  (sfw.active_connections(), 1u);

    // SYN-ACK (server → client, reverse direction)
    EXPECT_TRUE(sfw.process_tcp(server, client, 443, 12345, TCP_SYN|TCP_ACK));

    // ACK
    EXPECT_TRUE(sfw.process_tcp(client, server, 12345, 443, TCP_ACK));

    // Data
    EXPECT_TRUE(sfw.process_tcp(client, server, 12345, 443, TCP_ACK));

    // FIN
    EXPECT_TRUE(sfw.process_tcp(client, server, 12345, 443, TCP_FIN|TCP_ACK));
}

TEST(test_stateful_blocks_unsolicited)
{
    StatelessFirewall acl;
    // No rules — default deny
    StatefulFirewall sfw(acl);

    // Inbound SYN to port 443 — no allow rule → blocked
    EXPECT_FALSE(sfw.process_tcp(
        ip("1.2.3.4"), ip("192.168.1.5"), 54321, 443, TCP_SYN));
    EXPECT_EQ(sfw.active_connections(), 0u);
}

TEST(test_stateful_rst_clears_state)
{
    StatelessFirewall acl;
    AclRule r; r.name="allow-all"; r.action=RuleAction::ALLOW;
    acl.add_rule(r);
    StatefulFirewall sfw(acl);

    uint32_t c = ip("10.0.0.1"), s = ip("10.0.0.2");
    sfw.process_tcp(c, s, 1000, 80, TCP_SYN);
    EXPECT_EQ(sfw.active_connections(), 1u);

    sfw.process_tcp(c, s, 1000, 80, TCP_RST);
    EXPECT_EQ(sfw.active_connections(), 0u);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 07: Firewall Rule Engine ===\n\n";

    StatelessFirewall fw;

    auto add = [&](const char* name,
                   uint16_t dport, uint8_t proto,
                   RuleAction action) {
        AclRule r;
        r.name     = name;
        r.dst_lo   = r.dst_hi = dport;
        r.protocol = proto;
        r.action   = action;
        fw.add_rule(r);
    };

    add("allow-https", 443, 6, RuleAction::ALLOW);
    add("allow-http",   80, 6, RuleAction::ALLOW);
    add("allow-dns",    53,17, RuleAction::ALLOW);
    add("allow-ssh",    22, 6, RuleAction::ALLOW);

    // Test packets
    struct Pkt { const char* src; const char* dst; uint16_t sp,dp; uint8_t p; };
    Pkt pkts[] = {
        {"192.168.1.1","8.8.8.8",    54321, 443,  6},
        {"192.168.1.2","8.8.8.8",    54322,  80,  6},
        {"192.168.1.3","8.8.8.8",    54323,  53, 17},
        {"192.168.1.4","10.0.0.1",   54324,8080,  6},  // blocked
    };

    std::printf("  %-22s %-6s %-6s  %s\n","Dst:Port","Proto","Action","Rule");
    for (auto& p : pkts) {
        bool ok = fw.allow(ip(p.src),ip(p.dst),p.sp,p.dp,p.p);
        std::printf("  %s:%-5u %s  %s\n",
                    p.dst, p.dp,
                    p.p==6?"TCP ":"UDP ",
                    ok ? "ALLOW" : "DENY");
    }
    std::printf("\n");
    fw.dump_stats();
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
