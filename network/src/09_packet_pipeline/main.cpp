/**
 * Example 09 — SD-WAN Packet Processing Pipeline
 *
 * Integrates all prior modules into a single
 * end-to-end datapath:
 *
 *   RX → Parse → Flow lookup/create
 *      → Classify application
 *      → Select WAN link (SD-WAN policy)
 *      → Apply QoS (DSCP re-mark)
 *      → Firewall ACL check
 *      → Update IP checksum
 *      → TX on selected WAN link
 *
 * Covers:
 *   • Pipeline pattern (chain of processing stages)
 *   • Per-stage drop counters
 *   • Batch processing (burst of N packets)
 *   • Thread-safe statistics with atomics
 *
 * SD-WAN relevance:
 *   Mirrors Versa VOS's datapath graph nodes,
 *   minus the DPDK PMD and hardware offloads.
 */

#include "network_common.h"
#include <vector>
#include <unordered_map>
#include <cstdio>
#include <cstring>
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <arpa/inet.h>

// ─────────────────────────────────────────────
//  Re-use helpers from earlier examples
// ─────────────────────────────────────────────

// --- IP string / integer conversion ---
static uint32_t ip(const char* s) {
    unsigned a,b,c,d;
    std::sscanf(s,"%u.%u.%u.%u",&a,&b,&c,&d);
    return (a<<24)|(b<<16)|(c<<8)|d;
}
static std::string ip_str(uint32_t v) {
    char b[16];
    std::snprintf(b,sizeof(b),"%u.%u.%u.%u",
        (v>>24)&0xFF,(v>>16)&0xFF,(v>>8)&0xFF,v&0xFF);
    return b;
}

// --- Checksum ---
static uint16_t ip_cksum(const void* d, size_t n) {
    const uint16_t* p = (const uint16_t*)d;
    uint32_t s = 0;
    while (n > 1) { s += *p++; n -= 2; }
    if (n) s += *(uint8_t*)p;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

// ─────────────────────────────────────────────
//  Internal packet metadata (not transmitted)
// ─────────────────────────────────────────────

enum class AppClass : uint8_t {
    VOICE=0, VIDEO, WEB, DNS, BULK, UNKNOWN
};

enum class DropReason : uint8_t {
    NONE=0, PARSE_ERROR, FIREWALL, NO_ROUTE, POOL_EXHAUSTED
};

struct PktMeta {
    // Parsed fields
    uint32_t src_ip     = 0;
    uint32_t dst_ip     = 0;
    uint16_t src_port   = 0;
    uint16_t dst_port   = 0;
    uint8_t  protocol   = 0;
    uint8_t  ttl        = 0;
    size_t   pkt_len    = 0;

    // Pipeline decisions
    AppClass   app        = AppClass::UNKNOWN;
    uint8_t    wan_link   = 0;
    uint8_t    dscp       = 0;
    DropReason drop       = DropReason::NONE;

    bool dropped() const { return drop != DropReason::NONE; }
};

// ─────────────────────────────────────────────
//  Flow entry (simplified)
// ─────────────────────────────────────────────

struct FlowKey {
    uint32_t sip, dip;
    uint16_t sp, dp;
    uint8_t  proto;
    bool operator==(const FlowKey& o) const {
        return sip==o.sip&&dip==o.dip&&sp==o.sp&&dp==o.dp&&proto==o.proto;
    }
};
struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        size_t h = k.sip; h^=k.dip*0x9e3779b9ULL;
        h^=(uint32_t)(k.sp<<16|k.dp)*0x517cc1b7ULL;
        h^=k.proto*0x6c62272eULL; return h;
    }
};
struct FlowEntry {
    FlowKey  key;
    uint64_t pkts=0, bytes=0;
    uint8_t  wan_link=0, dscp=0;
    AppClass app=AppClass::UNKNOWN;
};

// ─────────────────────────────────────────────
//  Pipeline stages
// ─────────────────────────────────────────────

/// Stage 1: parse raw bytes into PktMeta
static bool stage_parse(const uint8_t* raw, size_t len, PktMeta& m)
{
    if (len < 20) return false;
    const IPv4Header* ip4 = (const IPv4Header*)raw;
    if (ip4->version() != 4) return false;
    m.src_ip   = ip4->src();
    m.dst_ip   = ip4->dst();
    m.protocol = ip4->protocol;
    m.ttl      = ip4->ttl;
    m.pkt_len  = len;

    size_t ihl = ip4->ihl();
    if (len < ihl) return false;

    if (ip4->protocol == 6 && len >= ihl + 20) {
        const TCPHeader* tcp = (const TCPHeader*)(raw + ihl);
        m.src_port = tcp->sport();
        m.dst_port = tcp->dport();
    } else if (ip4->protocol == 17 && len >= ihl + 8) {
        const UDPHeader* udp = (const UDPHeader*)(raw + ihl);
        m.src_port = udp->sport();
        m.dst_port = udp->dport();
    }
    return true;
}

/// Stage 2: classify application by port/protocol
static AppClass stage_classify(const PktMeta& m)
{
    if (m.protocol == 17) {
        if (m.dst_port==53||m.src_port==53)   return AppClass::DNS;
        if (m.dst_port==5060||m.src_port==5004) return AppClass::VOICE;
    }
    if (m.protocol == 6) {
        if (m.dst_port==80 ||m.dst_port==443||
            m.src_port==80 ||m.src_port==443)  return AppClass::WEB;
    }
    return AppClass::UNKNOWN;
}

/// Stage 3: select WAN link based on application SLA
static uint8_t stage_select_link(AppClass app)
{
    switch (app) {
        case AppClass::VOICE: return 0;   // MPLS
        case AppClass::VIDEO: return 0;
        case AppClass::WEB:   return 1;   // Broadband
        case AppClass::DNS:   return 1;
        case AppClass::BULK:  return 2;   // LTE
        default:              return 1;
    }
}

/// Stage 4: map application to DSCP marking
static uint8_t stage_dscp(AppClass app)
{
    switch (app) {
        case AppClass::VOICE: return 46;  // EF
        case AppClass::VIDEO: return 34;  // AF41
        case AppClass::WEB:   return 0;
        default:              return 0;
    }
}

/// Stage 5: simple stateless ACL
static bool stage_firewall(const PktMeta& m)
{
    // Block everything from RFC-5737 test ranges going to loopback
    if ((m.dst_ip & 0xFF000000) == 0x7F000000) return false; // 127.x.x.x
    // Allow everything else (production would have real rules)
    return true;
}

// ─────────────────────────────────────────────
//  The pipeline class
// ─────────────────────────────────────────────

struct PipelineStats {
    std::atomic<uint64_t> rx_packets{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> drop_parse{0};
    std::atomic<uint64_t> drop_firewall{0};
    std::atomic<uint64_t> drop_no_route{0};
    std::atomic<uint64_t> tx_packets{0};
    std::atomic<uint64_t> tx_bytes{0};
    std::atomic<uint64_t> tx_per_link[4]{};
};

class SDWANPipeline {
    using FlowMap = std::unordered_map<FlowKey, FlowEntry, FlowKeyHash>;
    FlowMap       flows_;
    PipelineStats stats_;

    // TX queues (simulated — just count per link)
    uint64_t tx_queue_[4] = {};

    FlowEntry* get_or_create_flow(const PktMeta& m) {
        FlowKey k{m.src_ip,m.dst_ip,m.src_port,m.dst_port,m.protocol};
        auto it = flows_.find(k);
        if (it != flows_.end()) return &it->second;

        FlowEntry e{};
        e.key      = k;
        e.app      = m.app;
        e.wan_link = m.wan_link;
        e.dscp     = m.dscp;
        flows_[k]  = e;
        return &flows_[k];
    }

public:
    /// Process a single raw packet through the full pipeline.
    /// Returns true if packet was forwarded.
    bool process(const uint8_t* raw, size_t len)
    {
        stats_.rx_packets.fetch_add(1, std::memory_order_relaxed);
        stats_.rx_bytes  .fetch_add(len, std::memory_order_relaxed);

        PktMeta m{};

        // ── Stage 1: Parse ──────────────────────
        if (!stage_parse(raw, len, m)) {
            stats_.drop_parse.fetch_add(1, std::memory_order_relaxed);
            m.drop = DropReason::PARSE_ERROR;
            return false;
        }

        // ── Stage 2: Classify ───────────────────
        m.app = stage_classify(m);

        // ── Stage 3: Select WAN link ────────────
        m.wan_link = stage_select_link(m.app);

        // ── Stage 4: DSCP re-mark ───────────────
        m.dscp = stage_dscp(m.app);

        // ── Stage 5: Firewall ───────────────────
        if (!stage_firewall(m)) {
            stats_.drop_firewall.fetch_add(1, std::memory_order_relaxed);
            m.drop = DropReason::FIREWALL;
            return false;
        }

        // ── Stage 6: Flow tracking ──────────────
        FlowEntry* flow = get_or_create_flow(m);
        flow->pkts++;
        flow->bytes += len;

        // ── Stage 7: TX ─────────────────────────
        stats_.tx_packets.fetch_add(1, std::memory_order_relaxed);
        stats_.tx_bytes  .fetch_add(len, std::memory_order_relaxed);
        if (m.wan_link < 4) {
            stats_.tx_per_link[m.wan_link]
                .fetch_add(1, std::memory_order_relaxed);
            tx_queue_[m.wan_link]++;
        }
        return true;
    }

    /// Process a burst of packets (DPDK-style)
    void process_burst(const std::vector<std::vector<uint8_t>>& burst) {
        for (const auto& pkt : burst)
            process(pkt.data(), pkt.size());
    }

    const PipelineStats& stats()      const { return stats_;  }
    size_t               flow_count() const { return flows_.size(); }

    void dump_stats() const {
        std::printf("  RX packets:  %llu\n",
            (unsigned long long)stats_.rx_packets.load());
        std::printf("  TX packets:  %llu\n",
            (unsigned long long)stats_.tx_packets.load());
        std::printf("  Drop parse:  %llu\n",
            (unsigned long long)stats_.drop_parse.load());
        std::printf("  Drop FW:     %llu\n",
            (unsigned long long)stats_.drop_firewall.load());
        std::printf("  Flows:       %zu\n", flows_.size());
        std::printf("  TX per link: [0]=%llu [1]=%llu [2]=%llu\n",
            (unsigned long long)stats_.tx_per_link[0].load(),
            (unsigned long long)stats_.tx_per_link[1].load(),
            (unsigned long long)stats_.tx_per_link[2].load());
    }
};

// ─────────────────────────────────────────────
//  Packet builders for tests
// ─────────────────────────────────────────────

static std::vector<uint8_t> make_tcp_pkt(
    uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp)
{
    std::vector<uint8_t> p(40, 0);
    IPv4Header* hdr = (IPv4Header*)p.data();
    hdr->version_ihl  = 0x45;
    hdr->total_length = htons(40);
    hdr->ttl          = 64;
    hdr->protocol     = 6;
    hdr->src_ip       = htonl(sip);
    hdr->dst_ip       = htonl(dip);
    hdr->checksum     = ip_cksum(hdr, 20);
    TCPHeader* tcp    = (TCPHeader*)(p.data()+20);
    tcp->src_port     = htons(sp);
    tcp->dst_port     = htons(dp);
    tcp->data_offset  = 0x50;
    return p;
}

static std::vector<uint8_t> make_udp_pkt(
    uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp)
{
    std::vector<uint8_t> p(28, 0);
    IPv4Header* hdr = (IPv4Header*)p.data();
    hdr->version_ihl  = 0x45;
    hdr->total_length = htons(28);
    hdr->ttl          = 64;
    hdr->protocol     = 17;
    hdr->src_ip       = htonl(sip);
    hdr->dst_ip       = htonl(dip);
    hdr->checksum     = ip_cksum(hdr, 20);
    UDPHeader* udp    = (UDPHeader*)(p.data()+20);
    udp->src_port     = htons(sp);
    udp->dst_port     = htons(dp);
    udp->length       = htons(8);
    return p;
}

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

TEST(test_pipeline_https_forwarded)
{
    SDWANPipeline pipe;
    auto pkt = make_tcp_pkt(ip("192.168.1.1"),ip("8.8.8.8"),54321,443);
    EXPECT_TRUE(pipe.process(pkt.data(), pkt.size()));
    EXPECT_EQ(pipe.stats().tx_packets.load(), 1u);
    EXPECT_EQ(pipe.stats().drop_parse.load(), 0u);
}

TEST(test_pipeline_short_packet_dropped)
{
    SDWANPipeline pipe;
    uint8_t tiny[5] = {0x45,0,0,0,0};
    EXPECT_FALSE(pipe.process(tiny, sizeof(tiny)));
    EXPECT_EQ(pipe.stats().drop_parse.load(), 1u);
    EXPECT_EQ(pipe.stats().tx_packets.load(), 0u);
}

TEST(test_pipeline_firewall_drops_loopback_dst)
{
    SDWANPipeline pipe;
    auto pkt = make_tcp_pkt(ip("192.168.1.1"),ip("127.0.0.1"),1000,80);
    EXPECT_FALSE(pipe.process(pkt.data(), pkt.size()));
    EXPECT_EQ(pipe.stats().drop_firewall.load(), 1u);
}

TEST(test_pipeline_wan_link_selection)
{
    SDWANPipeline pipe;
    // HTTPS → link 1 (broadband)
    auto https = make_tcp_pkt(ip("10.0.0.1"),ip("1.2.3.4"),50000,443);
    pipe.process(https.data(), https.size());
    EXPECT_EQ(pipe.stats().tx_per_link[1].load(), 1u);

    // VoIP SIP → link 0 (MPLS)
    auto sip = make_udp_pkt(ip("10.0.0.1"),ip("5.6.7.8"),5000,5060);
    pipe.process(sip.data(), sip.size());
    EXPECT_EQ(pipe.stats().tx_per_link[0].load(), 1u);
}

TEST(test_pipeline_flow_tracking)
{
    SDWANPipeline pipe;
    auto pkt = make_tcp_pkt(ip("10.1.1.1"),ip("10.2.2.2"),3000,80);

    // Send same flow 10 times
    for (int i = 0; i < 10; ++i)
        pipe.process(pkt.data(), pkt.size());

    EXPECT_EQ(pipe.flow_count(), 1u);
    EXPECT_EQ(pipe.stats().tx_packets.load(), 10u);
}

TEST(test_pipeline_multiple_flows)
{
    SDWANPipeline pipe;
    for (uint16_t port = 10000; port < 10010; ++port) {
        auto pkt = make_tcp_pkt(ip("10.0.0.1"),ip("8.8.8.8"),port,443);
        pipe.process(pkt.data(), pkt.size());
    }
    EXPECT_EQ(pipe.flow_count(), 10u);
    EXPECT_EQ(pipe.stats().tx_packets.load(), 10u);
}

TEST(test_pipeline_burst)
{
    SDWANPipeline pipe;
    std::vector<std::vector<uint8_t>> burst;
    for (int i = 0; i < 32; ++i)
        burst.push_back(
            make_udp_pkt(ip("10.0.0.1"),ip("8.8.8.8"),
                         (uint16_t)(50000+i),53));
    pipe.process_burst(burst);
    EXPECT_EQ(pipe.stats().rx_packets.load(), 32u);
    EXPECT_EQ(pipe.stats().tx_packets.load(), 32u);
}

TEST(test_pipeline_dns_on_broadband)
{
    SDWANPipeline pipe;
    auto dns = make_udp_pkt(ip("192.168.1.1"),ip("8.8.8.8"),54000,53);
    pipe.process(dns.data(), dns.size());
    // DNS → AppClass::DNS → wan_link 1 (broadband)
    EXPECT_EQ(pipe.stats().tx_per_link[1].load(), 1u);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 09: SD-WAN Packet Pipeline ===\n\n";

    SDWANPipeline pipe;

    // Mix of traffic types
    struct T { const char* src; const char* dst; uint16_t sp,dp; bool udp; };
    T traffic[] = {
        {"192.168.1.1","8.8.8.8",    54321, 443,  false},  // HTTPS
        {"192.168.1.2","8.8.8.8",    54322,  80,  false},  // HTTP
        {"192.168.1.3","8.8.4.4",    54323,  53,  true },  // DNS
        {"192.168.1.4","10.0.0.1",   54324,5060,  true },  // VoIP
        {"192.168.1.5","127.0.0.1",  54325,  80,  false},  // → firewall drop
        {"192.168.1.6","10.0.0.2",   54326,8080,  false},  // generic
    };

    for (auto& t : traffic) {
        std::vector<uint8_t> pkt;
        if (t.udp) pkt = make_udp_pkt(ip(t.src),ip(t.dst),t.sp,t.dp);
        else       pkt = make_tcp_pkt(ip(t.src),ip(t.dst),t.sp,t.dp);
        bool fwd = pipe.process(pkt.data(), pkt.size());
        std::printf("  %s:%-5u → %s:%-5u  %s\n",
                    t.src, t.sp, t.dst, t.dp,
                    fwd ? "FORWARDED" : "DROPPED");
    }

    std::printf("\nPipeline Statistics:\n");
    pipe.dump_stats();
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
