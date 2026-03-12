/**
 * Example 05 — Flow Table (5-Tuple Hash Map)
 *
 * Covers:
 *   • 5-tuple flow key (src_ip, dst_ip, sport, dport, proto)
 *   • Custom hash function (XOR / FNV mix)
 *   • Chained hash table with open addressing
 *   • Flow aging / timeout (LRU eviction)
 *   • Per-flow statistics
 *
 * SD-WAN relevance:
 *   Every packet processed by a Versa gateway is
 *   looked up in the flow table to apply per-flow
 *   policy (QoS, WAN link, encryption).
 */

#include "network_common.h"
#include <unordered_map>
#include <chrono>
#include <cstdio>
#include <vector>
#include <algorithm>

// ─────────────────────────────────────────────
//  Flow key
// ─────────────────────────────────────────────

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint8_t  _pad[3] = {0, 0, 0};

    bool operator==(const FlowKey& o) const {
        return src_ip   == o.src_ip   &&
               dst_ip   == o.dst_ip   &&
               src_port == o.src_port &&
               dst_port == o.dst_port &&
               protocol == o.protocol;
    }
};

// Application classification
enum class AppType : uint8_t {
    UNKNOWN = 0,
    VOICE,      // RTP, SIP  (UDP 5060, 5004)
    VIDEO,      // RTSP, H264
    WEB,        // HTTP/HTTPS
    DNS,        // UDP 53
    BULK        // FTP, backup
};

const char* app_name(AppType a) {
    switch (a) {
        case AppType::VOICE:  return "VOICE";
        case AppType::VIDEO:  return "VIDEO";
        case AppType::WEB:    return "WEB";
        case AppType::DNS:    return "DNS";
        case AppType::BULK:   return "BULK";
        default:              return "UNKNOWN";
    }
}

// ─────────────────────────────────────────────
//  Flow entry
// ─────────────────────────────────────────────

struct FlowEntry {
    FlowKey  key;
    uint64_t packets        = 0;
    uint64_t bytes          = 0;
    uint64_t created_ms     = 0;
    uint64_t last_seen_ms   = 0;
    uint8_t  wan_link       = 0;    // selected WAN link index
    AppType  app            = AppType::UNKNOWN;
    uint8_t  dscp           = 0;    // QoS marking
    bool     active         = true;
};

// ─────────────────────────────────────────────
//  Hash function
// ─────────────────────────────────────────────

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        // FNV-1a inspired mix
        size_t h = 0xcbf29ce484222325ULL;
        auto mix = [&](uint64_t v) {
            h ^= v;
            h *= 0x100000001b3ULL;
        };
        mix(k.src_ip);
        mix(k.dst_ip);
        mix((uint32_t)k.src_port << 16 | k.dst_port);
        mix(k.protocol);
        return h;
    }
};

// ─────────────────────────────────────────────
//  Flow table
// ─────────────────────────────────────────────

class FlowTable {
    using Map = std::unordered_map<FlowKey, FlowEntry, FlowKeyHash>;
    Map    table_;
    size_t max_flows_;
    size_t flow_timeout_ms_;    // idle timeout
    size_t lookups_    = 0;
    size_t hits_       = 0;
    size_t misses_     = 0;
    size_t evictions_  = 0;

    static uint64_t now_ms() {
        using namespace std::chrono;
        return duration_cast<milliseconds>(
            steady_clock::now().time_since_epoch()).count();
    }

    AppType classify(const FlowKey& k) const {
        if (k.protocol == 17) {
            if (k.dst_port == 53 || k.src_port == 53)
                return AppType::DNS;
            if (k.dst_port == 5060 || k.src_port == 5060 ||
                k.dst_port == 5004)
                return AppType::VOICE;
        }
        if (k.protocol == 6) {
            if (k.dst_port == 80  || k.dst_port == 443 ||
                k.src_port == 80  || k.src_port == 443)
                return AppType::WEB;
            if (k.dst_port == 21 || k.src_port == 21)
                return AppType::BULK;
        }
        return AppType::UNKNOWN;
    }

    uint8_t select_wan_link(AppType app) const {
        switch (app) {
            case AppType::VOICE: return 0;  // MPLS — best quality
            case AppType::VIDEO: return 0;
            case AppType::WEB:   return 1;  // broadband
            case AppType::BULK:  return 2;  // LTE / cheap
            default:             return 1;
        }
    }

    uint8_t select_dscp(AppType app) const {
        switch (app) {
            case AppType::VOICE: return 46;  // EF
            case AppType::VIDEO: return 34;  // AF41
            case AppType::WEB:   return 0;   // best effort
            default:             return 0;
        }
    }

public:
    explicit FlowTable(size_t max_flows       = 65536,
                       size_t flow_timeout_ms = 30000)
        : max_flows_(max_flows),
          flow_timeout_ms_(flow_timeout_ms) {
        table_.reserve(max_flows);
    }

    /// Look up or create a flow; returns nullptr if table is full
    FlowEntry* lookup_or_create(const FlowKey& key, size_t pkt_len) {
        ++lookups_;
        uint64_t ts = now_ms();
        auto it = table_.find(key);

        if (it != table_.end()) {
            ++hits_;
            it->second.packets++;
            it->second.bytes       += pkt_len;
            it->second.last_seen_ms = ts;
            return &it->second;
        }

        // Miss — create new flow
        ++misses_;
        if (table_.size() >= max_flows_) {
            evict_oldest();
            if (table_.size() >= max_flows_) return nullptr;
        }

        FlowEntry e{};
        e.key          = key;
        e.packets      = 1;
        e.bytes        = pkt_len;
        e.created_ms   = ts;
        e.last_seen_ms = ts;
        e.app          = classify(key);
        e.wan_link     = select_wan_link(e.app);
        e.dscp         = select_dscp(e.app);

        table_[key] = e;
        return &table_[key];
    }

    /// Remove flows idle longer than timeout
    size_t expire_idle() {
        uint64_t ts  = now_ms();
        size_t   cnt = 0;
        for (auto it = table_.begin(); it != table_.end(); ) {
            if (ts - it->second.last_seen_ms > flow_timeout_ms_) {
                it = table_.erase(it);
                ++cnt;
            } else {
                ++it;
            }
        }
        return cnt;
    }

    /// Remove the oldest (by last_seen) flow to make room
    void evict_oldest() {
        if (table_.empty()) return;
        auto oldest = table_.begin();
        for (auto it = table_.begin(); it != table_.end(); ++it)
            if (it->second.last_seen_ms < oldest->second.last_seen_ms)
                oldest = it;
        table_.erase(oldest);
        ++evictions_;
    }

    size_t size()      const { return table_.size(); }
    size_t lookups()   const { return lookups_;       }
    size_t hits()      const { return hits_;          }
    size_t misses()    const { return misses_;        }
    size_t evictions() const { return evictions_;     }

    double hit_rate() const {
        return lookups_ ? 100.0 * hits_ / lookups_ : 0.0;
    }

    void clear() { table_.clear(); }
};

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

static FlowKey make_key(uint32_t sip, uint32_t dip,
                         uint16_t sp,  uint16_t dp,
                         uint8_t  proto) {
    FlowKey k{};
    k.src_ip   = sip;   k.dst_ip   = dip;
    k.src_port = sp;    k.dst_port = dp;
    k.protocol = proto;
    return k;
}

TEST(test_flow_create_and_hit)
{
    FlowTable ft(1024, 30000);
    FlowKey k = make_key(0xC0A80101, 0x08080808, 12345, 443, 6);

    FlowEntry* e1 = ft.lookup_or_create(k, 100);
    EXPECT_NE(e1, nullptr);
    EXPECT_EQ(e1->packets, 1u);

    FlowEntry* e2 = ft.lookup_or_create(k, 200);
    EXPECT_NE(e2, nullptr);
    EXPECT_EQ(e2->packets, 2u);
    EXPECT_EQ(e2->bytes,   300u);
    EXPECT_EQ(ft.hits(),   1u);
}

TEST(test_flow_app_classification)
{
    FlowTable ft;
    // HTTPS → WEB
    auto* e = ft.lookup_or_create(
        make_key(1, 2, 1000, 443, 6), 100);
    EXPECT_EQ(static_cast<int>(e->app), static_cast<int>(AppType::WEB));
    EXPECT_EQ(e->wan_link, 1u);   // broadband

    // DNS → DNS
    auto* d = ft.lookup_or_create(
        make_key(1, 3, 2000, 53, 17), 60);
    EXPECT_EQ(static_cast<int>(d->app), static_cast<int>(AppType::DNS));

    // SIP → VOICE
    auto* v = ft.lookup_or_create(
        make_key(1, 4, 3000, 5060, 17), 200);
    EXPECT_EQ(static_cast<int>(v->app), static_cast<int>(AppType::VOICE));
    EXPECT_EQ(v->wan_link, 0u);   // MPLS
    EXPECT_EQ(v->dscp,    46u);   // EF
}

TEST(test_flow_unique_keys)
{
    FlowTable ft;
    // Same IPs different ports → different flows
    auto* a = ft.lookup_or_create(make_key(1,2,1000,80,6),  100);
    auto* b = ft.lookup_or_create(make_key(1,2,1001,80,6),  100);
    auto* c = ft.lookup_or_create(make_key(1,2,1000,443,6), 100);
    EXPECT_NE(a, b);
    EXPECT_NE(a, c);
    EXPECT_NE(b, c);
    EXPECT_EQ(ft.size(), 3u);
}

TEST(test_flow_eviction_on_full)
{
    FlowTable ft(4, 30000);
    for (int i = 0; i < 4; ++i)
        ft.lookup_or_create(make_key(i,i+1,1000,80,6), 100);
    EXPECT_EQ(ft.size(), 4u);

    // Adding a 5th should evict oldest
    ft.lookup_or_create(make_key(99,100,2000,443,6), 100);
    EXPECT_EQ(ft.size(), 4u);
    EXPECT_EQ(ft.evictions(), 1u);
}

TEST(test_hash_collision_resistance)
{
    FlowKeyHash hasher;
    // Swapped src/dst should produce different hashes
    FlowKey a = make_key(0xC0A80101, 0x08080808, 1000, 80, 6);
    FlowKey b = make_key(0x08080808, 0xC0A80101, 1000, 80, 6);
    EXPECT_NE(hasher(a), hasher(b));

    // Swapped ports should differ
    FlowKey c = make_key(1, 2, 1000, 80, 6);
    FlowKey d = make_key(1, 2, 80, 1000, 6);
    EXPECT_NE(hasher(c), hasher(d));
}

TEST(test_statistics)
{
    FlowTable ft;
    FlowKey k = make_key(1, 2, 100, 200, 6);
    ft.lookup_or_create(k, 100);  // miss
    ft.lookup_or_create(k, 100);  // hit
    ft.lookup_or_create(k, 100);  // hit

    EXPECT_EQ(ft.lookups(), 3u);
    EXPECT_EQ(ft.hits(),    2u);
    EXPECT_EQ(ft.misses(),  1u);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 05: Flow Table ===\n\n";

    FlowTable ft(65536, 30000);

    // Simulate traffic
    struct TrafficSpec { uint32_t sip, dip; uint16_t sp, dp; uint8_t proto; size_t pkts; };
    TrafficSpec traffic[] = {
        {0xC0A80101, 0x08080808, 54321, 443,  6,  100},  // HTTPS
        {0xC0A80102, 0x08080808, 54322, 53,  17,   10},  // DNS
        {0xC0A80103, 0xAC100101, 54323, 5060,17,  500},  // VoIP
        {0xC0A80104, 0x0A000001, 54324, 21,   6,   50},  // FTP
    };

    for (auto& t : traffic) {
        FlowKey k = make_key(t.sip, t.dip, t.sp, t.dp, t.proto);
        for (size_t i = 0; i < t.pkts; ++i)
            ft.lookup_or_create(k, 1000);
    }

    std::printf("Flow Table Stats:\n");
    std::printf("  Flows active:  %zu\n",  ft.size());
    std::printf("  Total lookups: %zu\n",  ft.lookups());
    std::printf("  Cache hit rate: %.1f%%\n\n", ft.hit_rate());

    PRINT_TEST_SUMMARY();
}
