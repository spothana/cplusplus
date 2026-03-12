/**
 * Example 08 — SD-WAN WAN Link Selector
 *
 * Covers:
 *   • Multi-link path selection based on SLA policy
 *   • Exponential Moving Average (EMA) for link quality
 *   • Per-application SLA thresholds
 *   • Link failover and fallback logic
 *   • Probing / BFD-style dead-peer detection
 *
 * SD-WAN relevance:
 *   This is the core "intelligence" of SD-WAN.
 *   Versa VOS continuously probes all WAN links
 *   and steers each application to the best path.
 */

#include "network_common.h"
#include <vector>
#include <string>
#include <cstdio>
#include <cmath>
#include <limits>
#include <algorithm>
#include <chrono>
#include <thread>
#include <atomic>
#include <mutex>

// ─────────────────────────────────────────────
//  WAN link descriptor
// ─────────────────────────────────────────────

enum class LinkState { UP, DEGRADED, DOWN };

struct WANLink {
    std::string name;
    uint32_t    bandwidth_mbps  = 0;
    int         cost            = 1;    // relative dollar cost
    bool        is_metered      = false;

    // Live quality metrics (EMA-smoothed)
    double   latency_ms  = 0.0;
    double   loss_pct    = 0.0;
    double   jitter_ms   = 0.0;
    uint32_t bandwidth_avail_mbps = 0;

    LinkState state       = LinkState::DOWN;
    uint64_t  probe_seq   = 0;
    uint64_t  probe_ack   = 0;
    uint64_t  last_probe_ms = 0;

    // EMA smoothing coefficient  (0 < alpha < 1)
    // alpha=0.2 → slow to react but stable
    static constexpr double EMA_ALPHA = 0.2;

    void update_quality(double new_latency,
                         double new_loss,
                         double new_jitter)
    {
        latency_ms = latency_ms * (1.0 - EMA_ALPHA)
                   + new_latency * EMA_ALPHA;
        loss_pct   = loss_pct   * (1.0 - EMA_ALPHA)
                   + new_loss   * EMA_ALPHA;
        jitter_ms  = jitter_ms  * (1.0 - EMA_ALPHA)
                   + new_jitter * EMA_ALPHA;
        update_state();
    }

    void force_quality(double lat, double loss, double jit) {
        latency_ms = lat;
        loss_pct   = loss;
        jitter_ms  = jit;
        update_state();
    }

private:
    void update_state() {
        if (loss_pct > 20.0 || latency_ms > 2000.0)
            state = LinkState::DOWN;
        else if (loss_pct > 5.0 || latency_ms > 500.0)
            state = LinkState::DEGRADED;
        else
            state = LinkState::UP;
    }
};

// ─────────────────────────────────────────────
//  Per-application SLA policy
// ─────────────────────────────────────────────

enum class AppClass : uint8_t {
    VOICE = 0, VIDEO, CRITICAL, INTERACTIVE, BULK, DEFAULT
};

const char* app_class_name(AppClass a) {
    switch(a) {
        case AppClass::VOICE:       return "VOICE";
        case AppClass::VIDEO:       return "VIDEO";
        case AppClass::CRITICAL:    return "CRITICAL";
        case AppClass::INTERACTIVE: return "INTERACTIVE";
        case AppClass::BULK:        return "BULK";
        default:                    return "DEFAULT";
    }
}

struct SLAPolicy {
    AppClass app_class;
    double   max_latency_ms;
    double   max_loss_pct;
    double   max_jitter_ms;
    uint8_t  preferred_link_idx;  // preferred if meets SLA, 255=any
    bool     allow_fallback;      // allow non-preferred if preferred fails
};

// ─────────────────────────────────────────────
//  Link selection result
// ─────────────────────────────────────────────

struct SelectResult {
    int         link_idx;       // -1 = no path available
    std::string reason;
    bool        is_fallback;
};

// ─────────────────────────────────────────────
//  SD-WAN Path Selector
// ─────────────────────────────────────────────

class SDWANSelector {
    std::vector<WANLink>   links_;
    std::vector<SLAPolicy> policies_;

    // Default SLA table
    void init_default_policies() {
        policies_ = {
            {AppClass::VOICE,       150, 1.0,  30,  0, true },
            {AppClass::VIDEO,       300, 2.0,  50,  0, true },
            {AppClass::CRITICAL,    100, 0.1,  10,  0, true },
            {AppClass::INTERACTIVE, 200, 1.0,  50,  1, true },
            {AppClass::BULK,        999, 5.0, 999,  2, true },
            {AppClass::DEFAULT,     500, 3.0, 200,255, true },
        };
    }

    bool link_meets_sla(const WANLink& link,
                         const SLAPolicy& sla) const
    {
        if (link.state == LinkState::DOWN)     return false;
        if (link.latency_ms > sla.max_latency_ms) return false;
        if (link.loss_pct   > sla.max_loss_pct)   return false;
        if (link.jitter_ms  > sla.max_jitter_ms)  return false;
        return true;
    }

    const SLAPolicy* find_policy(AppClass app) const {
        for (const auto& p : policies_)
            if (p.app_class == app) return &p;
        return &policies_.back();  // DEFAULT
    }

public:
    SDWANSelector() { init_default_policies(); }

    int add_link(WANLink link) {
        int idx = static_cast<int>(links_.size());
        links_.push_back(std::move(link));
        return idx;
    }

    void update_link(int idx, double lat, double loss, double jit) {
        if (idx >= 0 && idx < (int)links_.size())
            links_[idx].update_quality(lat, loss, jit);
    }

    void force_link_quality(int idx, double lat, double loss, double jit) {
        if (idx >= 0 && idx < (int)links_.size())
            links_[idx].force_quality(lat, loss, jit);
    }

    SelectResult select(AppClass app) const {
        const SLAPolicy* sla = find_policy(app);

        // 1. Try preferred link first
        if (sla->preferred_link_idx < links_.size()) {
            const WANLink& pref = links_[sla->preferred_link_idx];
            if (link_meets_sla(pref, *sla)) {
                return {static_cast<int>(sla->preferred_link_idx),
                        "preferred link meets SLA", false};
            }
        }

        if (!sla->allow_fallback)
            return {-1, "preferred link degraded, fallback disabled", false};

        // 2. Find best fallback (lowest latency among qualifying links)
        int    best_idx = -1;
        double best_lat = std::numeric_limits<double>::max();

        for (int i = 0; i < (int)links_.size(); ++i) {
            if (i == sla->preferred_link_idx) continue;
            if (!link_meets_sla(links_[i], *sla)) continue;
            if (links_[i].latency_ms < best_lat) {
                best_lat = links_[i].latency_ms;
                best_idx = i;
            }
        }

        if (best_idx >= 0)
            return {best_idx,
                    "fallback: " + links_[best_idx].name, true};

        // 3. Last resort: any UP link
        for (int i = 0; i < (int)links_.size(); ++i)
            if (links_[i].state != LinkState::DOWN)
                return {i, "last-resort: " + links_[i].name, true};

        return {-1, "no path available", false};
    }

    const WANLink& link(int idx) const { return links_.at(idx); }
    int link_count() const { return static_cast<int>(links_.size()); }

    void dump_links() const {
        std::printf("  %-12s  %-10s  Lat(ms)  Loss%%  Jitter  State\n",
                    "Link", "BW(Mbps)");
        for (const auto& l : links_) {
            const char* st = l.state == LinkState::UP       ? "UP"      :
                             l.state == LinkState::DEGRADED ? "DEGRADED": "DOWN";
            std::printf("  %-12s  %-10u  %7.1f  %5.2f  %6.1f  %s\n",
                        l.name.c_str(), l.bandwidth_mbps,
                        l.latency_ms, l.loss_pct, l.jitter_ms, st);
        }
    }
};

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

static SDWANSelector make_test_selector() {
    SDWANSelector sel;
    WANLink mpls;  mpls.name="MPLS";      mpls.bandwidth_mbps=100; mpls.cost=3;
    WANLink bb;    bb.name="Broadband";   bb.bandwidth_mbps=500;   bb.cost=1;
    WANLink lte;   lte.name="LTE";        lte.bandwidth_mbps=50;   lte.cost=2; lte.is_metered=true;
    sel.add_link(mpls);  // idx 0
    sel.add_link(bb);    // idx 1
    sel.add_link(lte);   // idx 2
    return sel;
}

TEST(test_voice_prefers_mpls_when_good)
{
    auto sel = make_test_selector();
    sel.force_link_quality(0,  20, 0.1,  5);  // MPLS: great
    sel.force_link_quality(1, 100, 0.5, 20);  // BB:   ok
    sel.force_link_quality(2, 200, 1.0, 40);  // LTE:  ok

    auto r = sel.select(AppClass::VOICE);
    EXPECT_EQ(r.link_idx, 0);           // MPLS preferred for voice
    EXPECT_FALSE(r.is_fallback);
}

TEST(test_voice_falls_back_when_mpls_bad)
{
    auto sel = make_test_selector();
    sel.force_link_quality(0, 500, 5.0, 100); // MPLS: degraded
    sel.force_link_quality(1,  50, 0.1,  10); // BB:   good
    sel.force_link_quality(2, 200, 1.0,  40); // LTE:  ok

    auto r = sel.select(AppClass::VOICE);
    EXPECT_EQ(r.link_idx, 1);           // fallback to BB
    EXPECT_TRUE(r.is_fallback);
}

TEST(test_bulk_goes_to_lte_when_set_as_preferred)
{
    SDWANSelector sel;
    WANLink mpls; mpls.name="MPLS"; mpls.bandwidth_mbps=100;
    WANLink lte;  lte.name="LTE";   lte.bandwidth_mbps=50;
    sel.add_link(mpls); // 0
    sel.add_link(lte);  // 1
    sel.force_link_quality(0, 10, 0.0, 2);
    sel.force_link_quality(1, 80, 0.5, 20);
    // BULK preferred idx is 2 but we only have 2 links,
    // so it falls back — just verify a valid link is returned
    auto r = sel.select(AppClass::BULK);
    EXPECT_TRUE(r.link_idx >= 0);
}

TEST(test_no_path_when_all_down)
{
    auto sel = make_test_selector();
    // All links extremely bad → DOWN
    for (int i = 0; i < 3; ++i)
        sel.force_link_quality(i, 5000, 50.0, 500);

    auto r = sel.select(AppClass::VOICE);
    EXPECT_EQ(r.link_idx, -1);
}

TEST(test_ema_smoothing)
{
    SDWANSelector sel;
    WANLink l; l.name="test"; l.bandwidth_mbps=100;
    sel.add_link(l);
    sel.force_link_quality(0, 100.0, 0.0, 0.0);

    // Feed many good measurements — should converge toward good
    for (int i = 0; i < 50; ++i)
        sel.update_link(0, 10.0, 0.0, 1.0);

    // After 50 updates with alpha=0.2, EMA should be close to 10
    EXPECT_TRUE(sel.link(0).latency_ms < 30.0);
}

TEST(test_critical_strict_sla)
{
    auto sel = make_test_selector();
    // MPLS slightly over critical SLA (max 100ms)
    sel.force_link_quality(0, 110, 0.0, 5);
    // BB well within critical SLA
    sel.force_link_quality(1,  50, 0.0, 5);
    sel.force_link_quality(2, 200, 0.0, 5);

    auto r = sel.select(AppClass::CRITICAL);
    // preferred (0) fails SLA → fallback to BB (1)
    EXPECT_EQ(r.link_idx, 1);
    EXPECT_TRUE(r.is_fallback);
}

TEST(test_degraded_state_does_not_break_fallback)
{
    auto sel = make_test_selector();
    sel.force_link_quality(0, 600, 6.0, 50);   // DEGRADED
    sel.force_link_quality(1,  80, 0.5, 15);   // UP
    sel.force_link_quality(2, 150, 1.0, 30);   // UP

    auto r = sel.select(AppClass::VIDEO);
    EXPECT_TRUE(r.link_idx >= 0);
    EXPECT_NE  (r.link_idx, 0);  // not the degraded link
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 08: SD-WAN WAN Link Selector ===\n\n";

    SDWANSelector sel;
    WANLink mpls; mpls.name="MPLS";      mpls.bandwidth_mbps=100; mpls.cost=3;
    WANLink bb;   bb.name="Broadband";   bb.bandwidth_mbps=500;   bb.cost=1;
    WANLink lte;  lte.name="LTE";        lte.bandwidth_mbps=50;   lte.cost=2;
    sel.add_link(mpls);
    sel.add_link(bb);
    sel.add_link(lte);

    // Scenario: MPLS is good, BB is ok, LTE is ok
    sel.force_link_quality(0,  20, 0.05,  3);
    sel.force_link_quality(1,  80, 0.50, 15);
    sel.force_link_quality(2, 180, 1.20, 35);

    std::printf("Link Quality:\n");
    sel.dump_links();
    std::printf("\nPath Selection:\n");

    AppClass apps[] = {
        AppClass::VOICE, AppClass::VIDEO, AppClass::CRITICAL,
        AppClass::INTERACTIVE, AppClass::BULK, AppClass::DEFAULT
    };
    for (auto app : apps) {
        auto r = sel.select(app);
        std::printf("  %-12s → link[%d] %-12s  (%s%s)\n",
                    app_class_name(app),
                    r.link_idx,
                    r.link_idx >= 0 ? sel.link(r.link_idx).name.c_str() : "NONE",
                    r.reason.c_str(),
                    r.is_fallback ? " [FALLBACK]" : "");
    }
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
