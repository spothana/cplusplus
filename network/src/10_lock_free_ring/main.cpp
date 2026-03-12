/**
 * Example 10 — Lock-Free MPMC Ring Buffer
 *
 * Covers:
 *   • Multi-Producer / Multi-Consumer ring buffer
 *   • C++11 atomics with precise memory ordering
 *   • Cache-line padding to prevent false sharing
 *   • Throughput benchmarking
 *   • Comparison: mutex ring vs lock-free ring
 *
 * SD-WAN relevance:
 *   DPDK rte_ring is an MPMC ring used to pass
 *   packets between RSS queues and worker cores.
 *   This is a portable C++ implementation of the
 *   same algorithm (Dmitry Vyukov's design).
 */

#include "network_common.h"
#include <atomic>
#include <thread>
#include <vector>
#include <mutex>
#include <cstdio>
#include <chrono>
#include <numeric>
#include <cstring>
#include <cassert>

// ─────────────────────────────────────────────
//  Mutex-based ring (baseline, for comparison)
// ─────────────────────────────────────────────

template<typename T, size_t SIZE>
class MutexRing {
    static_assert((SIZE & (SIZE-1)) == 0, "must be power of 2");
    T               buf_[SIZE];
    size_t          head_ = 0;
    size_t          tail_ = 0;
    mutable std::mutex mtx_;

public:
    bool push(const T& v) {
        std::lock_guard<std::mutex> g(mtx_);
        if (tail_ - head_ >= SIZE) return false;
        buf_[tail_++ & (SIZE-1)] = v;
        return true;
    }
    bool pop(T& v) {
        std::lock_guard<std::mutex> g(mtx_);
        if (head_ == tail_) return false;
        v = buf_[head_++ & (SIZE-1)];
        return true;
    }
    bool empty() const {
        std::lock_guard<std::mutex> g(mtx_);
        return head_ == tail_;
    }
};

// ─────────────────────────────────────────────
//  Lock-free MPMC ring (Dmitry Vyukov's design)
//
//  Each slot has its own sequence counter.
//  Producer claims a slot by CAS-ing tail.
//  Consumer claims a slot by CAS-ing head.
//  Sequence ensures readers/writers coordinate
//  without any lock.
// ─────────────────────────────────────────────

template<typename T, size_t SIZE>
class LockFreeMPMC {
    static_assert((SIZE & (SIZE-1)) == 0, "must be power of 2");
    static constexpr size_t MASK = SIZE - 1;

    struct alignas(CACHE_LINE) Slot {
        std::atomic<size_t> seq;
        T data;
        uint8_t _pad[CACHE_LINE
                     - sizeof(std::atomic<size_t>)
                     - sizeof(T)
                     > 0
                   ? CACHE_LINE - sizeof(std::atomic<size_t>) - sizeof(T)
                   : 0];
    };

    // Slots array, head, tail each on their own cache line
    Slot                          slots_[SIZE];
    alignas(CACHE_LINE) std::atomic<size_t> head_{0};
    alignas(CACHE_LINE) std::atomic<size_t> tail_{0};

public:
    LockFreeMPMC() {
        for (size_t i = 0; i < SIZE; ++i)
            slots_[i].seq.store(i, std::memory_order_relaxed);
    }

    /// Returns true if item was enqueued.
    bool push(const T& item) {
        size_t tail = tail_.load(std::memory_order_relaxed);
        for (;;) {
            Slot& slot = slots_[tail & MASK];
            size_t seq = slot.seq.load(std::memory_order_acquire);
            intptr_t diff = (intptr_t)seq - (intptr_t)tail;

            if (diff == 0) {
                // Slot is ready for writing — try to claim it
                if (tail_.compare_exchange_weak(
                        tail, tail + 1,
                        std::memory_order_relaxed))
                {
                    slot.data = item;
                    slot.seq.store(tail + 1, std::memory_order_release);
                    return true;
                }
                // Another producer got it — retry with fresh tail
            } else if (diff < 0) {
                return false;  // ring is full
            } else {
                // Another thread advanced tail — re-read
                tail = tail_.load(std::memory_order_relaxed);
            }
        }
    }

    /// Returns true if an item was dequeued.
    bool pop(T& item) {
        size_t head = head_.load(std::memory_order_relaxed);
        for (;;) {
            Slot& slot = slots_[head & MASK];
            size_t seq = slot.seq.load(std::memory_order_acquire);
            intptr_t diff = (intptr_t)seq - (intptr_t)(head + 1);

            if (diff == 0) {
                // Slot is ready for reading — try to claim it
                if (head_.compare_exchange_weak(
                        head, head + 1,
                        std::memory_order_relaxed))
                {
                    item = slot.data;
                    slot.seq.store(head + SIZE,
                                   std::memory_order_release);
                    return true;
                }
                // Another consumer got it — retry
            } else if (diff < 0) {
                return false;  // ring is empty
            } else {
                head = head_.load(std::memory_order_relaxed);
            }
        }
    }

    bool empty() const {
        size_t h = head_.load(std::memory_order_acquire);
        size_t t = tail_.load(std::memory_order_acquire);
        return h >= t;
    }

    size_t size() const {
        size_t h = head_.load(std::memory_order_acquire);
        size_t t = tail_.load(std::memory_order_acquire);
        return t > h ? t - h : 0;
    }
};

// ─────────────────────────────────────────────
//  Benchmark helper
// ─────────────────────────────────────────────

struct BenchResult {
    double   duration_ms;
    uint64_t ops;
    double   ops_per_sec;
    double   ns_per_op;
};

template<typename Ring>
BenchResult bench_mpmc(const char* label,
                        int producers, int consumers,
                        uint64_t total_items)
{
    Ring ring;
    std::atomic<uint64_t> produced{0};
    std::atomic<uint64_t> consumed{0};
    std::atomic<bool>     done_producing{false};

    auto t0 = std::chrono::steady_clock::now();

    std::vector<std::thread> prod_threads, cons_threads;

    uint64_t per_producer = total_items / producers;

    for (int p = 0; p < producers; ++p) {
        prod_threads.emplace_back([&, per_producer] {
            for (uint64_t i = 0; i < per_producer; ++i) {
                int v = static_cast<int>(i & 0x7FFFFFFF);
                while (!ring.push(v))
                    std::this_thread::yield();
                produced.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    for (int c = 0; c < consumers; ++c) {
        cons_threads.emplace_back([&] {
            int v;
            while (!done_producing.load(std::memory_order_acquire) ||
                   !ring.empty())
            {
                if (ring.pop(v))
                    consumed.fetch_add(1, std::memory_order_relaxed);
                else
                    std::this_thread::yield();
            }
        });
    }

    for (auto& t : prod_threads) t.join();
    done_producing.store(true, std::memory_order_release);
    for (auto& t : cons_threads) t.join();

    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double,std::milli>(t1-t0).count();
    double ops = static_cast<double>(consumed.load());

    BenchResult r;
    r.duration_ms = ms;
    r.ops         = consumed.load();
    r.ops_per_sec = ops / (ms / 1000.0);
    r.ns_per_op   = (ms * 1e6) / ops;

    std::printf("  %-20s  P=%d C=%d  %.1f ms  %.2f Mops/s  %.1f ns/op\n",
                label, producers, consumers,
                ms, r.ops_per_sec / 1e6, r.ns_per_op);
    return r;
}

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

TEST(test_mpmc_single_thread_basic)
{
    LockFreeMPMC<int, 64> ring;
    EXPECT_TRUE(ring.empty());

    for (int i = 0; i < 64; ++i) EXPECT_TRUE(ring.push(i));
    EXPECT_FALSE(ring.push(999));   // full

    for (int i = 0; i < 64; ++i) {
        int v;
        EXPECT_TRUE(ring.pop(v));
        EXPECT_EQ(v, i);
    }
    EXPECT_TRUE(ring.empty());
}

TEST(test_mpmc_wrap_around)
{
    LockFreeMPMC<int, 8> ring;
    // Fill, drain partially, refill to test wrap
    for (int i = 0; i < 8; ++i) ring.push(i);
    int v;
    ring.pop(v); ring.pop(v); ring.pop(v);
    ring.push(100); ring.push(101); ring.push(102);
    // Should have 8 items: 3,4,5,6,7,100,101,102
    EXPECT_EQ(ring.size(), 8u);
}

TEST(test_mpmc_1p1c)
{
    constexpr int N = 50000;
    LockFreeMPMC<int, 1024> ring;
    std::vector<int> results;
    results.reserve(N);

    std::thread prod([&]{
        for (int i = 0; i < N; ++i)
            while (!ring.push(i)) std::this_thread::yield();
    });
    std::thread cons([&]{
        int v;
        while ((int)results.size() < N) {
            if (ring.pop(v)) results.push_back(v);
            else std::this_thread::yield();
        }
    });
    prod.join(); cons.join();

    EXPECT_EQ((int)results.size(), N);
    for (int i = 0; i < N; ++i) EXPECT_EQ(results[i], i);
}

TEST(test_mpmc_2p2c_completeness)
{
    constexpr int N = 40000;
    LockFreeMPMC<int, 512> ring;
    std::atomic<uint64_t> total_consumed{0};
    std::atomic<bool> done{false};

    std::vector<std::thread> producers, consumers;
    for (int p = 0; p < 2; ++p)
        producers.emplace_back([&]{
            for (int i = 0; i < N/2; ++i)
                while (!ring.push(i)) std::this_thread::yield();
        });
    for (int c = 0; c < 2; ++c)
        consumers.emplace_back([&]{
            int v;
            while (!done.load() || !ring.empty())
                if (ring.pop(v))
                    total_consumed.fetch_add(1, std::memory_order_relaxed);
                else
                    std::this_thread::yield();
        });

    for (auto& t : producers) t.join();
    done.store(true);
    for (auto& t : consumers) t.join();

    EXPECT_EQ(total_consumed.load(), (uint64_t)N);
}

TEST(test_mpmc_4p4c_completeness)
{
    constexpr uint64_t N = 80000;
    LockFreeMPMC<uint64_t, 1024> ring;
    std::atomic<uint64_t> total{0};
    std::atomic<bool> done{false};

    std::vector<std::thread> prods, cons;
    for (int p = 0; p < 4; ++p)
        prods.emplace_back([&]{
            for (uint64_t i = 0; i < N/4; ++i)
                while (!ring.push(i)) std::this_thread::yield();
        });
    for (int c = 0; c < 4; ++c)
        cons.emplace_back([&]{
            uint64_t v;
            while (!done.load() || !ring.empty())
                if (ring.pop(v))
                    total.fetch_add(1, std::memory_order_relaxed);
                else
                    std::this_thread::yield();
        });

    for (auto& t : prods) t.join();
    done.store(true);
    for (auto& t : cons) t.join();

    EXPECT_EQ(total.load(), N);
}

TEST(test_mutex_ring_basic)
{
    MutexRing<int, 16> ring;
    for (int i = 0; i < 16; ++i) EXPECT_TRUE(ring.push(i));
    EXPECT_FALSE(ring.push(99));
    int v;
    for (int i = 0; i < 16; ++i) { ring.pop(v); EXPECT_EQ(v,i); }
    EXPECT_TRUE(ring.empty());
}

TEST(test_packet_pointer_mpmc)
{
    // Simulate DPDK-style: ring of PacketBuf pointers
    LockFreeMPMC<PacketBuf*, 256> ring;
    PacketBuf bufs[128];

    for (int i = 0; i < 128; ++i) {
        bufs[i].len = static_cast<size_t>(i);
        EXPECT_TRUE(ring.push(&bufs[i]));
    }
    for (int i = 0; i < 128; ++i) {
        PacketBuf* p;
        EXPECT_TRUE(ring.pop(p));
        EXPECT_EQ(p->len, static_cast<size_t>(i));
    }
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 10: Lock-Free MPMC Ring Buffer ===\n\n";

    // Quick demo
    LockFreeMPMC<int, 16> demo;
    for (int i : {10,20,30,40}) demo.push(i);
    std::printf("Ring size: %zu\n", demo.size());
    int v;
    while (demo.pop(v)) std::printf("  popped: %d\n", v);

    // Benchmark
    std::printf("\nBenchmark (100k items):\n");
    constexpr uint64_t ITEMS = 100000;
    bench_mpmc<LockFreeMPMC<int,4096>>("LockFree 1P-1C", 1, 1, ITEMS);
    bench_mpmc<LockFreeMPMC<int,4096>>("LockFree 2P-2C", 2, 2, ITEMS);
    bench_mpmc<LockFreeMPMC<int,4096>>("LockFree 4P-4C", 4, 4, ITEMS);
    bench_mpmc<MutexRing<int,4096>>   ("Mutex    1P-1C", 1, 1, ITEMS);
    bench_mpmc<MutexRing<int,4096>>   ("Mutex    2P-2C", 2, 2, ITEMS);
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
