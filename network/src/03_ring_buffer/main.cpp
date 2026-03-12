/**
 * Example 03 — Ring Buffer (Circular Queue)
 *
 * Covers:
 *   • Template-based, fixed-size ring buffer
 *   • Single-producer / single-consumer (SPSC)
 *   • Lock-free variant using C++ atomics
 *   • Batch enqueue / dequeue (DPDK-style burst)
 *
 * SD-WAN relevance:
 *   DPDK's rte_ring passes packet pointers between
 *   cores without any locking.  This is a portable
 *   re-implementation of the same idea.
 */

#include "network_common.h"
#include <atomic>
#include <thread>
#include <chrono>
#include <vector>
#include <numeric>
#include <cstdio>

// ─────────────────────────────────────────────
//  Simple ring buffer (single-threaded)
// ─────────────────────────────────────────────

template<typename T, size_t SIZE>
class RingBuffer {
    static_assert((SIZE & (SIZE - 1)) == 0,
                  "SIZE must be a power of 2");
    static constexpr size_t MASK = SIZE - 1;

    T      buf_[SIZE];
    size_t head_ = 0;   // next read  position
    size_t tail_ = 0;   // next write position

public:
    bool push(const T& item) {
        if (full()) return false;
        buf_[tail_ & MASK] = item;
        ++tail_;
        return true;
    }

    bool pop(T& item) {
        if (empty()) return false;
        item = buf_[head_ & MASK];
        ++head_;
        return true;
    }

    bool   empty()    const { return head_ == tail_; }
    bool   full()     const { return size() == SIZE;  }
    size_t size()     const { return tail_ - head_;   }
    size_t capacity() const { return SIZE;             }

    // Batch push — returns number actually pushed
    size_t push_bulk(const T* items, size_t n) {
        size_t avail = SIZE - size();
        size_t count = n < avail ? n : avail;
        for (size_t i = 0; i < count; ++i)
            buf_[(tail_ + i) & MASK] = items[i];
        tail_ += count;
        return count;
    }

    // Batch pop — returns number actually popped
    size_t pop_bulk(T* items, size_t n) {
        size_t avail = size();
        size_t count = n < avail ? n : avail;
        for (size_t i = 0; i < count; ++i)
            items[i] = buf_[(head_ + i) & MASK];
        head_ += count;
        return count;
    }
};

// ─────────────────────────────────────────────
//  Lock-free SPSC ring buffer (multi-threaded)
// ─────────────────────────────────────────────

template<typename T, size_t SIZE>
class LockFreeRingSPSC {
    static_assert((SIZE & (SIZE - 1)) == 0,
                  "SIZE must be a power of 2");
    static constexpr size_t MASK = SIZE - 1;

    T buf_[SIZE];

    // Keep head and tail on separate cache lines
    // to avoid false sharing between producer/consumer
    alignas(CACHE_LINE) std::atomic<size_t> head_{0};
    alignas(CACHE_LINE) std::atomic<size_t> tail_{0};

public:
    bool push(const T& item) {
        size_t tail = tail_.load(std::memory_order_relaxed);
        size_t next = tail + 1;
        if ((next - head_.load(std::memory_order_acquire)) > SIZE)
            return false;   // full
        buf_[tail & MASK] = item;
        tail_.store(next, std::memory_order_release);
        return true;
    }

    bool pop(T& item) {
        size_t head = head_.load(std::memory_order_relaxed);
        if (head == tail_.load(std::memory_order_acquire))
            return false;   // empty
        item = buf_[head & MASK];
        head_.store(head + 1, std::memory_order_release);
        return true;
    }

    bool   empty()    const {
        return head_.load(std::memory_order_acquire) ==
               tail_.load(std::memory_order_acquire);
    }
    size_t size() const {
        return tail_.load(std::memory_order_acquire) -
               head_.load(std::memory_order_acquire);
    }
};

// ─────────────────────────────────────────────
//  Tests — single-threaded ring buffer
// ─────────────────────────────────────────────

TEST(test_basic_push_pop)
{
    RingBuffer<int, 8> rb;
    EXPECT_TRUE(rb.empty());
    EXPECT_EQ  (rb.size(), 0u);

    EXPECT_TRUE(rb.push(10));
    EXPECT_TRUE(rb.push(20));
    EXPECT_TRUE(rb.push(30));
    EXPECT_EQ  (rb.size(), 3u);

    int val;
    EXPECT_TRUE(rb.pop(val)); EXPECT_EQ(val, 10);
    EXPECT_TRUE(rb.pop(val)); EXPECT_EQ(val, 20);
    EXPECT_TRUE(rb.pop(val)); EXPECT_EQ(val, 30);
    EXPECT_TRUE(rb.empty());
}

TEST(test_ring_full)
{
    RingBuffer<int, 4> rb;
    EXPECT_TRUE(rb.push(1));
    EXPECT_TRUE(rb.push(2));
    EXPECT_TRUE(rb.push(3));
    EXPECT_TRUE(rb.push(4));
    EXPECT_TRUE(rb.full());
    EXPECT_FALSE(rb.push(5));   // should fail — full
}

TEST(test_ring_wraps_around)
{
    RingBuffer<int, 4> rb;
    rb.push(1); rb.push(2); rb.push(3); rb.push(4);
    int v; rb.pop(v); rb.pop(v);  // consume 2
    EXPECT_TRUE(rb.push(5));      // wraps around
    EXPECT_TRUE(rb.push(6));
    rb.pop(v); EXPECT_EQ(v, 3);
    rb.pop(v); EXPECT_EQ(v, 4);
    rb.pop(v); EXPECT_EQ(v, 5);
    rb.pop(v); EXPECT_EQ(v, 6);
    EXPECT_TRUE(rb.empty());
}

TEST(test_bulk_operations)
{
    RingBuffer<int, 16> rb;
    int in[8]  = {1,2,3,4,5,6,7,8};
    int out[8] = {};

    size_t pushed = rb.push_bulk(in, 8);
    EXPECT_EQ(pushed, 8u);
    EXPECT_EQ(rb.size(), 8u);

    size_t popped = rb.pop_bulk(out, 8);
    EXPECT_EQ(popped, 8u);
    for (int i = 0; i < 8; ++i)
        EXPECT_EQ(out[i], in[i]);
}

TEST(test_packet_pointer_ring)
{
    // Simulate DPDK-style: ring of packet pointers
    RingBuffer<PacketBuf*, 1024> ring;

    PacketBuf pkts[32];
    for (int i = 0; i < 32; ++i) {
        pkts[i].len = static_cast<size_t>(i + 1);
        EXPECT_TRUE(ring.push(&pkts[i]));
    }

    for (int i = 0; i < 32; ++i) {
        PacketBuf* p;
        EXPECT_TRUE(ring.pop(p));
        EXPECT_EQ(p->len, static_cast<size_t>(i + 1));
    }
}

// ─────────────────────────────────────────────
//  Tests — lock-free SPSC (multi-threaded)
// ─────────────────────────────────────────────

TEST(test_lockfree_spsc_single_thread)
{
    LockFreeRingSPSC<int, 64> ring;
    for (int i = 0; i < 64; ++i) EXPECT_TRUE(ring.push(i));
    EXPECT_FALSE(ring.push(999));  // full

    for (int i = 0; i < 64; ++i) {
        int v;
        EXPECT_TRUE(ring.pop(v));
        EXPECT_EQ(v, i);
    }
    EXPECT_TRUE(ring.empty());
}

TEST(test_lockfree_spsc_multithread)
{
    constexpr int COUNT = 100000;
    LockFreeRingSPSC<int, 1024> ring;
    std::vector<int> received;
    received.reserve(COUNT);

    std::thread producer([&] {
        for (int i = 0; i < COUNT; ++i)
            while (!ring.push(i)) std::this_thread::yield();
    });

    std::thread consumer([&] {
        int v;
        while (static_cast<int>(received.size()) < COUNT) {
            if (ring.pop(v)) received.push_back(v);
            else std::this_thread::yield();
        }
    });

    producer.join();
    consumer.join();

    EXPECT_EQ(received.size(), static_cast<size_t>(COUNT));
    for (int i = 0; i < COUNT; ++i)
        EXPECT_EQ(received[i], i);
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 03: Ring Buffer ===\n\n";

    RingBuffer<int, 8> demo;
    for (int i : {10, 20, 30}) demo.push(i);
    std::printf("Ring size after 3 pushes: %zu\n", demo.size());
    int v;
    while (demo.pop(v)) std::printf("  popped: %d\n", v);
    std::printf("\n");

    PRINT_TEST_SUMMARY();
}
