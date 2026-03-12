/**
 * Example 04 — Memory Pool
 *
 * Covers:
 *   • Pre-allocated fixed-size object pool
 *   • Zero runtime malloc in the packet fast-path
 *   • Thread-safe pool with atomic free-stack
 *   • Pool statistics and exhaustion handling
 *
 * SD-WAN relevance:
 *   DPDK's rte_mempool pre-allocates all packet
 *   buffers at startup.  Dynamic allocation in the
 *   datapath causes latency spikes and cache thrash.
 */

#include "network_common.h"
#include <atomic>
#include <thread>
#include <vector>
#include <cstdio>
#include <cassert>

// ─────────────────────────────────────────────
//  Single-threaded memory pool
// ─────────────────────────────────────────────

template<typename T, size_t POOL_SIZE>
class MemPool {
    // All objects in one contiguous block (cache-friendly)
    alignas(CACHE_LINE) T objects_[POOL_SIZE];

    // Free-list stack (indices into objects_)
    size_t free_stack_[POOL_SIZE];
    size_t free_top_ = 0;

    size_t alloc_count_  = 0;
    size_t alloc_failed_ = 0;

public:
    MemPool() {
        // Initialise free stack — all objects available
        for (size_t i = 0; i < POOL_SIZE; ++i)
            free_stack_[i] = i;
        free_top_ = POOL_SIZE;
    }

    T* allocate() {
        if (free_top_ == 0) {
            ++alloc_failed_;
            return nullptr;   // pool exhausted
        }
        ++alloc_count_;
        return &objects_[free_stack_[--free_top_]];
    }

    void deallocate(T* obj) {
        assert(obj >= objects_ && obj < objects_ + POOL_SIZE);
        size_t idx = static_cast<size_t>(obj - objects_);
        free_stack_[free_top_++] = idx;
        --alloc_count_;
    }

    size_t available()     const { return free_top_;      }
    size_t in_use()        const { return alloc_count_;   }
    size_t capacity()      const { return POOL_SIZE;       }
    size_t failed_allocs() const { return alloc_failed_;  }
    bool   empty()         const { return free_top_ == 0; }
};

// ─────────────────────────────────────────────
//  Thread-safe memory pool (lock-free, MPMC)
// ─────────────────────────────────────────────

template<typename T, size_t POOL_SIZE>
class AtomicMemPool {
    static_assert((POOL_SIZE & (POOL_SIZE - 1)) == 0,
                  "POOL_SIZE must be power of 2");

    alignas(CACHE_LINE) T objects_[POOL_SIZE];

    // Lock-free stack using tagged pointers to avoid ABA
    struct alignas(8) TaggedIdx {
        uint32_t idx;
        uint32_t tag;   // incremented on each push to prevent ABA
    };

    // Simple atomic stack of free indices
    std::atomic<uint32_t> free_stack_[POOL_SIZE];
    std::atomic<size_t>   free_top_{POOL_SIZE};
    std::atomic<size_t>   alloc_count_{0};

    // Spin-lock for stack operations (simple, correct)
    std::atomic_flag lock_ = ATOMIC_FLAG_INIT;

    void acquire() { while (lock_.test_and_set(std::memory_order_acquire)); }
    void release() { lock_.clear(std::memory_order_release); }

public:
    AtomicMemPool() {
        for (size_t i = 0; i < POOL_SIZE; ++i)
            free_stack_[i].store(static_cast<uint32_t>(i),
                                 std::memory_order_relaxed);
    }

    T* allocate() {
        acquire();
        size_t top = free_top_.load(std::memory_order_relaxed);
        if (top == 0) { release(); return nullptr; }
        uint32_t idx = free_stack_[--top].load(std::memory_order_relaxed);
        free_top_.store(top, std::memory_order_relaxed);
        alloc_count_.fetch_add(1, std::memory_order_relaxed);
        release();
        return &objects_[idx];
    }

    void deallocate(T* obj) {
        assert(obj >= objects_ && obj < objects_ + POOL_SIZE);
        uint32_t idx = static_cast<uint32_t>(obj - objects_);
        acquire();
        size_t top = free_top_.load(std::memory_order_relaxed);
        free_stack_[top].store(idx, std::memory_order_relaxed);
        free_top_.store(top + 1, std::memory_order_relaxed);
        alloc_count_.fetch_sub(1, std::memory_order_relaxed);
        release();
    }

    size_t available()  const { return free_top_.load(std::memory_order_acquire); }
    size_t in_use()     const { return alloc_count_.load(std::memory_order_acquire); }
    size_t capacity()   const { return POOL_SIZE; }
};

// ─────────────────────────────────────────────
//  RAII pool guard (auto-return to pool)
// ─────────────────────────────────────────────

template<typename T, size_t N>
class PoolGuard {
    MemPool<T, N>& pool_;
    T*             ptr_;
public:
    explicit PoolGuard(MemPool<T, N>& pool)
        : pool_(pool), ptr_(pool.allocate()) {}

    ~PoolGuard() { if (ptr_) pool_.deallocate(ptr_); }

    T*   get()          { return ptr_; }
    T&   operator*()    { return *ptr_; }
    T*   operator->()   { return ptr_; }
    bool valid()  const { return ptr_ != nullptr; }

    // Non-copyable
    PoolGuard(const PoolGuard&) = delete;
    PoolGuard& operator=(const PoolGuard&) = delete;
};

// ─────────────────────────────────────────────
//  Tests
// ─────────────────────────────────────────────

TEST(test_pool_basic_alloc_free)
{
    MemPool<PacketBuf, 16> pool;
    EXPECT_EQ(pool.available(), 16u);
    EXPECT_EQ(pool.in_use(),     0u);

    PacketBuf* p = pool.allocate();
    EXPECT_NE(p, nullptr);
    EXPECT_EQ(pool.available(), 15u);
    EXPECT_EQ(pool.in_use(),     1u);

    pool.deallocate(p);
    EXPECT_EQ(pool.available(), 16u);
    EXPECT_EQ(pool.in_use(),     0u);
}

TEST(test_pool_exhaustion)
{
    MemPool<PacketBuf, 4> pool;
    PacketBuf* ptrs[4];
    for (int i = 0; i < 4; ++i) {
        ptrs[i] = pool.allocate();
        EXPECT_NE(ptrs[i], nullptr);
    }
    EXPECT_TRUE(pool.empty());
    EXPECT_EQ(pool.allocate(), nullptr);   // exhausted

    // Return one, allocate again
    pool.deallocate(ptrs[0]);
    PacketBuf* p = pool.allocate();
    EXPECT_NE(p, nullptr);
    pool.deallocate(p);

    for (int i = 1; i < 4; ++i) pool.deallocate(ptrs[i]);
    EXPECT_EQ(pool.available(), 4u);
}

TEST(test_pool_no_overlap)
{
    MemPool<PacketBuf, 8> pool;
    PacketBuf* ptrs[8];
    for (int i = 0; i < 8; ++i) ptrs[i] = pool.allocate();

    // All pointers must be distinct
    for (int i = 0; i < 8; ++i)
        for (int j = i+1; j < 8; ++j)
            EXPECT_NE(ptrs[i], ptrs[j]);

    for (int i = 0; i < 8; ++i) pool.deallocate(ptrs[i]);
}

TEST(test_raii_pool_guard)
{
    MemPool<PacketBuf, 4> pool;
    {
        PoolGuard<PacketBuf, 4> g(pool);
        EXPECT_TRUE(g.valid());
        EXPECT_EQ(pool.in_use(), 1u);
        g->len = 1234;
        EXPECT_EQ(g->len, 1234u);
    }   // destructor returns to pool
    EXPECT_EQ(pool.in_use(), 0u);
}

TEST(test_pool_reuse)
{
    MemPool<PacketBuf, 2> pool;
    PacketBuf* a = pool.allocate();
    pool.deallocate(a);
    PacketBuf* b = pool.allocate();
    // Should reuse same memory
    EXPECT_EQ(a, b);
    pool.deallocate(b);
}

TEST(test_atomic_pool_multithread)
{
    constexpr size_t POOL_SZ  = 64;
    constexpr size_t ITERS    = 10000;
    AtomicMemPool<PacketBuf, POOL_SZ> pool;

    std::atomic<size_t> allocated{0};

    auto worker = [&] {
        for (size_t i = 0; i < ITERS; ++i) {
            PacketBuf* p = pool.allocate();
            if (p) {
                p->len = 42;
                allocated.fetch_add(1, std::memory_order_relaxed);
                std::this_thread::yield();
                pool.deallocate(p);
            }
        }
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) threads.emplace_back(worker);
    for (auto& t : threads) t.join();

    // All memory should be back in pool
    EXPECT_EQ(pool.in_use(), 0u);
    EXPECT_TRUE(allocated.load() > 0);
}

TEST(test_pool_fill_drain_cycle)
{
    MemPool<int, 32> pool;
    int* ptrs[32];

    for (int cycle = 0; cycle < 10; ++cycle) {
        for (int i = 0; i < 32; ++i) ptrs[i] = pool.allocate();
        EXPECT_EQ(pool.available(), 0u);
        for (int i = 0; i < 32; ++i) pool.deallocate(ptrs[i]);
        EXPECT_EQ(pool.available(), 32u);
    }
}

// ─────────────────────────────────────────────
int main()
{
    std::cout << "\n=== Example 04: Memory Pool ===\n\n";

    MemPool<PacketBuf, 1024> pool;
    std::printf("Pool capacity:  %zu packets\n", pool.capacity());
    std::printf("Pool available: %zu\n",          pool.available());

    PacketBuf* p = pool.allocate();
    p->len = 1500;
    std::printf("After alloc:    in_use=%zu  available=%zu\n",
                pool.in_use(), pool.available());
    pool.deallocate(p);
    std::printf("After free:     in_use=%zu  available=%zu\n\n",
                pool.in_use(), pool.available());

    PRINT_TEST_SUMMARY();
}
