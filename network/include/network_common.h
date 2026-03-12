#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <sstream>
#include <stdexcept>
#include <iostream>
#include <vector>
#include <cassert>

// ─────────────────────────────────────────────
//  Platform detection
// ─────────────────────────────────────────────
#if defined(__x86_64__) || defined(_M_X64)
  #define ARCH_X86_64
#elif defined(__i386__) || defined(_M_IX86)
  #define ARCH_X86_32
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define ARCH_ARM64
#elif defined(__arm__) || defined(_M_ARM)
  #define ARCH_ARM32
#endif

// ─────────────────────────────────────────────
//  Byte-order helpers (portable)
// ─────────────────────────────────────────────
#if defined(__linux__) || defined(__APPLE__)
  #include <arpa/inet.h>
#elif defined(_WIN32)
  #include <winsock2.h>
#endif

// ─────────────────────────────────────────────
//  Compiler hints
// ─────────────────────────────────────────────
#define LIKELY(x)   __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#define PACKED      __attribute__((packed))
#define ALIGNED(n)  __attribute__((aligned(n)))
#define INLINE      __attribute__((always_inline)) inline
#define CACHE_LINE  64

// ─────────────────────────────────────────────
//  IPv4 header  (no compiler padding)
// ─────────────────────────────────────────────
struct PACKED IPv4Header {
    uint8_t  version_ihl;       // 4b version | 4b IHL
    uint8_t  tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t flags_frag_offset;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;

    uint8_t  version()    const { return (version_ihl >> 4) & 0x0F; }
    uint8_t  ihl()        const { return (version_ihl & 0x0F) * 4;  }
    uint16_t total_len()  const { return ntohs(total_length);        }
    uint32_t src()        const { return ntohl(src_ip);              }
    uint32_t dst()        const { return ntohl(dst_ip);              }
};

// ─────────────────────────────────────────────
//  TCP header
// ─────────────────────────────────────────────
struct PACKED TCPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset;
    uint8_t  flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;

    uint16_t sport() const { return ntohs(src_port); }
    uint16_t dport() const { return ntohs(dst_port); }
};

// ─────────────────────────────────────────────
//  UDP header
// ─────────────────────────────────────────────
struct PACKED UDPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;

    uint16_t sport() const { return ntohs(src_port); }
    uint16_t dport() const { return ntohs(dst_port); }
};

// ─────────────────────────────────────────────
//  Packet buffer (fixed 1500 byte MTU)
// ─────────────────────────────────────────────
struct ALIGNED(CACHE_LINE) PacketBuf {
    static constexpr size_t MAX_LEN = 1500;
    uint8_t  data[MAX_LEN];
    size_t   len        = 0;
    uint32_t src_ip     = 0;
    uint32_t dst_ip     = 0;
    uint16_t src_port   = 0;
    uint16_t dst_port   = 0;
    uint8_t  protocol   = 0;
    uint8_t  wan_link   = 0;
    uint8_t  dscp       = 0;
    uint64_t timestamp  = 0;

    void clear() { std::memset(this, 0, sizeof(*this)); }
};

// ─────────────────────────────────────────────
//  Simple test framework macros
// ─────────────────────────────────────────────
static int g_tests_run    = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define TEST(name) \
    static void name(); \
    struct name##_reg { name##_reg() { \
        g_tests_run++; \
        std::cout << "  [ RUN ] " #name "\n"; \
        try { name(); g_tests_passed++; \
              std::cout << "  [ OK  ] " #name "\n"; } \
        catch(const std::exception& e) { g_tests_failed++; \
              std::cout << "  [FAIL] " #name \
                        << " — " << e.what() << "\n"; } \
    } } name##_instance; \
    static void name()

#define EXPECT_EQ(a, b) do { \
    if ((a) != (b)) { \
        std::ostringstream _os; \
        _os << "EXPECT_EQ failed: " << (a) << " != " << (b) \
            << "  [" << __FILE__ << ":" << __LINE__ << "]"; \
        throw std::runtime_error(_os.str()); \
    } \
} while(0)

#define EXPECT_TRUE(x) do { \
    if (!(x)) { \
        std::ostringstream _os; \
        _os << "EXPECT_TRUE failed: " #x \
            << "  [" << __FILE__ << ":" << __LINE__ << "]"; \
        throw std::runtime_error(_os.str()); \
    } \
} while(0)

#define EXPECT_FALSE(x) do { \
    if (x) { \
        std::ostringstream _os; \
        _os << "EXPECT_FALSE failed: " #x \
            << "  [" << __FILE__ << ":" << __LINE__ << "]"; \
        throw std::runtime_error(_os.str()); \
    } \
} while(0)

#define EXPECT_NE(a, b) do { \
    if ((a) == (b)) { \
        std::ostringstream _os; \
        _os << "EXPECT_NE failed: " << (a) << " == " << (b) \
            << "  [" << __FILE__ << ":" << __LINE__ << "]"; \
        throw std::runtime_error(_os.str()); \
    } \
} while(0)

#define PRINT_TEST_SUMMARY() do { \
    std::cout << "\n══════════════════════════════\n"; \
    std::cout << "  Tests run:    " << g_tests_run    << "\n"; \
    std::cout << "  Tests passed: " << g_tests_passed << "\n"; \
    std::cout << "  Tests failed: " << g_tests_failed << "\n"; \
    std::cout << "══════════════════════════════\n"; \
    return (g_tests_failed == 0) ? 0 : 1; \
} while(0)
