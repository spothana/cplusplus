# network_cplusplus

C++ examples covering the networking and systems-programming skills
---

## Examples

| # | Directory | Topic |
|---|-----------|-------|
| 01 | `01_ip_utils` | IPv4 string ↔ integer, CIDR, subnet math |
| 02 | `02_packet_parser` | Raw IPv4/TCP/UDP header parsing, checksum |
| 03 | `03_ring_buffer` | Fixed-size ring buffer, batch ops, lock-free SPSC |
| 04 | `04_memory_pool` | Pre-allocated pool, RAII guard, thread-safe variant |
| 05 | `05_flow_table` | 5-tuple hash map, flow classification, DSCP, aging |
| 06 | `06_routing_table` | LPM: linear scan + binary trie, ECMP, default route |
| 07 | `07_firewall` | Stateless ACL, first-match, stateful TCP tracking |
| 08 | `08_wan_selector` | SLA-based path selection, EMA link quality, failover |
| 09 | `09_packet_pipeline` | Full parse→classify→ACL→TX pipeline, burst processing |
| 10 | `10_lock_free_ring` | MPMC lock-free ring (Vyukov), bench vs mutex ring |

Every example has an embedded test suite and prints a pass/fail summary.

---

## Build

### Native (auto-detect host architecture)

```bash
cmake -B build
cmake --build build -j$(nproc)
```

### x86-64 explicit

```bash
cmake -B build_x86_64 -DTARGET_ARCH=x86_64
cmake --build build_x86_64 -j$(nproc)
```

### x86-32 (requires `gcc-multilib`)

```bash
# Install:  sudo apt-get install gcc-multilib g++-multilib
cmake -B build_x86_32 -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-x86_32.cmake
cmake --build build_x86_32 -j$(nproc)
```

### ARM 64-bit / AArch64 cross-compile

```bash
# Install:  sudo apt-get install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
cmake -B build_arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-arm64.cmake
cmake --build build_arm64 -j$(nproc)
# Run on target, or with QEMU:
#   qemu-aarch64 -L /usr/aarch64-linux-gnu build_arm64/01_ip_utils
```

### ARM 32-bit / ARMv7 cross-compile

```bash
# Install:  sudo apt-get install gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf
cmake -B build_arm32 -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-arm32.cmake
cmake --build build_arm32 -j$(nproc)
# Run on target, or with QEMU:
#   qemu-arm -L /usr/arm-linux-gnueabihf build_arm32/01_ip_utils
```

### Build types

```bash
cmake -B build_debug   -DCMAKE_BUILD_TYPE=Debug          # -O0 -g + ASan/UBSan
cmake -B build_release -DCMAKE_BUILD_TYPE=Release         # -O3
cmake -B build_rwdi    -DCMAKE_BUILD_TYPE=RelWithDebInfo  # -O2 -g  (default)
```

---

## Run All Tests

```bash
cd build
ctest --output-on-failure          # run all registered tests
# or
cmake --build . --target run_all   # build then run
```

Run a single example:

```bash
./build/05_flow_table
```

---

## Project Layout

```
network_cplusplus/
├── CMakeLists.txt              # root build file
├── cmake/
│   ├── toolchain-arm32.cmake
│   ├── toolchain-arm64.cmake
│   └── toolchain-x86_32.cmake
├── include/
│   └── network_common.h        # shared headers: IPv4/TCP/UDP structs,
│                               # LIKELY/UNLIKELY, test macros
└── src/
    ├── 01_ip_utils/
    ├── 02_packet_parser/
    ├── 03_ring_buffer/
    ├── 04_memory_pool/
    ├── 05_flow_table/
    ├── 06_routing_table/
    ├── 07_firewall/
    ├── 08_wan_selector/
    ├── 09_packet_pipeline/
    └── 10_lock_free_ring/
```

---

## SD-WAN Concept Map

| Example | Versa VOS Component |
|---------|---------------------|
| 01 | ACL / route-table prefix operations |
| 02 | Datapath RX parser (first node in graph) |
| 03 | rte_ring between RSS queues and workers |
| 04 | rte_mempool packet buffer management |
| 05 | Per-session flow table (hardware-offload key) |
| 06 | FIB / LPM lookup (longest-prefix match) |
| 07 | Zone-based firewall, stateful session tracker |
| 08 | Application-aware path selection (the SD-WAN "brain") |
| 09 | Complete datapath pipeline integrating all above |
| 10 | Inter-core communication ring (DPDK-equivalent) |
