cmake_minimum_required(VERSION 3.16)

# ═══════════════════════════════════════════════════════════════════════════
#  network_cplusplus — SD-WAN / Networking C++ Examples
#
#  Supports:
#    Native (auto-detect)  : cmake ..
#    x86-64                : cmake .. -DTARGET_ARCH=x86_64
#    x86-32                : cmake .. -DTARGET_ARCH=x86_32
#    ARM 64-bit (AArch64)  : cmake .. -DTARGET_ARCH=arm64
#    ARM 32-bit (ARMv7)    : cmake .. -DTARGET_ARCH=arm32
#
#  Cross-compilation toolchain (example for ARM32):
#    cmake .. -DTARGET_ARCH=arm32 \
#             -DCROSS_COMPILE=arm-linux-gnueabihf-
#
#  Build types:
#    cmake .. -DCMAKE_BUILD_TYPE=Debug
#    cmake .. -DCMAKE_BUILD_TYPE=Release
#    cmake .. -DCMAKE_BUILD_TYPE=RelWithDebInfo
# ═══════════════════════════════════════════════════════════════════════════

# ─── Project declaration ────────────────────────────────────────────────────
project(network_cplusplus
    VERSION     1.0.0
    DESCRIPTION "SD-WAN Networking C++ Examples"
    LANGUAGES   CXX
)

set(CMAKE_CXX_STANDARD          17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS        OFF)   # -std=c++17, not -std=gnu++17

# Default build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING
        "Build type: Debug | Release | RelWithDebInfo | MinSizeRel" FORCE)
endif()

# ─── Architecture selection ─────────────────────────────────────────────────

set(TARGET_ARCH "native" CACHE STRING
    "Target architecture: native | x86_64 | x86_32 | arm64 | arm32")
set_property(CACHE TARGET_ARCH PROPERTY STRINGS
    native x86_64 x86_32 arm64 arm32)

set(CROSS_COMPILE "" CACHE STRING
    "Cross-compiler prefix, e.g. aarch64-linux-gnu- or arm-linux-gnueabihf-")

# Apply cross-compiler prefix when provided
if(CROSS_COMPILE)
    set(CMAKE_C_COMPILER   "${CROSS_COMPILE}gcc")
    set(CMAKE_CXX_COMPILER "${CROSS_COMPILE}g++")
    set(CMAKE_AR           "${CROSS_COMPILE}ar")
    set(CMAKE_RANLIB       "${CROSS_COMPILE}ranlib")
    set(CMAKE_STRIP        "${CROSS_COMPILE}strip")
    message(STATUS "Cross-compile prefix: ${CROSS_COMPILE}")
endif()

# ─── Architecture flags helper ──────────────────────────────────────────────

function(apply_arch_flags target)
    set(ARCH_FLAGS "")

    if(TARGET_ARCH STREQUAL "x86_64")
        list(APPEND ARCH_FLAGS -m64)
        if(CMAKE_BUILD_TYPE STREQUAL "Release" OR
           CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
            list(APPEND ARCH_FLAGS -march=x86-64 -mtune=generic)
        endif()

    elseif(TARGET_ARCH STREQUAL "x86_32")
        list(APPEND ARCH_FLAGS -m32)
        if(CMAKE_BUILD_TYPE STREQUAL "Release" OR
           CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
            list(APPEND ARCH_FLAGS -march=i686 -mtune=generic)
        endif()

    elseif(TARGET_ARCH STREQUAL "arm64")
        # aarch64 — no -m flag needed when using cross toolchain
        if(NOT CROSS_COMPILE)
            list(APPEND ARCH_FLAGS -march=armv8-a)
        endif()
        list(APPEND ARCH_FLAGS -mtune=generic)

    elseif(TARGET_ARCH STREQUAL "arm32")
        if(NOT CROSS_COMPILE)
            list(APPEND ARCH_FLAGS -march=armv7-a -mthumb)
        endif()
        list(APPEND ARCH_FLAGS -mfpu=neon -mfloat-abi=hard)

    elseif(TARGET_ARCH STREQUAL "native")
        # Let compiler choose best flags for host
        list(APPEND ARCH_FLAGS -march=native -mtune=native)
    endif()

    if(ARCH_FLAGS)
        target_compile_options(${target} PRIVATE ${ARCH_FLAGS})
        target_link_options   (${target} PRIVATE ${ARCH_FLAGS})
    endif()
endfunction()

# ─── Common compile options ─────────────────────────────────────────────────

# Warnings
set(WARN_FLAGS
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wformat=2
    -Wnull-dereference
    -Wdouble-promotion
    -Wno-unused-parameter    # examples sometimes have unused args in stubs
)

# Optimisation / debug per build type
set(OPT_FLAGS_Debug          -O0 -g3 -fsanitize=address,undefined)
set(OPT_FLAGS_Release        -O3 -DNDEBUG -fomit-frame-pointer)
set(OPT_FLAGS_RelWithDebInfo -O2 -g -DNDEBUG)
set(OPT_FLAGS_MinSizeRel     -Os -DNDEBUG)

set(LINK_FLAGS_Debug -fsanitize=address,undefined)

# ─── Macro: add a network example ───────────────────────────────────────────
#
#  Usage:
#    add_net_example(NAME       <target-name>
#                    SOURCES    <file1.cpp> [file2.cpp ...]
#                    [DEPENDS   <other-target> ...])

function(add_net_example)
    cmake_parse_arguments(PARSE_ARGV 0 ARG "" "NAME" "SOURCES;DEPENDS")

    if(NOT ARG_NAME OR NOT ARG_SOURCES)
        message(FATAL_ERROR "add_net_example requires NAME and SOURCES")
    endif()

    add_executable(${ARG_NAME} ${ARG_SOURCES})

    # Include path
    target_include_directories(${ARG_NAME} PRIVATE
        ${CMAKE_SOURCE_DIR}/include
    )

    # Warnings
    target_compile_options(${ARG_NAME} PRIVATE ${WARN_FLAGS})

    # Build-type flags
    set(BT_FLAGS ${OPT_FLAGS_${CMAKE_BUILD_TYPE}})
    if(BT_FLAGS)
        target_compile_options(${ARG_NAME} PRIVATE ${BT_FLAGS})
    endif()

    # Link-type flags (e.g. sanitizers)
    set(BT_LINK_FLAGS ${LINK_FLAGS_${CMAKE_BUILD_TYPE}})
    if(BT_LINK_FLAGS)
        target_link_options(${ARG_NAME} PRIVATE ${BT_LINK_FLAGS})
    endif()

    # Architecture flags
    apply_arch_flags(${ARG_NAME})

    # Platform libraries
    if(UNIX AND NOT APPLE)
        target_link_libraries(${ARG_NAME} PRIVATE pthread)
    elseif(APPLE)
        target_link_libraries(${ARG_NAME} PRIVATE pthread)
    elseif(WIN32)
        target_link_libraries(${ARG_NAME} PRIVATE ws2_32)
    endif()

    # Math library (needed on Linux for std::log etc.)
    if(UNIX)
        target_link_libraries(${ARG_NAME} PRIVATE m)
    endif()

    # Optional dependencies
    if(ARG_DEPENDS)
        target_link_libraries(${ARG_NAME} PRIVATE ${ARG_DEPENDS})
    endif()

    # Register as a CTest test
    add_test(NAME ${ARG_NAME} COMMAND ${ARG_NAME})
    set_tests_properties(${ARG_NAME} PROPERTIES
        TIMEOUT 60
        PASS_REGULAR_EXPRESSION "Tests passed: [1-9]"
        FAIL_REGULAR_EXPRESSION "Tests failed: [1-9]"
    )

    # Install
    install(TARGETS ${ARG_NAME} RUNTIME DESTINATION bin)
endfunction()

# ─── Examples ───────────────────────────────────────────────────────────────

add_net_example(
    NAME    01_ip_utils
    SOURCES src/01_ip_utils/main.cpp
)

add_net_example(
    NAME    02_packet_parser
    SOURCES src/02_packet_parser/main.cpp
)

add_net_example(
    NAME    03_ring_buffer
    SOURCES src/03_ring_buffer/main.cpp
)

add_net_example(
    NAME    04_memory_pool
    SOURCES src/04_memory_pool/main.cpp
)

add_net_example(
    NAME    05_flow_table
    SOURCES src/05_flow_table/main.cpp
)

add_net_example(
    NAME    06_routing_table
    SOURCES src/06_routing_table/main.cpp
)

add_net_example(
    NAME    07_firewall
    SOURCES src/07_firewall/main.cpp
)

add_net_example(
    NAME    08_wan_selector
    SOURCES src/08_wan_selector/main.cpp
)

add_net_example(
    NAME    09_packet_pipeline
    SOURCES src/09_packet_pipeline/main.cpp
)

add_net_example(
    NAME    10_lock_free_ring
    SOURCES src/10_lock_free_ring/main.cpp
)

# ─── CTest ──────────────────────────────────────────────────────────────────
enable_testing()

# Convenience target: build + run all tests
add_custom_target(run_all
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -j4
    DEPENDS
        01_ip_utils
        02_packet_parser
        03_ring_buffer
        04_memory_pool
        05_flow_table
        06_routing_table
        07_firewall
        08_wan_selector
        09_packet_pipeline
        10_lock_free_ring
    COMMENT "Building and running all network_cplusplus examples"
)

# ─── Summary ────────────────────────────────────────────────────────────────
message(STATUS "")
message(STATUS "══════════════════════════════════════════════")
message(STATUS "  network_cplusplus build configuration")
message(STATUS "══════════════════════════════════════════════")
message(STATUS "  Build type   : ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ standard : C++${CMAKE_CXX_STANDARD}")
message(STATUS "  Target arch  : ${TARGET_ARCH}")
if(CROSS_COMPILE)
message(STATUS "  Cross prefix : ${CROSS_COMPILE}")
endif()
message(STATUS "  Install dir  : ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
message(STATUS "  Quick-start:")
message(STATUS "    cmake -B build && cmake --build build -j")
message(STATUS "    cd build && ctest --output-on-failure")
message(STATUS "")
message(STATUS "  Cross-compile ARM32:")
message(STATUS "    cmake -B build_arm32 -DTARGET_ARCH=arm32 \\")
message(STATUS "          -DCROSS_COMPILE=arm-linux-gnueabihf-")
message(STATUS "══════════════════════════════════════════════")
message(STATUS "")
