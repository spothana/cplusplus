# cmake/toolchain-arm64.cmake
# Cross-compilation toolchain for AArch64 (ARM 64-bit)
#
# Usage:
#   cmake -B build_arm64 \
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-arm64.cmake
#
# Required package (Debian/Ubuntu):
#   sudo apt-get install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu

set(CMAKE_SYSTEM_NAME    Linux)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

# Toolchain prefix
set(CROSS_PREFIX aarch64-linux-gnu-)

set(CMAKE_C_COMPILER   ${CROSS_PREFIX}gcc)
set(CMAKE_CXX_COMPILER ${CROSS_PREFIX}g++)
set(CMAKE_AR           ${CROSS_PREFIX}ar   CACHE FILEPATH "")
set(CMAKE_RANLIB       ${CROSS_PREFIX}ranlib CACHE FILEPATH "")
set(CMAKE_STRIP        ${CROSS_PREFIX}strip  CACHE FILEPATH "")

# Sysroot (optional — set if you have a full ARM64 sysroot)
# set(CMAKE_SYSROOT /path/to/arm64-sysroot)

# Search paths
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# Architecture flags
set(ARCH_FLAGS "-march=armv8-a -mtune=cortex-a53")
set(CMAKE_C_FLAGS_INIT   "${ARCH_FLAGS}")
set(CMAKE_CXX_FLAGS_INIT "${ARCH_FLAGS}")
