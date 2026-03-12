# cmake/toolchain-arm32.cmake
# Cross-compilation toolchain for ARMv7 (ARM 32-bit hard-float)
#
# Usage:
#   cmake -B build_arm32 \
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-arm32.cmake
#
# Required package (Debian/Ubuntu):
#   sudo apt-get install gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf

set(CMAKE_SYSTEM_NAME    Linux)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(CROSS_PREFIX arm-linux-gnueabihf-)

set(CMAKE_C_COMPILER   ${CROSS_PREFIX}gcc)
set(CMAKE_CXX_COMPILER ${CROSS_PREFIX}g++)
set(CMAKE_AR           ${CROSS_PREFIX}ar    CACHE FILEPATH "")
set(CMAKE_RANLIB       ${CROSS_PREFIX}ranlib CACHE FILEPATH "")
set(CMAKE_STRIP        ${CROSS_PREFIX}strip  CACHE FILEPATH "")

# Sysroot (optional)
# set(CMAKE_SYSROOT /path/to/arm32-sysroot)

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# ARMv7-A with NEON and hard-float ABI (matches Raspberry Pi 2/3, STBs)
set(ARCH_FLAGS "-march=armv7-a -mthumb -mfpu=neon-vfpv4 -mfloat-abi=hard -mtune=cortex-a9")
set(CMAKE_C_FLAGS_INIT   "${ARCH_FLAGS}")
set(CMAKE_CXX_FLAGS_INIT "${ARCH_FLAGS}")
