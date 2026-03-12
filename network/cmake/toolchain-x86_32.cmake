# cmake/toolchain-x86_32.cmake
# Build 32-bit x86 binaries on a 64-bit x86 host
#
# Usage:
#   cmake -B build_x86_32 \
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-x86_32.cmake
#
# Required package (Debian/Ubuntu):
#   sudo apt-get install gcc-multilib g++-multilib

set(CMAKE_SYSTEM_NAME    Linux)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR i686)

# Use the host compiler with -m32
set(CMAKE_C_COMPILER   gcc)
set(CMAKE_CXX_COMPILER g++)

set(ARCH_FLAGS "-m32 -march=i686 -mtune=generic")
set(CMAKE_C_FLAGS_INIT   "${ARCH_FLAGS}")
set(CMAKE_CXX_FLAGS_INIT "${ARCH_FLAGS}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-m32")
