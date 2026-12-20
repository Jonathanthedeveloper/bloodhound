#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

OPENSSL_CFLAGS=""
OPENSSL_LIBS="-lcrypto"
SODIUM_CFLAGS=""
SODIUM_LIBS="-lsodium"

if command -v pkg-config >/dev/null 2>&1; then
  OPENSSL_CFLAGS="$(pkg-config --cflags openssl 2>/dev/null || true)"
  OPENSSL_LIBS="$(pkg-config --libs openssl 2>/dev/null || echo -lcrypto)"
  SODIUM_CFLAGS="$(pkg-config --cflags libsodium 2>/dev/null || true)"
  SODIUM_LIBS="$(pkg-config --libs libsodium 2>/dev/null || echo -lsodium)"
elif command -v brew >/dev/null 2>&1; then
  OSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || true)"
  if [ -n "$OSSL_PREFIX" ]; then
    OPENSSL_CFLAGS="-I$OSSL_PREFIX/include"
    OPENSSL_LIBS="-L$OSSL_PREFIX/lib -lcrypto"
  fi
  SODIUM_PREFIX="$(brew --prefix libsodium 2>/dev/null || true)"
  if [ -n "$SODIUM_PREFIX" ]; then
    SODIUM_CFLAGS="-I$SODIUM_PREFIX/include"
    SODIUM_LIBS="-L$SODIUM_PREFIX/lib -lsodium"
  fi
fi

OPENCL_FLAGS="-DBLOODHOUND_USE_OPENCL=0"
OPENCL_LIBS=""
if [ -d /System/Library/Frameworks/OpenCL.framework ]; then
  OPENCL_FLAGS="-DBLOODHOUND_USE_OPENCL=1"
  OPENCL_LIBS="-framework OpenCL"
fi

clang++ -std=c++17 -O3 -Wall -Wextra -pedantic -pthread \
  src/bloodhound.mm src/bip32.cpp src/checkpoint.cpp src/metal_backend.mm src/opencl_backend.cpp \
  src/vulkan_backend.cpp src/cpu_backend.cpp src/backend.cpp src/secp_gpu.cpp \
  -o bloodhound \
  -framework Foundation -framework Metal $OPENCL_LIBS \
  $OPENSSL_CFLAGS $OPENSSL_LIBS $SODIUM_CFLAGS $SODIUM_LIBS \
  -DBLOODHOUND_USE_METAL=1 $OPENCL_FLAGS -DBLOODHOUND_USE_VULKAN=0 -DBLOODHOUND_USE_CUDA=0

echo "built ./bloodhound"
