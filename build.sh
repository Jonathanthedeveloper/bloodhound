#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"

clang++ -std=c++17 -O3 -fobjc-arc -Wno-deprecated-declarations bloodhound.mm metal_backend.mm cpu_backend.cpp backend.cpp -o bloodhound \
  -framework Metal -framework Foundation \
  -I/opt/homebrew/opt/openssl@3/include \
  -L/opt/homebrew/opt/openssl@3/lib -lcrypto \
  -I/opt/homebrew/opt/libsodium/include \
  -L/opt/homebrew/opt/libsodium/lib -lsodium \
  -Wl,-rpath,/opt/homebrew/opt/openssl@3/lib \
  -Wl,-rpath,/opt/homebrew/opt/libsodium/lib \
  -pthread

echo "built ./bloodhound"
