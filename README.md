<p align="center">
  <img src="logo.webp" alt="Bloodhound logo" width="160" />
</p>

<h1 align="center">Bloodhound</h1>
<p align="center">Multi-chain BIP-39 recovery, one fast CLI.</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#reference">Reference</a> ·
  <a href="#performance">Performance</a> ·
  <a href="#license">License</a>
</p>

Bloodhound is a BIP-39 recovery tool for 12/24-word phrases. It scans checksum-valid candidates on GPU (Metal, CUDA, Vulkan, or OpenCL) or CPU, derives seeds with PBKDF2, and matches addresses across 22 chains. Templates are explicit — no hardcoded phrase or positions.

## Install

### macOS (Metal + OpenCL)
```sh
./build.sh
```
Requires Xcode command-line tools, plus Homebrew `openssl@3` and `libsodium`.

### Cross-platform CMake build (Linux / Windows / macOS)
```sh
cmake -S . -B build
cmake --build build -j
```
Auto-detects available GPU backends (Metal on macOS, CUDA if `nvcc` is present, Vulkan if the Vulkan SDK + `glslc`/`glslangValidator` are present, and OpenCL if OpenCL headers/ICD are present). Requires a C++17 compiler, OpenSSL, and libsodium.

On macOS, the Vulkan backend can run on top of Metal via MoltenVK:
```sh
brew install vulkan-headers vulkan-loader molten-vk vulkan-tools
cmake -S . -B build-vk -DBLOODHOUND_VULKAN=ON -DCMAKE_PREFIX_PATH=/opt/homebrew
cmake --build build-vk -j
```

### Portable CPU-only build (Linux / Windows / Termux)
```sh
cmake -S . -B build -DBLOODHOUND_PORTABLE=ON
cmake --build build -j
```
On Android/Termux:
```sh
pkg install clang cmake openssl libsodium
cmake -S . -B build -DBLOODHOUND_PORTABLE=ON
cmake --build build -j
```

### Backends (`--backend`)

| Backend | Checksum scan | PBKDF2 | secp256k1 | Platform / Notes |
|---|:---:|:---:|:---:|---|
| `auto` | yes | yes | yes | Picks Metal → CUDA → Vulkan → OpenCL → CPU |
| `metal` | GPU | GPU+CPU | GPU | macOS Apple Silicon / AMD |
| `cuda` | GPU | GPU | GPU | NVIDIA GPUs (`nvcc` auto-detected by CMake) |
| `vulkan` | GPU | CPU | GPU | Cross-vendor GPUs (Vulkan SDK + `glslc`/`glslangValidator`) |
| `opencl` | GPU | GPU | GPU | Cross-vendor GPUs (NVIDIA/AMD/Intel/Apple/ARM/PoCL) |
| `cpu` | CPU | CPU | CPU | Always available everywhere |

GPU backends accelerate secp256k1 public-key derivation with a batched comb kernel; PBKDF2 runs on the GPU when supported (Metal, CUDA, OpenCL) and falls back to the CPU otherwise. Run `./bloodhound secp-selftest --backend <name>` to validate a backend's k*G output against OpenSSL on your hardware.

## Usage

```sh
# Recover a phrase from a template (auto-detects chain from the address)
./bloodhound target --target <ADDRESS> \
  --template 'word1 ? word3 ? word5 word6 word7 word8 word9 word10 word11 word12'

# List checksum-valid completions (no key derivation)
./bloodhound scan --template 'word1 ? word3 ? word5 ...' --limit 10

# Recover when the words are known but order is scrambled
./bloodhound anagram --target <ADDRESS> --bag 'word1 word2 ... word12'

# Generate checksum-valid phrases
./bloodhound generate --words 12 --count 10

# Check / derive a complete phrase
./bloodhound check  --phrase "word1 ... word12"
./bloodhound derive --phrase "word1 ... word12" --chain ethereum
```

Run `./bloodhound --help` for the full flag list.

## Reference

### Templates and masks

A template is 12 or 24 space-separated tokens. Up to 5 blanks are supported.

| Token | Meaning |
|---|---|
| `word` | fixed BIP-39 word |
| `?` / `_` / `*` | any of the 2048 words |
| `str*` `*er` `c?t` | glob (`*` any run, `?` one char) |
| `re:^pa.k$` | regex, full match against the wordlist |
| `~word` / `~~word` | fuzzy match (edit distance 1 / 2) |
| `[a\|b\|c]` | explicit word list |

Masks narrow the search space (product of per-blank candidates), so clues like “starts with `ca`” make searches much smaller.

### Ranges (`--start` / `--count`)

Candidates are an ordered list (`0` to `total-1`; see `--info`).

- `--start N` — begin at candidate `N` (default `0`).
- `--count N` — test `N` candidates from there.
- `--limit N` (scan) — stop after `N` valid matches.

Example: `--start 0 --count 1000000` tests the first 1,000,000 guesses; the next shard is `--start 1000000 --count 1000000`.

### Chains

Chain is auto-detected from the target address (override with `--chain`). Supports Solana, Ethereum/EVM, Bitcoin, Litecoin, Dogecoin, Tron, Bitcoin Cash, Cosmos/Osmosis/Akash/Celestia/Neutron/Kava/Terra/Secret/Crypto.org/BNB Beacon, Ripple, Stellar, Sui, Aptos, and NEAR. Use `--address-type` for Bitcoin/Litecoin formats (`p2pkh`, `p2wpkh`, `p2sh-p2wpkh`, `cashaddr`) and `--path` to override derivation.

### Wordlists

Bundled official BIP-39 lists live in `wordlists/` (English default): `english`, `spanish`, `french`, `italian`, `portuguese`, `czech`, `japanese`, `korean`. Select with `--wordlist <name>` or pass a path to any 2048-word list.

### Useful flags

- `--xpub KEY` — match an account xpub instead of an address (secp256k1 chains).
- `--gap N` — also try address indices `0..N`.
- `--cpu-pbkdf2` — force the CPU-only derivation path (CPU PBKDF2 + secp256k1).
- `--seconds S` — time limit; `--forever` keeps `generate` running.
- `--info` — print the template's total candidate count.

## Performance

Measured on an Apple M5 (10-core CPU/GPU, 16 GB):

| What | Throughput |
|---|---:|
| BIP-39 checksum scan (GPU, 24-word) | ~113M candidates/s |
| Seed derivation (PBKDF2-HMAC-SHA512, hybrid GPU+CPU) | ~19,000 seeds/s |
| Seed derivation (CPU only, `--cpu-pbkdf2`) | ~11,000 seeds/s |
| secp256k1 public-key derivation (GPU comb, Metal) | ~1.39M keys/s |
| secp256k1 public-key derivation (CPU, 1 core, OpenSSL) | ~7.8k keys/s |

Only checksum-valid candidates are fully derived (~1/16 for 12-word, ~1/256 for 24-word). Actual time depends on hardware and where the match falls.

| Unknown words | 12-word phrase | 24-word phrase |
|---:|---:|---:|
| 2 | seconds | ~1 second |
| 3 | ~8 hours | ~30 minutes |
| 4 | years (not practical on one machine) | ~42 days |
| 5 | not practical | not practical |

## Testing

Run the full unit + CLI test suite via CTest:

```sh
cmake -S . -B build -DBLOODHOUND_PORTABLE=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

After building the binary, you can also run the CLI suite and GPU selftests directly:

```sh
bash tests/cli_test.sh ./bloodhound
./bloodhound fe-selftest --count 1024
./bloodhound secp-selftest --count 200000                 # auto-selected backend
./bloodhound secp-selftest --backend opencl --count 4096  # specific backend
```

## Contributing

Small, focused fixes are welcome. Run the test suite above (and the relevant `fe-selftest` / `secp-selftest --backend <name>` after GPU math or backend changes) before opening a pull request.

## License

MIT — see [LICENSE](LICENSE).
