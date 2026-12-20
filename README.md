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

Bloodhound is a BIP-39 recovery tool for 12/24-word phrases. It scans checksum-valid candidates on Apple Metal, derives seeds with hybrid GPU+CPU PBKDF2, and matches addresses across 22 chains. Templates are explicit — no hardcoded phrase or positions.

## Install

### macOS (Metal)
```sh
./build.sh
```
Requires Xcode command-line tools, plus Homebrew `openssl@3` and `libsodium`.

### Portable CPU build (Linux / Windows / Termux)
```sh
cmake -S . -B build -DBLOODHOUND_PORTABLE=ON
cmake --build build -j
```
Requires a C++17 compiler, OpenSSL, and libsodium. The portable build runs CPU-only (no Metal/CUDA yet); GPU backends are being added.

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

Example: `--start 0 --count 1000000` tests the first 1,000,000 guesses; the next shard is `--start 1000000 --count 1000000`. `run_shards.sh` / `run_forever.sh` automate this with checkpoints.

### Chains

Chain is auto-detected from the target address (override with `--chain`). Supports Solana, Ethereum/EVM, Bitcoin, Litecoin, Dogecoin, Tron, Bitcoin Cash, Cosmos/Osmosis/Akash/Celestia/Neutron/Kava/Terra/Secret/Crypto.org/BNB Beacon, Ripple, Stellar, Sui, Aptos, and NEAR. Use `--address-type` for Bitcoin/Litecoin formats (`p2pkh`, `p2wpkh`, `p2sh-p2wpkh`, `cashaddr`) and `--path` to override derivation.

### Wordlists

Bundled official BIP-39 lists live in `wordlists/` (English default): `english`, `spanish`, `french`, `italian`, `portuguese`, `czech`, `japanese`, `korean`. Select with `--wordlist <name>` or pass a path to any 2048-word list.

### Useful flags

- `--xpub KEY` — match an account xpub instead of an address (secp256k1 chains).
- `--gap N` — also try address indices `0..N`.
- `--cpu-pbkdf2` — force CPU-only seed derivation.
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

## Contributing

Small, focused fixes are welcome. Build with `./build.sh` and run `./bloodhound --help` (and `./bloodhound secp-selftest --count 200000` after Metal changes) before opening a pull request.

## License

MIT — see [LICENSE](LICENSE).
