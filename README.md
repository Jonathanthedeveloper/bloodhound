<p align="center">
  <img src="logo.webp" alt="Bloodhound logo" width="180" />
</p>

<p align="center">Multi-chain BIP-39 recovery, one fast CLI.</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

# Bloodhound

Bloodhound is a reusable 12-word and 24-word BIP-39 solver with a Metal GPU checksum scanner,
hybrid GPU+CPU PBKDF2 seed derivation, and a multi-chain address matcher. No phrase or
missing positions are hardcoded: pass any template with `?` where words are
unknown.

## What you get

- **Template solver.** Recover a phrase from partial words using `?` blanks, glob, regex, fuzzy, and list masks.
- **Checksum scan.** Enumerate every BIP-39 checksum-valid completion of a template on the GPU.
- **Seed derivation.** Hybrid Metal + CPU PBKDF2-HMAC-SHA512, with a CPU-only fallback (`--cpu-pbkdf2`).
- **Address matching.** Match derived addresses or account xpubs across 22 chains, including EVM, Bitcoin, Solana, Cosmos, and more.
- **Anagram recovery.** Reorder a known bag of words when you have the words but not the order.
- **Resumable shards.** Long-running scripts checkpoint progress and split work across machines.
- **Bundle of wordlists.** English, Spanish, French, Italian, Portuguese, Czech, Japanese, Korean, and Chinese wordlists live in `wordlists/`.

## Install

```sh
./build.sh
```

Requires Xcode command-line tools, Homebrew `openssl@3` and `libsodium`.
The Metal kernels (`sha256_scan.metal` and `secp256k1.metal`) are compiled at runtime.
Run `./bloodhound --help` for the built-in usage summary.

## Documentation

### Supported chains

The chain is auto-detected from the target address. Supported chains and their
default derivation paths:

| Chain | Address format | Default path | Curve |
|---|---|---|---|
| Solana | Base58 (`HAgk1...`) | `m/44'/501'/0'/0'` | Ed25519 (SLIP-0010) |
| Ethereum / any EVM | `0x` + 40 hex | `m/44'/60'/0'/0/0` | secp256k1 (BIP32) |
| Bitcoin | `bc1...` / `1...` / `3...` | `m/84'\|49'\|44'/0'/0'/0/0` | secp256k1 |
| Litecoin | `ltc1...` / `L...` / `M...` | `m/84'\|49'\|44'/2'/0'/0/0` | secp256k1 |
| Dogecoin | `D...` | `m/44'/3'/0'/0/0` | secp256k1 |
| Tron | `T...` | `m/44'/195'/0'/0/0` | secp256k1 |
| Bitcoin Cash | `bitcoincash:q...` / `1...` | `m/44'/145'/0'/0/0` | secp256k1 |
| Cosmos | `cosmos1...` | `m/44'/118'/0'/0/0` | secp256k1 |
| Osmosis | `osmo1...` | `m/44'/118'/0'/0/0` | secp256k1 |
| Akash | `akash1...` | `m/44'/118'/0'/0/0` | secp256k1 |
| Celestia | `celestia1...` | `m/44'/118'/0'/0/0` | secp256k1 |
| Neutron | `neutron1...` | `m/44'/118'/0'/0/0` | secp256k1 |
| Kava | `kava1...` | `m/44'/459'/0'/0/0` | secp256k1 |
| Terra | `terra1...` | `m/44'/330'/0'/0/0` | secp256k1 |
| Secret (SCRT) | `secret1...` | `m/44'/529'/0'/0/0` | secp256k1 |
| Crypto.org | `cro1...` | `m/44'/394'/0'/0/0` | secp256k1 |
| BNB Beacon Chain | `bnb1...` | `m/44'/714'/0'/0/0` | secp256k1 |
| Ripple (XRP) | `r...` | `m/44'/144'/0'/0/0` | secp256k1 |
| Stellar (XLM) | `G...` | `m/44'/148'/0'` | Ed25519 (SLIP-0010) |
| Sui | `0x` + 64 hex | `m/44'/784'/0'/0'/0'` | Ed25519 (SLIP-0010) |
| Aptos | `0x` + 64 hex | `m/44'/637'/0'/0'/0'` | Ed25519 (SLIP-0010) |
| NEAR | 64 hex (implicit account) | `m/44'/397'/0'` | Ed25519 (SLIP-0010) |

EVM chains (Ethereum, BNB Smart Chain, Polygon, Arbitrum, Optimism, Base, etc.)
share the `0x...` address and derivation path.

### Wordlists

By default the tool loads `english.txt` from the `wordlists/` folder next
to the executable. Pass `--wordlist NAME` to use one of the other bundled
wordlists (e.g. `spanish`, `french`, `italian`, `portuguese`, `czech`,
`japanese`, `korean`, `chinese_simplified`, `chinese_traditional`) or
`--wordlist PATH` to use any other 2048-word BIP-39 wordlist file (e.g. from
[bitcoin/bips](https://github.com/bitcoin/bips/tree/master/bip-0039)).
The wordlists are bundled in the `wordlists/` folder next to the executable,
so a bare name resolves wherever the tool is invoked from. Word lookups
accept a word in either Unicode normalization (the official wordlists are
distributed in NFD; the tool indexes both forms).

```sh
./bloodhound check --phrase "abandon ... about"        # default (english)
./bloodhound check --phrase "ábaco ..." --wordlist spanish
./bloodhound generate --words 12 --wordlist spanish --count 5
```

### How templates and counters work

- **12 words**: 128-bit entropy + 4-bit checksum.
- **24 words**: 256-bit entropy + 8-bit checksum.
- A template is 12 or 24 space-separated tokens. Each token is one of:
  - a fixed BIP-39 word (e.g. `pottery`);
  - `?`, `_`, or `*` — a blank over all 2048 words;
  - a **glob mask** where `*` matches any run of characters and `?` matches
    exactly one: `str*` (prefix), `*er` (suffix), `c*t`, `c??t` (e.g. `str*` ->
    strategy, street, strike, strong, struggle, ...);
  - a **regex mask** `re:<pattern>`, full-matched against each wordlist entry
    (e.g. `re:^pa.k$` -> park);
  - a **fuzzy mask** `~word` (BIP-39 words within edit distance 1) or `~~word`
    (within edit distance 2), for a word you think you misremembered;
  - `[a|b|c]` — a **list mask**: a blank restricted to just those words
    (`,` may be used instead of `|`).
- Up to 5 blanks per template (masked or not).
- An unmasked blank has 2048 possibilities; a masked blank has only as many as
  its mask allows. The total candidate count is the **product of the blank
  sizes**, so masks shrink the search dramatically: five unmasked blanks is
  `2048^5 ≈ 2^55`, but five blanks each narrowed to 8 candidates is only
  `8^5 = 32,768`. Use masks to turn clues ("word 2 starts with `ca`", "word 9
  is one of these") into tractable searches.
- `--start` and `--count` address this candidate counter (`--start 0` is the
  first candidate; the leftmost blank changes fastest). With masks the counter
  is mixed-radix over the blank sizes; without masks it is the original
  `2^(11*B)` space (quoting the template with no masks behaves exactly as before).
- Only roughly `1/16` (12-word) or `1/256` (24-word) of candidates pass the
  BIP-39 checksum. `scan` prints those; `target` additionally derives seeds,
  keys, and addresses from them.

Mask examples:

```sh
# Word 2 starts with "ca", word 5 starts with "pa" (2 blanks, tiny space)
./bloodhound target --target <ADDRESS> \
  --template 'easy fa* knock arctic ey* magnet fatigue various evolve calm inflict give'

# Word 2 is one of a known short list
./bloodhound target --target <ADDRESS> \
  --template 'easy [fashion|fabric|face] knock arctic eye magnet fatigue various evolve calm inflict give'
```

### `target` — match an address from a phrase template

```sh
./bloodhound target \
  --target <ADDRESS> \
  --template '<12 or 24 tokens, ? for each unknown word>'
```

On a match, it prints the full phrase, chain, address type (if applicable),
derivation path, matched address, and key material (`pubhex`, `privhex`, and
`privkey(base58)` for Solana, `privkey(StrKey)` for Stellar, or WIF for
secp256k1 chains), then exits `0`.

In target mode, checksum-valid candidates are split, by a shared work-stealing
cursor, between the Metal PBKDF2-HMAC-SHA512 kernel (double-buffered) and CPU
worker threads that derive PBKDF2 seeds directly using the CPU's hardware
SHA-512. Both devices run at once and the split self-balances to whichever is
faster. Pass `--cpu-pbkdf2` to force the CPU-only path (useful for comparison or
fallback).

#### Examples

```sh
# Solana (auto-detected)
./bloodhound target \
  --target 3t1R8Bp8aZKq3oG2zjx7eqJxTaakAkR9LuDuu6wWMRux \
  --template 'easy ? knock arctic ? magnet fatigue various evolve calm inflict give'

# Ethereum
./bloodhound target --target 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 \
  --template 'abandon abandon abandon abandon ? abandon abandon abandon abandon abandon abandon about'

# Bitcoin native segwit
./bloodhound target --target bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu \
  --template 'abandon abandon abandon abandon ? abandon abandon abandon abandon abandon abandon about'

# Cosmos
./bloodhound target --target cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4 \
  --template 'abandon abandon abandon abandon ? abandon abandon abandon abandon abandon abandon about'

# Force CPU PBKDF2 instead of Metal
./bloodhound target --target <ADDRESS> --template '...' --cpu-pbkdf2
```

Exit status: `0` match found; `1` no match in the scanned range (or invalid
template/checksum when all words are fixed); `2` bad arguments.

#### Overrides

```sh
--chain NAME           force the chain (see --help for names)
--address-type T       bitcoin/litecoin: p2pkh | p2wpkh | p2sh-p2wpkh
                       bitcoin-cash: cashaddr | legacy (alias for p2pkh)
--path PATH            alternate derivation path (repeatable; match any)
```

Also accepted: `bech32` / `segwit` / `native-segwit` for `p2wpkh`;
`p2sh` / `nested-segwit` / `bip49` for `p2sh-p2wpkh`; `legacy` for `p2pkh`.

Sui and Aptos both encode as `0x` + 64 hex, so disambiguate them:

```sh
./bloodhound target \
  --target 0x5e93a736d04fbb25737aa40bee40171ef79f65fae833749e3c089fe7cc2161f1 \
  --chain sui \
  --template '...'
```

Bitcoin Cash legacy addresses (`1...`) collide with Bitcoin, so use:

```sh
./bloodhound target --target 1mW6fDEMjKrDHvLvoEsaeLxSCzZBf3Bfg \
  --chain bitcoin-cash --address-type legacy --template '...'
```

Each word fixed in the template reduces the search by `2048x`. With 2 blanks
left the search finishes in seconds; with 3 blanks it takes minutes to hours.

---

### `scan` — list checksum-valid phrases matching a template

`scan` uses only the Metal checksum scanner and does not derive keys or check
any address. It prints every checksum-valid completion:

```sh
./bloodhound scan \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?' \
  --start 0 --count 2048 --limit 10
```

Output line format:

```text
match[0] ctr=3 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

- `--limit N` stops after `N` printed phrases (default 10).
- `--count N` limits how many candidates are scanned.
- `--seconds S` stops after `S` seconds.
- `--start N` begins at candidate counter `N`.

Save just the phrases from a 2-blank scan (about 262,144 valid 12-word
phrases from 4,194,304 candidates):

```sh
./bloodhound scan \
  --template 'word1 ? word3 word4 ? word6 word7 word8 word9 word10 word11 word12' \
  --count 4194304 --limit 300000 --quiet \
  | sed -E 's/^match\[[0-9]+\] ctr=[0-9]+ //' > valid_completions.txt
```

With `--quiet`, progress lines are suppressed (scan matches still print to
stdout).

---

### xpub matching and the gap limit

Two `target`-mode options help when you know *where* funds are but not the exact
address.

#### `--xpub` — match against an account extended public key

If you have your account's extended public key (xpub) but lost words of the
mnemonic, match seeds directly against it — no individual address needed. Each
candidate seed's BIP32 account node is compared to the xpub (its chain code +
public key), so a single xpub covers every address under that account.

```sh
# Recover the phrase behind an account xpub (secp256k1 chains only)
./bloodhound target --xpub xpub6D36F...fWeRQ --chain ethereum \
  --template 'easy fashion knock arctic eye magnet fatigue various evolve calm ? give'
```

- Works on secp256k1 chains (Ethereum, Bitcoin, Litecoin, Cosmos, …), not on
  Ed25519 chains (Solana, Sui, …), which have no extended public keys.
- Default account node is `m/44'/<coin>'/0'`. For BIP49 (ypub) or BIP84 (zpub)
  layouts, pass the account path with `--path`, e.g. `--path "m/84'/0'/0'"`.
- Only the chain code and public key are compared, so the xpub's own
  version/depth metadata does not need to match.
- `derive` prints a phrase's `account-xpub (m/44'/<coin>'/0')` line, handy for
  testing and for exporting your own xpub.

#### `--gap N` — sweep unknown address indices

When you know the right seed/template and chain but not which address index holds
the funds, `--gap N` also derives the last path element at indices `0..N` and
matches any of them.

```sh
# Try address indices 0..20 under the default path
./bloodhound target --target 0x6a3e...db14 --chain ethereum --gap 20 \
  --template 'easy ? knock arctic ? magnet fatigue various evolve calm inflict give'
```

The matched path (e.g. `m/44'/60'/0'/0/3`) is reported with the hit. Each extra
index multiplies the per-candidate derivation work, so keep the gap modest.

---

### `anagram` — recover a phrase whose words are known but the order is not

Use this when you have the right words but the order is scrambled (a shuffled
paper backup, word magnets, a jumbled list). BIP-39 is order-sensitive, so each
arrangement is a different wallet. `anagram` permutes a `--bag` of words over the
blank positions, keeps only checksum-valid arrangements, and derives/matches each
against `--target`.

```sh
# Whole phrase scrambled: permute all 12 (or 24) bag words
./bloodhound anagram --target <ADDRESS> \
  --bag 'easy fashion knock arctic eye magnet fatigue various evolve calm inflict give'

# Only some positions unknown: pin the rest with a template, float the bag words
# into the blanks (here the last three words, in some order)
./bloodhound anagram --target <ADDRESS> \
  --template 'word1 word2 ... word21 ? ? ?' \
  --bag 'churn album juice'
```

- Without `--template`, the `--bag` must be a full 12 or 24 words and all
  positions are permuted.
- With `--template`, fixed words pin their positions and the `--bag` fills the
  blanks; the bag size must equal the number of blanks.
- Duplicate words in the bag are handled (identical arrangements are not retried).
- `--chain`, `--address-type`, and `--path` work as in `target`.
- `--seconds S` time-boxes the search; the run is multi-threaded on the CPU.

Cost grows as the factorial of the number of floating words: a handful of blanks
is instant, a full 12-word scramble is `12! ≈ 4.8e8` arrangements (minutes on
CPU), and a full 24-word scramble is infeasible — pin as many positions as you
can with `--template`.

---

### `generate` — brute-force checksum-valid BIP-39 phrases

`generate` enumerates entropy counters and emits checksum-valid 12- or 24-word
BIP-39 phrases. It does not use a template.

```sh
# 12-word phrases
./bloodhound generate --words 12 --count 10

# 24-word phrases
./bloodhound generate --words 24 --count 10

# Start at a specific entropy counter
./bloodhound generate --words 24 --start 0 --count 100

# Write only phrases to a file (stats go to stderr, or suppress with --quiet)
./bloodhound generate --words 12 --start 0 --count 100000 --quiet > phrases12.txt
```

Example output:

```text
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon actual
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon age
```

Default `--count` is 10. `--limit N` also caps the number of printed phrases,
`--seconds S` caps runtime, and `--quiet` suppresses the summary statistics
line on stderr.

#### Run forever

Pass `--forever` (alias `--infinite`) to keep generating until you stop it with
Ctrl-C, a write error, or an explicit `--seconds S`:

```sh
./bloodhound generate --words 12 --forever > phrases12.txt
./bloodhound generate --words 24 --start 0 --forever > phrases24.txt
./bloodhound generate --words 12 --forever --seconds 3600 --quiet > phrases12.txt
```

- `--forever` ignores `--count` and `--limit`; the counter wraps modulo 2^64
  after the maximum value.
- Unless `--quiet` is set, progress statistics (`generated`, `rate`,
  `last_ctr`) are written to stderr every ~5 seconds.
- If stdout closes (for example `| head -n 10`) or the disk fills up, writes
  fail and the solver exits with status 1 rather than spinning silently.
- Output volume is roughly 100 bytes per 12-word phrase; at around 1M
  phrases/s that is ~100 MB/s (~350 GB/hour), so redirect to a file or pipe it
  somewhere with enough space.

`generate` is deterministic from the entropy counter (the counter occupies the
low 64 bits of the entropy); it is for reproducible enumeration and recovery,
not cryptographic wallet generation. For a new real wallet, use a secure wallet
or CSPRNG.

---

### `check` and `derive` — inspect a complete phrase

```sh
./bloodhound check  --phrase "<12 or 24 words>"
./bloodhound derive --phrase "<12 or 24 words>"
./bloodhound derive --phrase "<12 or 24 words>" --chain ethereum
./bloodhound derive --phrase "<12 or 24 words>" --chain bitcoin --address-type p2pkh
./bloodhound derive --phrase "<12 or 24 words>" --chain litecoin --address-type p2wpkh
./bloodhound derive --phrase "<12 or 24 words>" --chain bitcoin-cash --address-type legacy
./bloodhound derive --phrase "<12 or 24 words>" --chain solana --path "m/44'/501'/1'/0'"
```

- `check` prints word count and checksum validity (exit `1` if invalid).
- `derive` validates the phrase, then prints chain, address type (if relevant),
  path, address, `pubhex`, private key in a chain-appropriate format if
  supported (`privkey(base58)`, `privkey(StrKey)`, or `privkey(WIF)`), and
  `privhex`.
- Without `--target`, `--chain` defaults to Solana and `--path` defaults to the
  chain-specific path shown in the table above.

Example output:

```text
words: 12 checksum: VALID (got 0x3, expected 0x3)
chain:  solana
path:   m/44'/501'/0'/0'
address: HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk
pubhex: f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7
privkey(base58): 4m6wvvyb9xdht29bJUwmLgB7r7J3mwEPV4AzHKC4Kg2p
privhex: 37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445
```

---

### Long-running / resumable target search

```sh
./run_forever.sh <ADDRESS> '<12 or 24-word template with ?>' [START] [END] [CHUNK] [OUTDIR]
```

Defaults:

- `START = 0` (or the saved checkpoint if one exists)
- `END = total candidate count for the template` (masks included; plain `?` blanks give `2^(11 * B)` as before)
- `CHUNK = 68719476736` (`2^36`, capped to the remaining range)
- `OUTDIR = ./brute`

The script `caffeinate`s the solver, runs each `CHUNK` in a separate `./bloodhound
target` invocation, appends output to `$OUTDIR/run.log`, and writes the next
counter to `$OUTDIR/checkpoint` after every completed chunk. Re-run the same
command after interruption to resume from the checkpoint. It exits `0` when a
match is found, `1` if `END` is reached with no match, and `3` if a chunk ends
without a clean no-match result (checkpoint is not advanced).

Chain is auto-detected. For Sui/Aptos or other overrides, pass extra flags
through `SOLVER_ARGS`:

```sh
SOLVER_ARGS='--chain sui' \
  ./run_forever.sh \
    0x5e93a736d04fbb25737aa40bee40171ef79f65fae833749e3c089fe7cc2161f1 \
    '<template with ?>'
```

Other `SOLVER_ARGS` examples: `--cpu-pbkdf2`, `--path "m/44'/501'/1'/0'"`,
`--address-type p2pkh`, `--seconds 3600`.

#### Splitting a search across machines

Every range is disjoint, so you can shard the counter space across machines or
terminals. Point each shard at its own output directory:

```sh
# Shard 0 of 4 over 2^33 candidates
./run_forever.sh <ADDRESS> '<template>' 0 2147483648 268435456 ./brute-shard0
# Shard 1 of 4
./run_forever.sh <ADDRESS> '<template>' 2147483648 4294967296 268435456 ./brute-shard1
# ...

# Or split by chunk without checkpoints:
./bloodhound target --target <ADDRESS> --template '<template>' --start 0 --count 268435456
```

`run_shards.sh` automates the split into N equal shards, launches the ones this
host owns, gives each its own checkpoint directory, and stops the rest as soon
as one shard finds a match (exit 0):

```sh
# All shards on this host (only useful on a multi-GPU host; see caveat below)
./run_shards.sh <ADDRESS> '<template>' 4 ./brute-shards 17179869184

# Multi-machine: same command on every host, different SHARDS list
SHARDS="0 1 2 3" ./run_shards.sh <ADDRESS> '<template>' 16 ./brute-shards
SHARDS="4 5 6 7" ./run_shards.sh <ADDRESS> '<template>' 16 ./brute-shards
```

Exit status: `0` match found, `1` all owned shards exhausted with no match,
`3` a shard failed (e.g. runtime error).

**Single-machine caveat:** the solver already uses all CPU cores and 100% of the
default Metal GPU, so running several shards at once on one Mac only makes them
contend for the same GPU/cores — total throughput does not increase. Parallel
shards pay off across separate machines (or separate GPUs). On macOS `bloodhound`
opens the system default Metal device only; a multi-GPU host still needs a
device-selection option or one VM per GPU.

---

### Options reference

```text
--template STR     12- or 24-word template; ?/_/* mark unknown words (required for scan/target)
--chain NAME       chain name (see supported chains; auto-detected from target)
--address-type T   bitcoin/litecoin: p2pkh | p2wpkh | p2sh-p2wpkh
                   bitcoin-cash: cashaddr | legacy
--path PATH        derivation path (repeatable; chain-specific default)
--start N          starting counter (default 0)
--count N          number of counter values to search/generate
--limit N          stop after N phrases (scan default 10; generate defaults to count)
--forever          generate: run until interrupted or --seconds (alias --infinite)
--seconds S        stop after S seconds
--batch N          candidates per GPU dispatch (auto by default)
--capacity N       checksum-match buffer size (auto by default)
--threads N        GPU grid threads (default 65536)
--cpu-pbkdf2       target mode: derive seeds on CPU instead of Metal GPU
--wordlist PATH    use PATH instead of <exe-dir>/wordlists/english.txt (default)
--quiet            suppress progress/statistics lines
--info             print the template's candidate count and exit
--words 12|24      generate: word count (required)
--phrase STR       derive/check: complete 12- or 24-word phrase
--target ADDR      target: address to match (required)
-h, --help         show built-in usage
```

Mode aliases: `generate` and `gen` are equivalent.

---

### Performance and estimates

Measured on this Apple M5 (10-core CPU/GPU, 16 GB):

- Generic GPU checksum scan (24-word, 5 blanks): **~113 million candidates/sec**
- PBKDF2-HMAC-SHA512 seed derivation, `target` mode on Solana
  (12 words, 2 blanks, 4,194,304 candidates, 262,900 checksum-valid):
  - **hybrid GPU+CPU (default): ~13.8 s end-to-end, ~19,000 seeds/sec**
  - GPU PBKDF2 alone: ~22.5 s, ~11,700 seeds/sec
  - CPU PBKDF2 alone (`--cpu-pbkdf2`): ~24 s, ~11,000 seeds/sec
- `target` on Solana (24 words, 2 blanks, 4,194,304 candidates, 16,499
  checksum-valid): **~1 s** end-to-end (scan-bound at this blank count)

Apple CPU cores have hardware SHA-512 (`FEAT_SHA512`), so a few CPU cores match
the Metal GPU kernel at PBKDF2. Running only one device leaves the other idle;
the default `target` path runs **both at once** over a shared work-stealing
cursor, so their throughputs add (~1.6x over either device alone here, and the
split self-balances to whichever device is faster). `--cpu-pbkdf2` forces the
CPU-only path.

#### GPU secp256k1 (experimental)

For secp256k1 chains (Ethereum, Bitcoin, Cosmos, …) the cost is dominated by
elliptic-curve scalar multiplication, not PBKDF2. `secp256k1.metal` implements
256-bit field arithmetic and fixed-base `k*G` on the GPU. Measured on this M5:

- **GPU `k*G`: ~96,000 /sec**
- CPU `k*G` (one core, OpenSSL): ~7,300 /sec (~13x slower per core)

The scalar multiply returns the Jacobian point; the single modular inverse
(affine conversion) is done on the CPU. Two subcommands validate it against
OpenSSL and are worth running after any change to the Metal field code:

```sh
./bloodhound fe-selftest  --count 4096   # field arithmetic vs OpenSSL BN
./bloodhound secp-selftest --count 200000 # full k*G vs OpenSSL, with timings
```

For secp256k1 chains, `target` recovery **defaults** to a GPU-accelerated path.
Each window of checksum-valid candidates is derived with PBKDF2 split across the
GPU (`bip39_seed_kernel`) and the CPU cores **concurrently** — roughly half
each, so both devices derive seeds at once instead of the GPU idling — then the
GPU batches every EC scalar multiply (non-hardened parent public keys and the
final public key) with the comb kernel while the CPU does the BIP32 CKD and
affine conversion in parallel. Pass `--cpu-pbkdf2` to force the pure-CPU
fallback. ed25519 chains (Solana, Sui, …) and `--xpub` use the CPU/GPU-PBKDF2
consumer instead.

The `k*G` kernel uses a **windowed fixed-base (comb) table**: a 64 KiB table of
`G` multiples (64 four-bit windows x 16 digits) is precomputed on the CPU and
uploaded once, so each scalar multiply is 64 point-additions with no doublings.
This runs at **~1.39 M k*G/s** on the M5 (vs ~96 k/s for plain double-and-add,
and ~7.8 k/s on one OpenSSL CPU core) — verified identical to OpenSSL by
`secp-selftest`.

**Performance (M5, 12-word 2-blank Ethereum, full scan of 262,900 checksum-valid
candidates), verified identical results across paths:**

| path | wall | notes |
|------|------|-------|
| GPU secp, split PBKDF2 (default) | **~11.5 s** | GPU+CPU PBKDF2 concurrently + GPU comb EC |
| GPU secp, CPU-only PBKDF2 | 18.3 s | earlier default; GPU idle during PBKDF2 |
| CPU only (`--cpu-pbkdf2`) | 42 s | all cores, hardware SHA-512 |
| old hybrid (GPU PBKDF2 + serial CPU EC) | 54 s | single-threaded key derivation starved cores |

The default path is **~3.7x faster than pure CPU** and ~4.7x the old hybrid.
Splitting PBKDF2 across both devices removed the single biggest waste — the GPU
sitting idle while the CPU ran every PBKDF2 — and cut the wall from 18.3 s to
~11.5 s.

Wall time for a real recovery is proportional to where the seed falls in the
search: the path scans in counter order, so the average case is ~half a full
scan. The remaining floor is PBKDF2 throughput (2048 HMAC-SHA512 per candidate),
now spread across the GPU and all CPU cores. The next lever is overlapping a
window's EC+affine stage with the next window's PBKDF2 (and batch-inverting the
affine step), which would hide the ~2–3 s currently spent outside PBKDF2.

Seed-derivation estimates below use the ~19,000 seeds/sec hybrid rate:

- 3 unknown words (9 words fixed):
  - 12 words: 2^33 (~8.6B) candidates, ~537M seeds -> **~7.8 hours**
  - 24 words: 2^33 (~8.6B) candidates, ~33.6M seeds -> **~30 minutes**
- 4 unknown words (8 words fixed): 12-word ~1.8 years, 24-word ~42 days
- 5 unknown words (7 words fixed):
  - 12 words: 2^55 candidates -> ~3,700 years
  - 24 words: 2^55 candidates -> ~235 years

The estimates above are PBKDF2-bound and apply to Ed25519/SLIP-0010 chains such
as Solana, Sui, Aptos, Stellar and NEAR. secp256k1 chains (Ethereum, Bitcoin,
Cosmos, etc.) are instead limited by CPU EC key derivation at roughly
2,500-4,000 seeds/sec on this machine.

A full 5-blank search is not practical on one Mac. Fixing 2-3 blanks with
clues/guesses makes it fast; without enough fixed words, split disjoint
`--start`/`--count` ranges across many machines (or use `run_forever.sh` with
checkpointing).

#### Hardware needed for a 5-minute sweep

The current 359,396,812,320-candidate masked search is:

- 359.4B candidates to scan (checksum-valid after 1/256 for 24 words:
  **1.404B seeds** to derive).
- At the observed M5 hybrid rate **7.7 MH/s ≈ 30k seeds/sec**, it takes
  **~13 hours**.
- A 5-minute (300 s) sweep needs **~1.20B candidates/sec** and
  **~4.68M PBKDF2 seeds/sec**, i.e. **~154x** this Mac.

Per-seed cost is 2048 PBKDF2-HMAC-SHA512 iterations ≈ 4096 SHA-512
compressions, so 4.68M seeds/s ≈ **19 GH/s of SHA-512 compression**. Published
hashcat benchmarks (`mode 1700` raw SHA-512 and `mode 12100`
PBKDF2-HMAC-SHA512) scaled to 2048 iterations give:

| Hardware | SHA-512 (hashcat 1700) | Est. BIP-39 seeds/s | 359.4B sweep |
|---|---:|---:|---:|
| This Apple M5 (hybrid, measured) | — | ~30k | ~13 h |
| 1× RTX 4090 (stock) | 7.48 GH/s | ~1.5M | ~15.5 min |
| 1× RTX 5090 (stock) | 10.05 GH/s | ~2.0M | ~11.5 min |
| 3× RTX 4090 | 22.4 GH/s | ~4.5M | **~5.2 min** |
| 4× RTX 4090 | 29.9 GH/s | ~6.0M | **~3.9 min** |
| 2× RTX 5090 | 20.1 GH/s | ~4.0M | ~5.9 min |
| 3× RTX 5090 | 30.1 GH/s | ~6.0M | **~3.9 min** |

The second bottleneck at that speed is address derivation for every
checksum-valid seed: measured libsodium `crypto_sign_seed_keypair` is **58.1k
keypairs/sec on one M5 core**; adding SLIP-0010 HMAC-SHA512 and base58 brings
it to roughly 40k addresses/sec/core. So 4.68M addresses/sec needs roughly
**120+ CPU cores** (e.g. a 128-core EPYC/Xeon host alongside the GPUs) unless
the Solana address derivation is moved to a GPU kernel. The checksum scan
itself is cheap: 1.2B candidates/s is ~10x the M5 GPU scan rate and well under
one RTX 4090's SHA-256 rate.

Practical 5-minute configurations:

- **4× RTX 4090 + 128-core CPU host** (or 3× 5090 + 128 cores) — GPU and CPU
  balanced at ~4-6M seeds/sec.
- If you rent that by the hour, it is on the order of a few dollars per hour,
  so the compute for a 5-minute run costs well under $1 plus setup.
- All shards are independent and resumable, so `run_shards.sh` (above) is the
  way to drive those GPUs/hosts in parallel.

Notes:

- The hybrid GPU+CPU PBKDF2 path is used only in `target` mode; `scan` uses the
  separate checksum kernel, and `generate` is pure CPU.
- A checksum-valid phrase is not necessarily a useful/funded wallet; `scan` and
  `generate` only guarantee BIP-39 checksum validity.
- `run_forever.sh` uses the default hybrid path unless you pass `--cpu-pbkdf2`
  in `SOLVER_ARGS`.

## Contributing

Small, focused fixes are welcome. Build with `./build.sh`, run `./bloodhound --help`,
and verify the Metal field code with `./bloodhound secp-selftest --count 200000`
before opening a pull request.

## License

MIT — see [LICENSE](LICENSE).
