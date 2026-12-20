#!/usr/bin/env bash
set -euo pipefail

BIN="${BLOODHOUND_BIN:-${1:-./bloodhound}}"
BACKEND="${BLOODHOUND_BACKEND:-cpu}"

if [ ! -x "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
  echo "bloodhound binary not found: $BIN" >&2
  exit 2
fi

pass=0
fail=0
tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/bloodhound-tests.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT

ok() { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }

expect_eq() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then ok "$name"; else
    bad "$name"
    echo "  expected: $expected"
    echo "  actual:   $actual"
  fi
}

expect_contains() {
  local name="$1" haystack="$2" needle="$3"
  if printf '%s' "$haystack" | grep -Fq -- "$needle"; then ok "$name"; else
    bad "$name"
    echo "  missing: $needle"
  fi
}

expect_not_contains() {
  local name="$1" haystack="$2" needle="$3"
  if printf '%s' "$haystack" | grep -Fq -- "$needle"; then
    bad "$name"
    echo "  unexpected: $needle"
  else
    ok "$name"
  fi
}

run_cmd() {
  # usage: run_cmd <name> <expected_exit> <stdout_file> <stderr_file> -- cmd...
  local name="$1" expected="$2" out="$3" err="$4"; shift 4
  [ "$1" = "--" ] && shift
  set +e
  "$@" >"$out" 2>"$err"
  local rc=$?
  set -e
  if [ "$rc" -eq "$expected" ]; then
    ok "$name (exit $rc)"
  else
    bad "$name (exit $rc, expected $expected)"
    echo "  stdout:"; sed -n '1,40p' "$out"
    echo "  stderr:"; sed -n '1,40p' "$err"
  fi
}

OUT="$tmpdir/out.txt"
ERR="$tmpdir/err.txt"

echo "== bloodhound CLI smoke tests =="
echo "bin=$BIN backend=$BACKEND"

# --- basic / arg parsing ---
run_cmd "help returns 0" 0 "$OUT" "$ERR" -- "$BIN" --help
expect_contains "help mentions target/scan/derive" "$(cat "$OUT" "$ERR")" "Usage:"

run_cmd "unknown arg returns 2" 2 "$OUT" "$ERR" -- "$BIN" scan --nope
expect_contains "unknown arg message" "$(cat "$ERR")" "Unknown arg"

run_cmd "missing mode returns 2" 2 "$OUT" "$ERR" -- "$BIN"

# --- check (BIP-39 checksum) ---
run_cmd "check valid phrase exits 0" 0 "$OUT" "$ERR" -- \
  "$BIN" check --phrase "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
out=$(cat "$OUT")
expect_contains "check valid reports VALID" "$out" "checksum: VALID"
expect_contains "check valid reports 12 words" "$out" "words: 12"

run_cmd "check invalid phrase exits 0 (reports INVALID)" 0 "$OUT" "$ERR" -- \
  "$BIN" check --phrase "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
expect_contains "check invalid reports INVALID" "$(cat "$OUT")" "checksum: INVALID"

run_cmd "check unknown word fails" 1 "$OUT" "$ERR" -- \
  "$BIN" check --phrase "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword"
expect_contains "unknown word error" "$(cat "$ERR")" "Invalid BIP-39 word"

run_cmd "check wrong word count fails" 1 "$OUT" "$ERR" -- \
  "$BIN" check --phrase "abandon abandon abandon"
expect_contains "wrong count error" "$(cat "$ERR")" "Need 12 or 24 words"

# --- derive golden vectors (BIP-39 standard mnemonic) ---
MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

run_cmd "derive ethereum" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain ethereum
out=$(cat "$OUT")
expect_contains "eth checksum valid" "$out" "checksum: VALID"
expect_contains "eth chain" "$out" "chain:  ethereum"
expect_contains "eth path" "$out" "path:   m/44'/60'/0'/0/0"
expect_contains "eth address" "$out" "address: 0x9858effd232b4033e47d90003d41ec34ecaeda94"
expect_contains "eth privhex" "$out" "privhex: 1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"

run_cmd "derive bitcoin p2wpkh (default)" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain bitcoin
out=$(cat "$OUT")
expect_contains "btc p2wpkh chain" "$out" "chain:  bitcoin (p2wpkh)"
expect_contains "btc p2wpkh path" "$out" "path:   m/84'/0'/0'/0/0"
expect_contains "btc p2wpkh address" "$out" "address: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
expect_contains "btc p2wpkh wif" "$out" "privkey(WIF): KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d"

run_cmd "derive bitcoin p2pkh" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain bitcoin --address-type p2pkh
out=$(cat "$OUT")
expect_contains "btc p2pkh address" "$out" "address: 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
expect_contains "btc p2pkh path" "$out" "path:   m/44'/0'/0'/0/0"
expect_contains "btc p2pkh wif" "$out" "privkey(WIF): L4p2b9VAf8k5aUahF1JCJUzZkgNEAqLfq8DDdQiyAprQAKSbu8hf"

run_cmd "derive solana" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain solana
out=$(cat "$OUT")
expect_contains "sol chain" "$out" "chain:  solana"
expect_contains "sol path" "$out" "path:   m/44'/501'/0'/0'"
expect_contains "sol address" "$out" "address: HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
expect_contains "sol privkey base58" "$out" "privkey(base58): 4m6wvvyb9xdht29bJUwmLgB7r7J3mwEPV4AzHKC4Kg2p"
expect_contains "sol privhex" "$out" "privhex: 37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445"

# --- template info (deterministic) ---
run_cmd "info 1 blank" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon ? abandon abandon abandon abandon abandon abandon abandon abandon abandon about' --info
expect_eq "1 blank => 2048" "2048" "$(tr -d '[:space:]' < "$OUT")"

run_cmd "info 2 blanks" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon ? ? abandon abandon abandon abandon abandon abandon abandon abandon about' --info
expect_eq "2 blanks => 4194304" "4194304" "$(tr -d '[:space:]' < "$OUT")"

# --- generate deterministic ---
run_cmd "generate 12 words deterministic" 0 "$OUT" "$ERR" -- "$BIN" generate --words 12 --count 3 --start 0
out=$(grep -v '^generated=' "$OUT")
expected=$(printf '%s\n%s\n%s' \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon actual" \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon age")
expect_eq "generate first 3 phrases" "$expected" "$out"

run_cmd "generate 24 words count" 0 "$OUT" "$ERR" -- "$BIN" generate --words 24 --count 2 --start 0
lines=$(grep -v '^generated=' "$OUT" | wc -l | tr -d ' ')
expect_eq "generate 24-word emits 2 lines" "2" "$lines"
first=$(grep -v '^generated=' "$OUT" | head -1)
word_count=$(printf '%s' "$first" | wc -w | tr -d ' ')
expect_eq "generate 24-word line has 24 words" "24" "$word_count"

# --- scan invariants (order nondeterministic on GPU; count is deterministic) ---
run_cmd "scan cpu backend full count" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
err=$(cat "$ERR")
expect_contains "scan reports 128 checksum matches" "$err" "checksum_matches=128"

run_cmd "scan cpu backend limit" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?' --limit 5
out=$(cat "$OUT")
match_lines=$(printf '%s\n' "$out" | grep -c '^match\[' || true)
expect_eq "scan --limit 5 emits 5 matches" "5" "$match_lines"
# every emitted line should be: match[N] ctr=N <12 words> => 14 fields
bad_lines=$(printf '%s\n' "$out" | grep '^match\[' | awk '{if (NF != 14) print}' || true)
expect_eq "scan match lines have expected field count" "" "$bad_lines"

# --- target end-to-end (CPU backend for portability) ---
run_cmd "target finds known ETH address" 0 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target 0x9858effd232b4033e47d90003d41ec34ecaeda94 --chain ethereum \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
out=$(cat "$OUT")
expect_contains "target found match" "$out" "*** MATCH ***"
expect_contains "target found phrase" "$out" "phrase: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
expect_contains "target found address" "$out" "address: 0x9858effd232b4033e47d90003d41ec34ecaeda94"

# --- anagram end-to-end ---
run_cmd "anagram finds swapped last two words" 0 "$OUT" "$ERR" -- \
  "$BIN" anagram --backend "$BACKEND" --target 0x9858effd232b4033e47d90003d41ec34ecaeda94 --chain ethereum \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ? ?' --bag 'about abandon'
out=$(cat "$OUT")
expect_contains "anagram found match" "$out" "*** MATCH ***"
expect_contains "anagram found phrase" "$out" "phrase: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# --- 24-word BIP-39 vector ---
MNEMONIC24="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
run_cmd "check 24-word valid phrase" 0 "$OUT" "$ERR" -- "$BIN" check --phrase "$MNEMONIC24"
expect_contains "24-word checksum valid" "$(cat "$OUT")" "words: 24 checksum: VALID"

# --- pure-function behaviors via CLI (deterministic) ---

# template parser/mask semantics
run_cmd "info regex mask" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon re:^about$' --info
expect_eq "regex mask => 1" "1" "$(tr -d '[:space:]' < "$OUT")"

run_cmd "info glob mask" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon aban*' --info
expect_eq "glob mask aban* => 1" "1" "$(tr -d '[:space:]' < "$OUT")"

run_cmd "info single-char wildcard" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abou?' --info
expect_eq "wildcard abou? => 1" "1" "$(tr -d '[:space:]' < "$OUT")"

# generate start offset (deterministic counter/entropy mapping)
run_cmd "generate start offset" 0 "$OUT" "$ERR" -- "$BIN" generate --words 12 --count 1 --start 1
out=$(grep -v '^generated=' "$OUT")
expect_eq "generate start=1 returns second phrase" "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon actual" "$out"

# derive custom path (path parsing + derivation)
run_cmd "derive ethereum custom path" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --chain ethereum --path "m/44'/60'/0'/0/5"
out=$(cat "$OUT")
expect_contains "custom path selected" "$out" "path:   m/44'/60'/0'/0/5"
expect_contains "custom path address" "$out" "address: 0xa40cfbfc8534ffc84e20a7d8bbc3729b26a35f6f"

# address encoding/derivation for other chains (pure encode/format logic)
run_cmd "derive litecoin default" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain litecoin
out=$(cat "$OUT")
expect_contains "ltc chain/type" "$out" "chain:  litecoin (p2wpkh)"
expect_contains "ltc path" "$out" "path:   m/84'/2'/0'/0/0"
expect_contains "ltc address" "$out" "address: ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"
expect_contains "ltc wif" "$out" "privkey(WIF): T5ZCYhLqXu6EJKk2nhjvwsaLH357CisixhLGWpKXEiqWTUtzte6o"

run_cmd "derive bitcoin-cash cashaddr" 0 "$OUT" "$ERR" -- "$BIN" derive --phrase "$MNEMONIC" --chain bitcoin-cash
out=$(cat "$OUT")
expect_contains "bch chain/type" "$out" "chain:  bitcoin-cash (cashaddr)"
expect_contains "bch path" "$out" "path:   m/44'/145'/0'/0/0"
expect_contains "bch address" "$out" "address: bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"

# --- template mask / validation ---
run_cmd "info explicit list mask" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon [about|actual|age]' --info
expect_eq "explicit list => 3" "3" "$(tr -d '[:space:]' < "$OUT")"

run_cmd "invalid template word fails" 2 "$OUT" "$ERR" -- \
  "$BIN" scan --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword' --info
expect_contains "invalid template word error" "$(cat "$ERR")" "not a BIP-39 word"

# --- negative / validation ---
run_cmd "derive missing phrase fails" 2 "$OUT" "$ERR" -- "$BIN" derive --chain ethereum
expect_contains "missing phrase error" "$(cat "$ERR")" "--phrase required"

run_cmd "bad backend rejected" 2 "$OUT" "$ERR" -- "$BIN" scan --backend nope --template 'abandon ? abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
expect_contains "bad backend error" "$(cat "$OUT" "$ERR")" "Unknown --backend"

echo ""
echo "Results: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
