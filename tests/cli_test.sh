#!/usr/bin/env bash
set -euo pipefail

BIN="${BLOODHOUND_BIN:-${1:-./bloodhound}}"
BACKEND="${BLOODHOUND_BACKEND:-cpu}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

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

run_cmd_stdin() {
  # usage: run_cmd_stdin <name> <expected_exit> <stdout_file> <stderr_file> <stdin_file> -- cmd...
  local name="$1" expected="$2" out="$3" err="$4" infile="$5"; shift 5
  [ "$1" = "--" ] && shift
  set +e
  "$@" <"$infile" >"$out" 2>"$err"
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
echo "== Phase 1: BIP-39 passphrase and secure input =="
TREZOR_ETH_ADDR="0x9c32f71d4db8fb9e1a58b0a80df79935e7256fa6"
EMPTY_ETH_ADDR="0x9858effd232b4033e47d90003d41ec34ecaeda94"

run_cmd "derive ethereum with TREZOR passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase TREZOR --chain ethereum
out=$(cat "$OUT"); err=$(cat "$ERR")
expect_contains "TREZOR checksum valid" "$out" "checksum: VALID"
expect_contains "TREZOR eth path" "$out" "path:   m/44'/60'/0'/0/0"
expect_contains "TREZOR eth address" "$out" "address: $TREZOR_ETH_ADDR"
expect_contains "TREZOR eth privhex" "$out" "privhex: 62f1d86b246c81bdd8f6c166d56896a4a5e1eddbcaebe06480e5c0bc74c28224"
expect_contains "derive warns about sensitive output" "$err" "warning: output contains private keys and recovery material"

run_cmd "derive --passphrase= form" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase=TREZOR --chain ethereum
expect_contains "--passphrase= TREZOR address" "$(cat "$OUT")" "address: $TREZOR_ETH_ADDR"

run_cmd "derive explicit empty passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase "" --chain ethereum
expect_contains "explicit empty passphrase uses default wallet" "$(cat "$OUT")" "address: $EMPTY_ETH_ADDR"

run_cmd "derive with wrong passphrase still succeeds" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase wrong --chain ethereum
out=$(cat "$OUT")
expect_contains "wrong passphrase checksum still valid" "$out" "checksum: VALID"
wrong_addr=$(printf '%s\n' "$out" | awk '/^address: /{print $2; exit}')
if [ "$wrong_addr" != "$EMPTY_ETH_ADDR" ] && [ "$wrong_addr" != "$TREZOR_ETH_ADDR" ] && \
   printf '%s' "$wrong_addr" | grep -Eq '^0x[0-9a-f]{40}$'; then
  ok "wrong passphrase yields a different valid wallet address"
else
  bad "wrong passphrase yields a different valid wallet address (got: ${wrong_addr:-<empty>})"
fi

NFC_PP=$(printf '\303\251')
NFD_PP=$(printf 'e\314\201')
run_cmd "derive with NFC passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase "$NFC_PP" --chain ethereum
nfc_addr=$(awk '/^address: /{print $2; exit}' "$OUT")
run_cmd "derive with NFD passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase "$NFD_PP" --chain ethereum
nfd_addr=$(awk '/^address: /{print $2; exit}' "$OUT")
expect_eq "NFC and NFD passphrases produce same wallet" "$nfc_addr" "$nfd_addr"

LONG_PP=$(printf 'p%.0s' $(seq 1 108))
run_cmd "derive with long (>107 byte) passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase "$LONG_PP" --chain ethereum
long_addr=$(awk '/^address: /{print $2; exit}' "$OUT")
if printf '%s' "$long_addr" | grep -Eq '^0x[0-9a-f]{40}$' && [ "$long_addr" != "$EMPTY_ETH_ADDR" ]; then
  ok "long passphrase derives a valid different wallet"
else
  bad "long passphrase derives a valid different wallet (got: ${long_addr:-<empty>})"
fi

# --- hidden/non-echo secret input via stdin and a real PTY ---
printf 'TREZOR\n' > "$tmpdir/passphrase.txt"
run_cmd_stdin "ask-passphrase reads stdin" 0 "$OUT" "$ERR" "$tmpdir/passphrase.txt" -- \
  "$BIN" derive --phrase "$MNEMONIC" --ask-passphrase --chain ethereum
expect_contains "ask-passphrase matches TREZOR wallet" "$(cat "$OUT")" "address: $TREZOR_ETH_ADDR"

run_cmd_stdin "bare --passphrase prompts for passphrase" 0 "$OUT" "$ERR" "$tmpdir/passphrase.txt" -- \
  "$BIN" derive --phrase "$MNEMONIC" --passphrase --chain ethereum
expect_contains "bare --passphrase matches TREZOR wallet" "$(cat "$OUT")" "address: $TREZOR_ETH_ADDR"

printf '%s\n' "$MNEMONIC" > "$tmpdir/mnemonic.txt"
run_cmd_stdin "interactive mnemonic reads stdin" 0 "$OUT" "$ERR" "$tmpdir/mnemonic.txt" -- \
  "$BIN" derive --interactive --chain ethereum
expect_contains "interactive mnemonic matches default wallet" "$(cat "$OUT")" "address: $EMPTY_ETH_ADDR"
expect_not_contains "interactive derive does not print mnemonic" "$(cat "$OUT" "$ERR")" "$MNEMONIC"

printf '%s\nTREZOR\n' "$MNEMONIC" > "$tmpdir/both.txt"
run_cmd_stdin "interactive mnemonic plus ask-passphrase" 0 "$OUT" "$ERR" "$tmpdir/both.txt" -- \
  "$BIN" derive --interactive --ask-passphrase --chain ethereum
expect_contains "interactive both matches TREZOR wallet" "$(cat "$OUT")" "$TREZOR_ETH_ADDR"

run_cmd_stdin "interactive missing mnemonic fails" 2 "$OUT" "$ERR" /dev/null -- \
  "$BIN" derive --interactive --chain ethereum
expect_contains "missing mnemonic prompt error" "$(cat "$ERR")" "Failed to read mnemonic"

run_cmd_stdin "ask-passphrase missing input fails" 2 "$OUT" "$ERR" /dev/null -- \
  "$BIN" derive --phrase "$MNEMONIC" --ask-passphrase --chain ethereum
expect_contains "missing passphrase prompt error" "$(cat "$ERR")" "Failed to read passphrase"

if python3 - "$BIN" "$MNEMONIC" "$TREZOR_ETH_ADDR" <<'PY'
import os, pty, select, subprocess, sys, time
binp, mnemonic, expected_addr = sys.argv[1], sys.argv[2], sys.argv[3]
passphrase = "TREZOR"
master, slave = pty.openpty()
proc = subprocess.Popen(
    [binp, "derive", "--interactive", "--ask-passphrase", "--chain", "ethereum"],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = b""

def read_until(needle, timeout=10.0):
    global buf
    end = time.time() + timeout
    while needle not in buf and time.time() < end:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        if proc.poll() is not None:
            # One final nonblocking drain after exit.
            while True:
                r, _, _ = select.select([master], [], [], 0)
                if not r:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
            break
    return needle in buf

ok_prompts = read_until(b"Mnemonic (12 or 24 words):")
if ok_prompts:
    os.write(master, (mnemonic + "\n").encode())
    ok_prompts = read_until(b"BIP-39 passphrase:")
if ok_prompts:
    os.write(master, (passphrase + "\n").encode())
    end = time.time() + 10.0
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        if proc.poll() is not None:
            break
try:
    rc = proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
    rc = -1
os.close(master)
out = buf.decode("utf-8", "replace")
problems = []
if not ok_prompts:
    problems.append("missing hidden prompts")
if rc != 0:
    problems.append(f"exit code {rc}")
if expected_addr not in out:
    problems.append("expected derived address not found")
if mnemonic in out:
    problems.append("mnemonic was echoed to terminal")
if passphrase in out:
    problems.append("passphrase was echoed to terminal")
if problems:
    print("PTY problems: " + "; ".join(problems), file=sys.stderr)
    print(out, file=sys.stderr)
    sys.exit(1)
PY
then
  ok "PTY hidden input suppresses echo and derives TREZOR wallet"
else
  bad "PTY hidden input suppresses echo and derives TREZOR wallet"
fi

# --- official multilingual wordlists, normalization, and invalid words ---
while IFS=$'\t' read -r lang official invalid; do
  [ -n "$lang" ] || continue
  run_cmd "wordlist $lang accepts official mnemonic" 0 "$OUT" "$ERR" -- \
    "$BIN" check --wordlist "$lang" --phrase "$official"
  expect_contains "wordlist $lang reports VALID" "$(cat "$OUT")" "checksum: VALID"
  run_cmd "wordlist $lang rejects unknown word" 1 "$OUT" "$ERR" -- \
    "$BIN" check --wordlist "$lang" --phrase "$invalid"
  expect_contains "wordlist $lang invalid word error" "$(cat "$ERR")" "Invalid BIP-39 word"
done < <(python3 - "$REPO_DIR/test-vectors/bip39_vectors.json" <<'PY'
import json, sys
j = json.load(open(sys.argv[1], encoding="utf-8"))
for lang in ["english", "spanish", "french", "italian",
             "portuguese", "czech", "japanese", "korean"]:
    mnemonic = j[lang][0][1]
    parts = mnemonic.split()
    invalid = " ".join(parts[:-1] + ["notaword"])
    print(f"{lang}\t{mnemonic}\t{invalid}")
PY
)

if python3 - "$BIN" "$REPO_DIR/test-vectors/bip39_vectors.json" <<'PY'
import json, subprocess, sys, unicodedata
binp, fixture = sys.argv[1], sys.argv[2]
j = json.load(open(fixture, encoding="utf-8"))

def derive(lang, phrase):
    p = subprocess.run(
        [binp, "derive", "--wordlist", lang, "--phrase", phrase,
         "--chain", "ethereum", "--quiet"],
        capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"derive failed for {lang}: {p.stderr}")
    for line in p.stdout.splitlines():
        if line.startswith("address: "):
            return line.split()[1]
    raise RuntimeError(f"no address for {lang}")

for lang in ("french", "korean"):
    m = next(v[1] for v in j[lang]
             if any(unicodedata.normalize("NFC", w) != w for w in v[1].split()))
    nfc = unicodedata.normalize("NFC", m)
    nfd = unicodedata.normalize("NFD", m)
    assert nfc != nfd, f"{lang} fixture unexpectedly has identical NFC/NFD"
    a_nfc, a_nfd = derive(lang, nfc), derive(lang, nfd)
    assert a_nfc == a_nfd, f"{lang} NFC/NFD wallets differ: {a_nfc} != {a_nfd}"
    spaced = "  ".join(m.split())
    assert derive(lang, spaced) == a_nfd, f"{lang} whitespace changed wallet"
PY
then
  ok "French/Korean NFC, NFD, and extra whitespace normalize to same wallets"
else
  bad "French/Korean NFC, NFD, and extra whitespace normalize to same wallets"
fi

JP_ASCII="あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あおぞら"
JP_IDEO="あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら"
JP_PP="㍍ガバヴァぱばぐゞちぢ十人十色"
run_cmd "japanese official mnemonic with ideographic spaces" 0 "$OUT" "$ERR" -- \
  "$BIN" check --wordlist japanese --phrase "$JP_IDEO"
expect_contains "japanese ideographic spaces VALID" "$(cat "$OUT")" "checksum: VALID"
run_cmd "japanese derive with NFKD compatibility passphrase" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --wordlist japanese --phrase "$JP_IDEO" --passphrase "$JP_PP" --chain ethereum
out=$(cat "$OUT")
expect_contains "japanese known address" "$out" "address: 0x79e0a622f994c830663338bbbce81e1b6cbb58e3"
expect_contains "japanese known privhex" "$out" "privhex: f5bf2be5f557d3ee6658b1a7a0b04067714792b8a71b50ed92df9268b6fa2045"
run_cmd "japanese derive with ASCII spaces" 0 "$OUT" "$ERR" -- \
  "$BIN" derive --wordlist japanese --phrase "$JP_ASCII" --passphrase "$JP_PP" --chain ethereum
expect_contains "japanese ASCII spacing same address" "$(cat "$OUT")" "address: 0x79e0a622f994c830663338bbbce81e1b6cbb58e3"

# --- passphrase target / anagram recovery ---
run_cmd "target recovers TREZOR-passphrase address" 0 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$TREZOR_ETH_ADDR" --chain ethereum \
  --passphrase TREZOR \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
out=$(cat "$OUT"); err=$(cat "$ERR")
expect_contains "passphrase target MATCH" "$out" "*** MATCH ***"
expect_contains "passphrase target phrase" "$out" "phrase: $MNEMONIC"
expect_contains "passphrase target address" "$out" "address: $TREZOR_ETH_ADDR"
expect_contains "passphrase target privhex" "$out" "privhex: 62f1d86b246c81bdd8f6c166d56896a4a5e1eddbcaebe06480e5c0bc74c28224"
expect_contains "target warns about sensitive output" "$err" "warning: output contains private keys and recovery material"

run_cmd "target with empty passphrase does not match TREZOR address" 1 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$TREZOR_ETH_ADDR" --chain ethereum \
  --count 32 --quiet \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
expect_contains "empty passphrase no match" "$(cat "$ERR")" "No match in scanned range"

run_cmd "target with wrong passphrase does not match TREZOR address" 1 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$TREZOR_ETH_ADDR" --chain ethereum \
  --passphrase wrong --count 32 --quiet \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
expect_contains "wrong passphrase target no match" "$(cat "$ERR")" "No match in scanned range"

run_cmd "long passphrase target uses CPU fallback and matches" 0 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$long_addr" --chain ethereum \
  --passphrase "$LONG_PP" --count 32 --quiet \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
expect_contains "long passphrase target MATCH" "$(cat "$OUT")" "*** MATCH ***"
expect_contains "long passphrase target address" "$(cat "$OUT")" "address: $long_addr"

run_cmd "anagram recovers TREZOR-passphrase address" 0 "$OUT" "$ERR" -- \
  "$BIN" anagram --backend "$BACKEND" --target "$TREZOR_ETH_ADDR" --chain ethereum \
  --passphrase TREZOR \
  --template 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ? ?' \
  --bag 'about abandon'
expect_contains "passphrase anagram MATCH" "$(cat "$OUT")" "*** MATCH ***"
expect_contains "passphrase anagram phrase" "$(cat "$OUT")" "phrase: $MNEMONIC"
expect_contains "passphrase anagram address" "$(cat "$OUT")" "address: $TREZOR_ETH_ADDR"

echo ""
echo "== Phase 1: checkpoint validation, resume, and secret hygiene =="
TEMPLATE='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?'
CP="$tmpdir/scan.cp"
run_cmd "create partial scan checkpoint" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 1 \
  --passphrase SUPERSECRET --checkpoint "$CP" --quiet
expect_contains "partial scan emits first match" "$(cat "$OUT")" "match[0] ctr=3 $MNEMONIC"
if [ -f "$CP" ]; then ok "partial scan checkpoint file exists"; else bad "partial scan checkpoint file exists"; fi
cp_text=$(cat "$CP")
expect_contains "checkpoint header says no secrets" "$cp_text" "contains no phrases, passphrases or keys"
expect_contains "checkpoint mode metadata" "$cp_text" "mode=scan"
expect_contains "checkpoint done metadata" "$cp_text" "done=4"
expect_contains "checkpoint next_counter metadata" "$cp_text" "next_counter=4"
expect_contains "checkpoint matches_written metadata" "$cp_text" "matches_written=1"
expect_not_contains "checkpoint does not store template phrase" "$cp_text" "abandon"
expect_not_contains "checkpoint does not store passphrase" "$cp_text" "SUPERSECRET"

run_cmd "resume partial scan checkpoint with larger limit" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 2 \
  --passphrase SUPERSECRET --checkpoint "$CP"
expect_contains "resume reports saved progress" "$(cat "$ERR")" "resuming checkpoint: done=4 next_counter=4"
expect_contains "resume emits next match with continued index" "$(cat "$OUT")" "match[1] ctr=23 abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon actual"
cp_text=$(cat "$CP")
expect_contains "resumed checkpoint advanced done" "$cp_text" "done=24"
expect_contains "resumed checkpoint advanced matches_written" "$cp_text" "matches_written=2"

cp_before_limit=$(cat "$CP")
run_cmd "resume checkpoint with already-satisfied limit" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 2 \
  --passphrase SUPERSECRET --checkpoint "$CP"
expect_contains "resume reports saved progress at limit" "$(cat "$ERR")" "resuming checkpoint: done=24 next_counter=24"
if [ ! -s "$OUT" ]; then
  ok "already-satisfied limit emits no extra matches"
else
  bad "already-satisfied limit emits no extra matches: $(cat "$OUT")"
fi
expect_eq "already-satisfied limit leaves checkpoint unchanged" "$cp_before_limit" "$(cat "$CP")"

cp_before=$(cat "$CP")
run_cmd "checkpoint rejects changed passphrase" 2 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 2 \
  --passphrase DIFFERENT --checkpoint "$CP" --quiet
expect_contains "changed passphrase mismatch message" "$(cat "$ERR")" "Checkpoint configuration mismatch"
expect_eq "mismatched passphrase leaves checkpoint intact" "$cp_before" "$(cat "$CP")"

run_cmd "checkpoint rejects changed range" 2 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 2 --count 1024 \
  --passphrase SUPERSECRET --checkpoint "$CP" --quiet
expect_contains "changed range mismatch message" "$(cat "$ERR")" "Checkpoint configuration mismatch"

run_cmd "checkpoint rejects changed template" 2 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" \
  --template 'legal abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ?' \
  --batch 1 --limit 2 --passphrase SUPERSECRET --checkpoint "$CP" --quiet
expect_contains "changed template mismatch message" "$(cat "$ERR")" "Checkpoint configuration mismatch"

sed 's/^version=1$/version=99/' "$CP" > "$tmpdir/bad-version.cp"
run_cmd "checkpoint rejects corrupted version" 2 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --batch 1 --limit 2 \
  --passphrase SUPERSECRET --checkpoint "$tmpdir/bad-version.cp" --quiet
expect_contains "corrupted checkpoint error" "$(cat "$ERR")" "Checkpoint error: unsupported checkpoint version"

CP_COMPLETE="$tmpdir/complete.cp"
run_cmd "scan checkpoint reaches end of small range" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --start 0 --count 4 \
  --batch 2 --checkpoint "$CP_COMPLETE" --quiet
expect_contains "complete scan checkpoint saved at count" "$(cat "$CP_COMPLETE")" "done=4"
expect_contains "complete scan checkpoint next_counter" "$(cat "$CP_COMPLETE")" "next_counter=4"
run_cmd "resume completed scan checkpoint reports complete" 0 "$OUT" "$ERR" -- \
  "$BIN" scan --backend "$BACKEND" --template "$TEMPLATE" --start 0 --count 4 \
  --batch 2 --checkpoint "$CP_COMPLETE" --quiet
expect_contains "completed scan checkpoint message" "$(cat "$ERR")" "Checkpoint search already complete"

CP_TARGET="$tmpdir/target.cp"
BAD_TARGET="0x0000000000000000000000000000000000000001"
run_cmd "target checkpoint created when no match found" 1 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$BAD_TARGET" --chain ethereum \
  --template "$TEMPLATE" --count 4 --batch 2 --passphrase TARGETSECRET \
  --checkpoint "$CP_TARGET" --quiet
expect_contains "target no-match message" "$(cat "$ERR")" "No match in scanned range"
if [ -f "$CP_TARGET" ]; then ok "target checkpoint file exists"; else bad "target checkpoint file exists"; fi
target_cp_text=$(cat "$CP_TARGET")
expect_contains "target checkpoint mode" "$target_cp_text" "mode=target"
expect_contains "target checkpoint chain" "$target_cp_text" "chain=ethereum"
expect_contains "target checkpoint done" "$target_cp_text" "done=4"
expect_not_contains "target checkpoint does not store target" "$target_cp_text" "$BAD_TARGET"
expect_not_contains "target checkpoint does not store passphrase" "$target_cp_text" "TARGETSECRET"
expect_not_contains "target checkpoint does not store phrase" "$target_cp_text" "abandon"

run_cmd "resume completed target checkpoint reports complete" 1 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$BAD_TARGET" --chain ethereum \
  --template "$TEMPLATE" --count 4 --batch 2 --passphrase TARGETSECRET \
  --checkpoint "$CP_TARGET" --quiet
expect_contains "completed target checkpoint message" "$(cat "$ERR")" "Checkpoint search already complete"

run_cmd "target checkpoint rejects changed target" 2 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target 0x0000000000000000000000000000000000000002 \
  --chain ethereum --template "$TEMPLATE" --count 4 --batch 2 --passphrase TARGETSECRET \
  --checkpoint "$CP_TARGET" --quiet
expect_contains "changed target mismatch message" "$(cat "$ERR")" "Checkpoint configuration mismatch"

run_cmd "target checkpoint rejects changed passphrase" 2 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$BAD_TARGET" --chain ethereum \
  --template "$TEMPLATE" --count 4 --batch 2 --passphrase OTHER \
  --checkpoint "$CP_TARGET" --quiet
expect_contains "target changed passphrase mismatch message" "$(cat "$ERR")" "Checkpoint configuration mismatch"

CP_MATCH="$tmpdir/target-match.cp"
run_cmd "target checkpoint is removed when match is found" 0 "$OUT" "$ERR" -- \
  "$BIN" target --backend "$BACKEND" --target "$EMPTY_ETH_ADDR" --chain ethereum \
  --template "$TEMPLATE" --checkpoint "$CP_MATCH" --quiet
expect_contains "target checkpoint match result" "$(cat "$OUT")" "phrase: $MNEMONIC"
if [ ! -e "$CP_MATCH" ]; then ok "target checkpoint removed after match"; else bad "target checkpoint removed after match"; fi
if [ ! -e "$CP_MATCH.tmp" ]; then ok "no target checkpoint .tmp left after match"; else bad "no target checkpoint .tmp left after match"; fi

echo ""
echo "== generate output formats, --output, --seed, --entropy, --language, and --input =="
run_cmd "generate jsonl format" 0 "$OUT" "$ERR" -- "$BIN" generate --count 2 --format jsonl --quiet
n=$(wc -l < "$OUT")
n=$((n))
expect_eq "jsonl line count" "2" "$n"
expect_contains "jsonl first record" "$(cat "$OUT")" '{"type":"mnemonic","words":"'
run_cmd "generate json format" 0 "$OUT" "$ERR" -- "$BIN" generate --count 2 --format json --quiet
expect_contains "json array" "$(cat "$OUT")" "[{"
run_cmd "generate csv format" 0 "$OUT" "$ERR" -- "$BIN" generate --count 2 --format csv --quiet
n=$(wc -l < "$OUT")
n=$((n))
expect_eq "csv line count" "2" "$n"
GENOUT="$tmpdir/gen_out.txt"
run_cmd "generate --output file" 0 "$OUT" "$ERR" -- "$BIN" generate --count 2 --output "$GENOUT" --quiet
if [ -f "$GENOUT" ]; then ok "generate output file exists"; else bad "generate output file exists"; fi
n=$(wc -l < "$GENOUT")
n=$((n))
expect_eq "output file line count" "2" "$n"
run_cmd "generate --seed first" 0 "$OUT" "$ERR" -- "$BIN" generate --seed 42 --count 2 --format jsonl --quiet
cp "$OUT" "$tmpdir/seed1.txt"
run_cmd "generate --seed second" 0 "$OUT" "$ERR" -- "$BIN" generate --seed 42 --count 2 --format jsonl --quiet
expect_eq "seed reproducibility" "$(cat "$tmpdir/seed1.txt")" "$(cat "$OUT")"
run_cmd "generate --entropy 128" 0 "$OUT" "$ERR" -- "$BIN" generate --entropy 128 --count 1 --format jsonl --quiet
expect_contains "entropy 128 uses 12 words" "$(cat "$OUT")" '"words":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"'
run_cmd "generate --entropy 256" 0 "$OUT" "$ERR" -- "$BIN" generate --entropy 256 --count 1 --format jsonl --quiet
expect_contains "entropy 256 uses 24 words" "$(cat "$OUT")" '"words":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"'
printf '%s\n' "$MNEMONIC" > "$tmpdir/phrase.txt"
run_cmd "check --input file" 0 "$OUT" "$ERR" -- "$BIN" check --input "$tmpdir/phrase.txt"
expect_contains "check --input validates phrase" "$(cat "$OUT")" "checksum: VALID"
"$BIN" generate --count 1 --quiet > "$tmpdir/piped.txt"
run_cmd_stdin "generate piped to check --input -" 0 "$OUT" "$ERR" "$tmpdir/piped.txt" -- "$BIN" check --input -

echo ""
echo "Results: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
