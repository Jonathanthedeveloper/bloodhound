#!/bin/zsh
# Resumable long-range runner for a Solana BIP-39 target search.
#
# Usage:
#   ./run_forever.sh <TARGET_BASE58> <TEMPLATE> [START] [END_EXCLUSIVE] [CHUNK] [OUTDIR]
#
# TEMPLATE is a quoted 12- or 24-word BIP-39 template (up to 5 blanks). Each
# missing word can be a plain ? blank or any bloodhound mask (glob, regex,
# fuzzy, list). Example:
#   ./run_forever.sh <ADDRESS> 'video ?????? quick rack ???er soldier pipe lecture ginger motion enlist ????? melt remove auto mosquito ??? blue online adjust wire ???? daring emotion'
#
# Defaults:
#   START  = 0
#   END    = total candidate count for the template (masks included)
#   CHUNK  = 68719476736   (2^36; also capped to the remaining range)
#   OUTDIR = ./brute
#
# Progress is saved in $OUTDIR/checkpoint after every completed chunk.
# Re-run the same command after interruption to resume. It stops when a
# candidate matches the target address.

set -u
cd "$(dirname "$0")"

TARGET="${1:?usage: ./run_forever.sh <TARGET_BASE58> <TEMPLATE> [START] [END] [CHUNK] [OUTDIR]}"
TEMPLATE="${2:?usage: ./run_forever.sh <TARGET_BASE58> <TEMPLATE> [START] [END] [CHUNK] [OUTDIR]}"

# Split on spaces without glob expansion: ?, *, and _ are blank markers here,
# not shell patterns.
TOKS=(${(s: :)TEMPLATE})
NWORDS=${#TOKS[@]}
if (( NWORDS != 12 && NWORDS != 24 )); then
  echo "Template must contain exactly 12 or 24 tokens, got $NWORDS" >&2
  exit 2
fi

# Ask bloodhound for the exact candidate count. This covers plain `?` blanks
# and all mask forms (glob, regex, fuzzy, list) with one source of truth.
TOTAL="$(./bloodhound scan --template "$TEMPLATE" --info)" || exit 2
if [[ ! "$TOTAL" =~ '^[0-9]+$' ]]; then
  echo "Could not determine template search space" >&2
  exit 2
fi

DEFAULT_END="$TOTAL"
START="${3:-0}"
END="${4:-$DEFAULT_END}"
CHUNK="${5:-68719476736}"
OUTDIR="${6:-./brute}"

# Optional extra bloodhound flags (zsh word-split on spaces).
SOLVER_ARGS="${SOLVER_ARGS:-}"

mkdir -p "$OUTDIR"
LOG="$OUTDIR/run.log"
CKPT="$OUTDIR/checkpoint"

if [[ -f "$CKPT" ]]; then
  SAVED="$(cat "$CKPT")"
  if [[ "$SAVED" =~ '^[0-9]+$' ]]; then
    START="$SAVED"
  fi
fi

echo "target=$TARGET words=$NWORDS candidates=$TOTAL start=$START end=$END chunk=$CHUNK" | tee -a "$LOG"
echo "template=$TEMPLATE" >> "$LOG"

while (( START < END )); do
  if [[ -z "$TEMPLATE" ]]; then
    echo "TEMPLATE is empty; pass the 12- or 24-word template as the second argument." >&2
    exit 2
  fi

  COUNT=$CHUNK
  if (( START + COUNT > END )); then
    COUNT=$(( END - START ))
  fi

  echo "=== $(date -u '+%Y-%m-%dT%H:%M:%SZ') start=$START count=$COUNT ===" | tee -a "$LOG"
  BEFORE=$(wc -l < "$LOG")

  # Keep macOS awake while the GPU/CPU work. Remove caffeinate if you do not
  # want that behavior. Extra bloodhound options (e.g. --chain sui, --address-type
  # p2pkh, --path ...) can be passed through the SOLVER_ARGS environment var.
  caffeinate -dimsu ./bloodhound target \
    --target "$TARGET" \
    --template "$TEMPLATE" \
    --start "$START" \
    --count "$COUNT" \
    --batch 268435456 \
    ${=SOLVER_ARGS} \
    >> "$LOG" 2>&1
  RC=$?

  if (( RC == 0 )); then
    echo "*** FOUND at $(date -u '+%Y-%m-%dT%H:%M:%SZ') ***" | tee -a "$LOG"
    exit 0
  fi

  # Solver returns 1 both for "no match" and for a runtime error. Only advance
  # the checkpoint if this chunk's own output contains the no-match message.
  THIS_RUN=$(tail -n +$((BEFORE + 1)) "$LOG")
  if print -r -- "$THIS_RUN" | grep -q "No match in scanned range"; then
    START=$(( START + COUNT ))
    echo "$START" > "$CKPT"
  else
    echo "Chunk did not complete cleanly; not advancing checkpoint." | tee -a "$LOG"
    exit 3
  fi
done

echo "Reached END without a match." | tee -a "$LOG"
exit 1
