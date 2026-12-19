#!/bin/zsh
# Run a template search as N disjoint shards, optionally in parallel.
#
# Usage:
#   ./run_shards.sh <TARGET_BASE58> <TEMPLATE> <NSHARDS> [OUTROOT] [CHUNK]
#
# The template's mixed-radix candidate space is split into NSHARDS
# contiguous ranges. Each shard is an independent ./run_forever.sh job with
# its own checkpoint at OUTROOT/shard<i>/checkpoint, so a shard can be
# resumed by re-running the same command.
#
# Multi-machine use: every host runs the SAME command (same NSHARDS/OUTROOT
# naming), but sets SHARDS to the shard indices that host owns, e.g.:
#   SHARDS="0 1 2 3"  ./run_shards.sh <ADDR> '<template>' 16 ./brute-shards
#   SHARDS="4 5 6 7"  ./run_shards.sh <ADDR> '<template>' 16 ./brute-shards
# (OHOST: use a shared/unique OUTROOT per host; ranges never overlap.)
#
# On a single GPU+CPU box run one shard at a time: the solver already uses
# all cores and 100% of the default Metal GPU, so parallel shards on the
# same machine only contend. Parallel shards are for multi-GPU / multi-host.
#
# Exit status: 0 = match found (other shards stopped), 1 = all shards
# exhausted with no match, 3 = a shard failed (e.g. runtime error).

set -u
cd "$(dirname "$0")"

TARGET="${1:?usage: ./run_shards.sh <TARGET> <TEMPLATE> <NSHARDS> [OUTROOT] [CHUNK]}"
TEMPLATE="${2:?usage: ./run_shards.sh <TARGET> <TEMPLATE> <NSHARDS> [OUTROOT] [CHUNK]}"
NSHARDS="${3:?usage: ./run_shards.sh <TARGET> <TEMPLATE> <NSHARDS> [OUTROOT] [CHUNK]}"
OUTROOT="${4:-./brute-shards}"
CHUNK="${5:-17179869184}"

if [[ ! "$NSHARDS" =~ '^[1-9][0-9]*$' ]]; then
  echo "NSHARDS must be a positive integer, got: $NSHARDS" >&2
  exit 2
fi

TOTAL="$(./bloodhound scan --template "$TEMPLATE" --info)" || exit 2
if [[ ! "$TOTAL" =~ '^[0-9]+$' ]]; then
  echo "Could not determine template search space" >&2
  exit 2
fi

# ceil(TOTAL / NSHARDS)
PER=$(( (TOTAL + NSHARDS - 1) / NSHARDS ))

# Which shard indices does this invocation own? Default: all of them.
if [[ -n "${SHARDS:-}" ]]; then
  OWN=(${=SHARDS})
else
  OWN=()
  for (( i = 0; i < NSHARDS; i++ )); do OWN+=($i); done
fi

mkdir -p "$OUTROOT"

typeset -A PID2SHARD
PIDS=()

kill_tree() {
  local p k
  p=$1
  for k in $(pgrep -P "$p" 2>/dev/null); do
    kill_tree "$k"
  done
  kill -TERM "$p" 2>/dev/null
}

stop_all() {
  local p k
  for p in "${PIDS[@]}"; do
    kill_tree "$p"
  done
  # reap in the background; do not block shutdown on a stuck GPU job
  sleep 1
  for p in "${PIDS[@]}"; do
    kill -KILL "$p" 2>/dev/null
    for k in $(pgrep -P "$p" 2>/dev/null); do kill -KILL "$k" 2>/dev/null; done
  done
}

trap 'stop_all; exit 130' INT TERM

LAUNCHED=0
for i in "${OWN[@]}"; do
  if [[ ! "$i" =~ '^[0-9]+$' ]] || (( i < 0 || i >= NSHARDS )); then
    echo "SHARDS entry out of range 0..$((NSHARDS - 1)): $i" >&2
    exit 2
  fi
  START=$(( i * PER ))
  END=$(( START + PER ))
  if (( END > TOTAL )); then END=$TOTAL; fi
  if (( START >= END )); then
    echo "shard$i: empty range [$START,$END) - skipped"
    continue
  fi
  SDIR="$OUTROOT/shard$i"
  mkdir -p "$SDIR"
  echo "shard$i: range=[$START,$END) candidates=$(( END - START )) dir=$SDIR"
  ./run_forever.sh "$TARGET" "$TEMPLATE" "$START" "$END" "$CHUNK" "$SDIR" \
    >> "$SDIR/driver.log" 2>&1 &
  PID2SHARD[$!]=$i
  PIDS+=($!)
  LAUNCHED=$(( LAUNCHED + 1 ))
done

if (( LAUNCHED == 0 )); then
  echo "No shards to run" >&2
  exit 1
fi

FOUND=0
FAILED=0
RUNNING=$LAUNCHED

while (( RUNNING > 0 )); do
  sleep 2
  for p in "${PIDS[@]}"; do
    [[ -z "${PID2SHARD[$p]:-}" ]] && continue
    if ! kill -0 "$p" 2>/dev/null; then
      wait "$p"
      RC=$?
      SID=${PID2SHARD[$p]}
      unset "PID2SHARD[$p]"
      RUNNING=$(( RUNNING - 1 ))
      if (( RC == 0 )); then
        FOUND=1
        echo "*** shard$SID FOUND A MATCH (see $OUTROOT/shard$SID/run.log) ***"
      elif (( RC == 3 )); then
        FAILED=1
        echo "shard$SID failed (see $OUTROOT/shard$SID/run.log)" >&2
      else
        echo "shard$SID: range exhausted, no match"
      fi
    fi
  done
  if (( FOUND != 0 )); then
    stop_all
    exit 0
  fi
  if (( FAILED != 0 )); then
    stop_all
    exit 3
  fi
done

if (( FOUND != 0 )); then exit 0; fi
if (( FAILED != 0 )); then exit 3; fi
echo "All shards exhausted without a match."
exit 1
