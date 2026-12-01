#!/usr/bin/env bash
# Shared Pilot invocation and result parsing, sourced by the sweep scripts.
# The caller owns its case list, binary and table layout.

BENCH="${PILOT_BENCH_CLI:-$HOME/pilot-bench/build/cli/bench}"
PILOT_PRESET="${PILOT_PRESET:-quick}"
PILOT_CONFIDENCE_LEVEL="${PILOT_CONFIDENCE_LEVEL:-}"
# Preserve partial results when a noisy case reaches Pilot's time limit.
PILOT_SESSION_LIMIT="${PILOT_SESSION_LIMIT:-600}"
CI_PCT=95
if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
    CI_PCT=$(awk -v c="${PILOT_CONFIDENCE_LEVEL}" 'BEGIN { printf "%g", c * 100 }')
fi

# pilot_measure NAME METRIC-SPEC BINARY
# Sets PILOT_MEAN, PILOT_CI, PILOT_ROUNDS and PILOT_MARK on success.
pilot_measure() {
    local name=$1 spec=$2 binary=$3
    local out status=0
    local extra=()
    if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
        extra+=(--confidence-level "${PILOT_CONFIDENCE_LEVEL}")
    fi
    extra+=(--session-limit "${PILOT_SESSION_LIMIT}")
    out=$("$BENCH" run_program --preset "$PILOT_PRESET" "${extra[@]}" \
          --pi "${name},${spec}" -- "$binary" "$name" 2>&1) || status=$?
    PILOT_MEAN=$(echo "$out" | awk '/Reading mean/{print $5}')
    PILOT_CI=$(echo "$out" | awk '/Reading CI/{print $5}')
    PILOT_ROUNDS=$(echo "$out" | awk '/^Rounds:/{print $2}')
    PILOT_MARK=""
    if [[ "$status" -eq 13 ]]; then
        PILOT_MARK=" (limit)"
    elif [[ "$status" -ne 0 ]]; then
        echo "pilot-bench failed for $name with status $status:" >&2
        echo "$out" >&2
        return 1
    fi
    if [[ -z "$PILOT_MEAN" || -z "$PILOT_CI" || -z "$PILOT_ROUNDS" ]]; then
        echo "pilot-bench output for $name carried no mean, CI or round count:" >&2
        echo "$out" >&2
        return 1
    fi
}
