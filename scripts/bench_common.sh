#!/usr/bin/env bash
# Shared Pilot invocation and result parsing, sourced by the sweep scripts.
# The caller owns its case list, binary and table layout.

BENCH="${PILOT_BENCH_CLI:-$HOME/pilot-bench/build/cli/bench}"
PILOT_PRESET="${PILOT_PRESET:-quick}"
PILOT_CONFIDENCE_LEVEL="${PILOT_CONFIDENCE_LEVEL:-}"
# Preserve partial results when a noisy case reaches Pilot's time limit.
PILOT_SESSION_LIMIT="${PILOT_SESSION_LIMIT:-600}"
# Pilot keeps each session's raw readings in a directory it names by the
# second it started, so two cases that start within one second share a
# directory and the second replaces the first. With PILOT_OUTPUT_ROOT set,
# each case's readings go to a directory of its own under it, by case name.
PILOT_OUTPUT_ROOT="${PILOT_OUTPUT_ROOT:-}"
# pilot-bench's exit status for a case stopped by --session-limit
# (ERR_STOPPED_BY_DURATION_LIMIT in its libpilot.h).
PILOT_STATUS_SESSION_LIMIT=13
CI_PCT=95
if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
    CI_PCT=$(awk -v c="${PILOT_CONFIDENCE_LEVEL}" 'BEGIN { printf "%g", c * 100 }')
fi

# pilot_run NAME METRIC-SPEC COMMAND [ARG...]
# Measures COMMAND under Pilot as the performance index NAME.
# Sets PILOT_MEAN, PILOT_CI, PILOT_ROUNDS and PILOT_MARK on success.
pilot_run() {
    local name=$1 spec=$2
    shift 2
    local out status=0
    local extra=()
    if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
        extra+=(--confidence-level "${PILOT_CONFIDENCE_LEVEL}")
    fi
    extra+=(--session-limit "${PILOT_SESSION_LIMIT}")
    if [[ -n "${PILOT_OUTPUT_ROOT}" ]]; then
        extra+=(--output-dir "${PILOT_OUTPUT_ROOT}/${name}")
    fi
    out=$("$BENCH" run_program --preset "$PILOT_PRESET" "${extra[@]}" \
          --pi "${name},${spec}" -- "$@" 2>&1) || status=$?
    PILOT_MEAN=$(echo "$out" | awk '/Reading mean/{print $5}')
    PILOT_CI=$(echo "$out" | awk '/Reading CI/{print $5}')
    PILOT_ROUNDS=$(echo "$out" | awk '/^Rounds:/{print $2}')
    PILOT_MARK=""
    if [[ "$status" -eq "$PILOT_STATUS_SESSION_LIMIT" ]]; then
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

# pilot_measure NAME METRIC-SPEC BINARY
# The workload binaries take the case name as their one argument.
pilot_measure() {
    pilot_run "$1" "$2" "$3" "$1"
}
