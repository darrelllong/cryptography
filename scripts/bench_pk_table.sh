#!/usr/bin/env bash
# The public-key latency table: one row per pilot_pk operation. Sourced after
# bench_common.sh by the scripts that set PK to the pilot_pk binary.

measure() {
    local name=$1
    pilot_measure "$name" "ms/op,0,0,1" "$PK"
    printf "| %-32s | %10s | %10s | %5s%s |\n" \
           "$name" "$PILOT_MEAN" "$PILOT_CI" "$PILOT_ROUNDS" "$PILOT_MARK"
}

sep() { echo "|----------------------------------|------------|------------|-------|"; }

hdr() {
    echo ""
    echo "### $1"
    echo ""
    echo "| Operation                        |   ms/op    | CI width (${CI_PCT}%)  | Runs  |"
    sep
}
