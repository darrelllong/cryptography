#!/usr/bin/env bash
# Run every hash function / XOF through pilot-bench and emit a Markdown table.
# Columns: hash, output bits, MB/s mean, CI width, runs-to-CI.
# The CI column is the full width of the confidence interval, as pilot-bench
# prints it after "Reading CI". BENCHMARKING.md gives the reciprocal formula
# for the bounds around a harmonic mean.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/scripts/bench_common.sh"
HASH="${PILOT_HASH_BIN:-$ROOT_DIR/target/release/pilot_hash}"
PILOT_HASH_BYTES="${PILOT_HASH_BYTES:-262144}"
PILOT_HASH_XOF_OUT="${PILOT_HASH_XOF_OUT:-32}"

export PILOT_HASH_BYTES PILOT_HASH_XOF_OUT

measure() {
    local name=$1 outbits=$2
    pilot_measure "$name" "MB/s,0,1,1" "$HASH"
    printf "| %-12s | %5s | %8s | %8s | %5s%s |\n" \
           "$name" "$outbits" "$PILOT_MEAN" "$PILOT_CI" "$PILOT_ROUNDS" "$PILOT_MARK"
}

sep() { echo "|--------------|-------|----------|----------|-------|"; }

hdr() {
    echo ""
    echo "### $1"
    echo ""
    echo "| Hash         |  Out  |   MB/s   | CI width (${CI_PCT}%) | Runs  |"
    sep
}

hdr "MD5 / SHA-1 / RIPEMD-160 (legacy)"
measure md5        128
measure sha1       160
measure ripemd160  160

hdr "SHA-2 (FIPS 180-4)"
measure sha224      224
measure sha256      256
measure sha384      384
measure sha512      512
measure sha512_224  224
measure sha512_256  256

hdr "SHA-3 (FIPS 202)"
measure sha3_224    224
measure sha3_256    256
measure sha3_384    384
measure sha3_512    512

hdr "SHAKE XOFs (FIPS 202; ${PILOT_HASH_XOF_OUT}-byte squeeze)"
measure shake128    "xof"
measure shake256    "xof"

echo ""
