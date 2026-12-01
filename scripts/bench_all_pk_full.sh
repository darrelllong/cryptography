#!/usr/bin/env bash
# Run the full publication-facing public-key suite through pilot-bench and emit
# Markdown tables for CI-backed numbers in ASYMMETRIC.md.
# The CI column is the full width of the confidence interval, as pilot-bench
# prints it after "Reading CI"; the interval is the mean plus or minus half of it.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/scripts/bench_common.sh"
PK="${PILOT_PK_BIN:-$ROOT_DIR/target/release/pilot_pk}"
PILOT_PK_ITERS_PERCENT="${PILOT_PK_ITERS_PERCENT:-25}"

export PILOT_PK_ITERS_PERCENT

PK_SUITE=full
source "${ROOT_DIR}/scripts/bench_pk_suite.sh"
