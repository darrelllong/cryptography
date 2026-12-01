#!/usr/bin/env bash
# Run the publication-facing EC / Edwards public-key operations through
# pilot-bench and emit a Markdown table.
# Columns: operation, ms/op mean, CI width, runs-to-CI.
# The CI column is the full width of the confidence interval, as pilot-bench
# prints it after "Reading CI"; the interval is the mean plus or minus half of it.
# The CI column header reflects PILOT_CONFIDENCE_LEVEL (pilot-bench's
# default of 95% when unset).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/scripts/bench_common.sh"
PK="${PILOT_PK_BIN:-$ROOT_DIR/target/release/pilot_pk}"
PILOT_PK_ITERS_PERCENT="${PILOT_PK_ITERS_PERCENT:-25}"

export PILOT_PK_ITERS_PERCENT

PK_SUITE=short
source "${ROOT_DIR}/scripts/bench_pk_suite.sh"
