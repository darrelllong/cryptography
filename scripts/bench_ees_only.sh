#!/usr/bin/env bash
# Run pilot-bench against just one NTRUEncrypt EES parameter set.
#
# Usage: scripts/bench_ees_only.sh <set>
#   where <set> is one of: 401ep1 443ep1 449ep1 541ep1 677ep1
#                          1087ep1 1087ep2 1171ep1 1499ep1
#
# Honors the same environment variables as bench_all_pk.sh
# (PILOT_BENCH_CLI, PILOT_PK_BIN, PILOT_PRESET, PILOT_PK_ITERS_PERCENT,
# PILOT_CONFIDENCE_LEVEL, PILOT_SESSION_LIMIT).
set -euo pipefail

SET="${1:-}"
case "$SET" in
    401ep1|443ep1|449ep1|541ep1|677ep1|1087ep1|1087ep2|1171ep1|1499ep1) ;;
    *)  echo "usage: $0 <set>  (401ep1 443ep1 449ep1 541ep1 677ep1 1087ep1 1087ep2 1171ep1 1499ep1)" >&2
        exit 2 ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/scripts/bench_common.sh"
source "${ROOT_DIR}/scripts/bench_pk_table.sh"
PK="${PILOT_PK_BIN:-$ROOT_DIR/target/release/pilot_pk}"
PILOT_PK_ITERS_PERCENT="${PILOT_PK_ITERS_PERCENT:-25}"
export PILOT_PK_ITERS_PERCENT

LABEL="EES$(echo "$SET" | tr '[:lower:]' '[:upper:]')"

hdr "NTRUEncrypt $LABEL"
measure "ntruees${SET}_keygen"
measure "ntruees${SET}_encrypt"
measure "ntruees${SET}_decrypt"
echo ""
