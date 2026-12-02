#!/usr/bin/env bash
# Run all Apple-Silicon go-fast comparators and store a dated report.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
RESULT_DIR="$ROOT_DIR/fast/Apple-Silicon/results"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="$RESULT_DIR/alt_suite_${STAMP}.md"

mkdir -p "$RESULT_DIR"

{
    echo "# Apple-Silicon Go-Fast Alternative Suite"
    echo
    echo "- Date: $(date -u +'%Y-%m-%d %H:%M:%S UTC')"
    echo "- Host: \`$(hostname -s || hostname)\`"
    echo "- Repo: \`$ROOT_DIR\`"
    echo

    # run_case TITLE COMPARATOR VECTORS
    run_case() {
        local title=$1 comparator=$2 vectors=$3
        echo "## ${title}"
        echo
        echo '```text'
        bash "$SCRIPT_DIR/$comparator" "$vectors"
        echo '```'
        echo
    }

    echo "- Promotion gate: publish-only kernels must be >=5x over baseline/reference."
    echo

    run_case "AES-128" compare_aes128_alt.sh 2000
    run_case "AES-256" compare_aes256_alt.sh 2000
    run_case "SHA-256" compare_sha256_alt.sh 2000
    run_case "GHASH" compare_ghash_alt.sh 5000
} | tee "$OUT_FILE"

echo
echo "Wrote $OUT_FILE"
