#!/usr/bin/env bash
# Shared setup for the Apple-Silicon hotspot scripts: paths, the build of the
# workload binaries, and the report header. Pilot is driven through
# scripts/bench_common.sh, so the hotspot runs take the same PILOT_*
# environment variables as the sweep scripts.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "$ROOT_DIR/scripts/bench_common.sh"
CIPHER_BIN="${PILOT_CIPHER_BIN:-$ROOT_DIR/target/release/pilot_cipher}"
PK_BIN="${PILOT_PK_BIN:-$ROOT_DIR/target/release/pilot_pk}"
RESULT_DIR="$ROOT_DIR/fast/Apple-Silicon/results"
STAMP="$(date +%Y%m%d_%H%M%S)"

# build_bin BIN: a release build, tuned for this CPU when FAST_NATIVE=1.
# RUSTFLAGS is left unset otherwise, so Cargo's configured flags still apply.
build_bin() {
    if [[ "${FAST_NATIVE:-0}" == "1" ]]; then
        (cd "$ROOT_DIR" && RUSTFLAGS="${RUSTFLAGS:-} -C target-cpu=native" \
            cargo build --release --bin "$1")
    else
        (cd "$ROOT_DIR" && cargo build --release --bin "$1")
    fi
}

# build_bins [symmetric|pk|all]
build_bins() {
    case "${1:-all}" in
        symmetric) build_bin pilot_cipher ;;
        pk) build_bin pilot_pk ;;
        all)
            build_bin pilot_cipher
            build_bin pilot_pk
            ;;
        *)
            echo "unknown build scope: $1" >&2
            return 1
            ;;
    esac
}

emit_header() {
    local scope=$1
    local host native_mode
    host="$(hostname -s || hostname)"
    native_mode="off"
    if [[ "${FAST_NATIVE:-0}" == "1" ]]; then
        native_mode="on"
    fi
    echo "# Apple-Silicon Hotspots (${scope})"
    echo
    echo "- Date: $(date -u +'%Y-%m-%d %H:%M:%S UTC')"
    echo "- Host: \`$host\`"
    echo "- Pilot preset: \`$PILOT_PRESET\`"
    echo "- Native tuning (\`-C target-cpu=native\`): \`$native_mode\`"
    echo
}
