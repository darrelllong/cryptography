#!/usr/bin/env bash
# Run the timing battery as separate processes and keep every run.
#
#   scripts/ct_timing/repeat.sh <runs> <directory>
#   CT_TIMING_CPU=9 scripts/ct_timing/repeat.sh 5 /some/dir   # Linux: pin to a core
#
# One process is one placement of the harness's buffers and one stretch of
# the machine's state, and a row can read below the threshold in one process
# and far above it in the next (RESULTS.md). This builds the battery once,
# records the host and the binary in <directory>/host.txt, runs the binary
# <runs> times with each run's output in <directory>/run-<i>.txt, and writes
# <directory>/summary.txt: for every experiment, its statistic in each run and
# the number of runs that flagged it. The controls are rows like any other, so
# a run whose controls misbehave is visible beside the rows it would decide.
set -euo pipefail

runs=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mkdir -p "$out"

cargo build --release --manifest-path "$here/Cargo.toml"
binary=$here/target/release/ct_timing

sha256() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
{
    date "+%Y-%m-%dT%H:%M:%S%z"
    uname -a
    if [ "$(uname)" = Darwin ]; then
        sysctl -n machdep.cpu.brand_string
    else
        lscpu | grep -E "Model name|^CPU\(s\)"
        cat /sys/devices/system/cpu/cpu"${CT_TIMING_CPU:-0}"/cpufreq/scaling_governor 2> /dev/null || true
    fi
    uptime
    rustc --version
    echo "cryptography $(git -C "$root" rev-parse HEAD)$(git -C "$root" diff --quiet HEAD -- src scripts/ct_timing || echo ' (modified)')"
    echo "rump $(git -C "$root/../rump" rev-parse HEAD)"
    echo "ct_timing sha256 $(sha256 "$binary")"
    echo "runs $runs${CT_TIMING_CPU:+, pinned to CPU $CT_TIMING_CPU}"
} > "$out/host.txt"

files=()
for i in $(seq 1 "$runs"); do
    files+=("$out/run-$i.txt")
    # The battery exits 1 when a row under test is flagged; that is a result.
    if [ -n "${CT_TIMING_CPU:-}" ]; then
        taskset -c "$CT_TIMING_CPU" "$binary" > "$out/run-$i.txt" || true
    else
        "$binary" > "$out/run-$i.txt" || true
    fi
done

# A row reads `<name> |t| = <t> (quarter <q>) at crop <c>/1000   <verdict>`.
awk '
    / \|t\| = / {
        name = $0; sub(/ +\|t\| = .*/, "", name)
        t = $0; sub(/.*\|t\| = +/, "", t); sub(/ .*/, "", t)
        if (!(name in readings)) order[++rows] = name
        readings[name] = readings[name] " " t
        if ($0 ~ /FLAGGED$/) flagged[name]++
    }
    END {
        for (i = 1; i <= rows; i++)
            printf "%-31s flagged %d of %d:%s\n", order[i], flagged[order[i]], runs, readings[order[i]]
    }
' runs="$runs" "${files[@]}" > "$out/summary.txt"
cat "$out/summary.txt"
