#!/bin/bash
# One Pilot sweep of the cryptography crate on this host, pinned to one core.
#
#   [BENCH_CPU=n] [SAMPLER_CPU=m] run-sweep3.sh <tag> <commit> <scripts-commit>
#
# Builds the three workload binaries from <commit> in
# ~/crypto-build-check/cryptography (rump beside it), takes the driver
# scripts from <scripts-commit>, snapshots both under ~/bench-runs/<tag>/,
# and runs the symmetric, hash and full public-key suites with the settings
# of the earlier sweeps. Each case keeps its raw Pilot readings under
# <tag>/pilot/<case>. A sampler on another core logs the benchmark core's
# frequency fifty times a second for the whole run, and the benchmark core
# is kept busy for two seconds before each suite so the first case does not
# start on a core still at its idle frequency.
set -euo pipefail
tag=$1 commit=$2 scripts_commit=$3
export PATH=$HOME/.cargo/bin:/usr/local/bin:$PATH
BENCH_CPU=${BENCH_CPU:-9}      # the core every workload process is pinned to
SAMPLER_CPU=${SAMPLER_CPU:-0}  # the core the frequency sampler runs on
# A fact of the host that not every kernel exposes.
fact() { cat "$1" 2>/dev/null || echo n/a; }
src=$HOME/crypto-build-check/cryptography
out=$HOME/bench-runs/$tag
mkdir -p "$out/work" "$out/bin" "$out/pilot"
cd "$src"
git checkout --quiet "$commit"
cargo build --release --bin pilot_cipher --bin pilot_hash --bin pilot_pk > "$out/build.log" 2>&1
cp target/release/pilot_cipher target/release/pilot_hash target/release/pilot_pk "$out/bin/"
built=$(git rev-parse HEAD)
git checkout --quiet "$scripts_commit"
rm -rf "$out/scripts" && cp -r scripts "$out/scripts"
freq=/sys/devices/system/cpu/cpu$BENCH_CPU/cpufreq
{
    uname -a
    rustc --version; cargo --version
    lscpu | grep -E "Model name|^CPU\(s\)|Thread|Core|MHz"
    echo "benchmark core: CPU $BENCH_CPU, cpuinfo_max_freq $(fact $freq/cpuinfo_max_freq)"
    echo "scaling_driver $(fact $freq/scaling_driver)"
    echo "scaling_governor $(fact $freq/scaling_governor)"
    echo "energy_performance_preference $(fact $freq/energy_performance_preference)"
    echo "scaling_min_freq $(fact $freq/scaling_min_freq) scaling_max_freq $(fact $freq/scaling_max_freq)"
    echo "boost $(fact /sys/devices/system/cpu/cpufreq/boost)"
    echo "platform_profile $(fact /sys/firmware/acpi/platform_profile)"
    echo "transparent_hugepage $(fact /sys/kernel/mm/transparent_hugepage/enabled)"
    command -v vcgencmd > /dev/null && echo "start: $(vcgencmd measure_temp) $(vcgencmd get_throttled)"
    grep PRETTY_NAME /etc/os-release
    echo "pilot-bench $(git -C $HOME/pilot-bench rev-parse HEAD)"
    echo "cryptography $built (binaries); scripts from $(git rev-parse HEAD)"
    echo "rump $(git -C ../rump rev-parse HEAD)"
    echo "pinning: taskset -c $BENCH_CPU; frequency sampler on CPU $SAMPLER_CPU at 50 Hz"
    sha256sum "$out"/bin/*
} > "$out/host.txt"
export PILOT_BENCH_CLI=$HOME/pilot-bench/build/cli/bench
export PILOT_CIPHER_BIN=$out/bin/pilot_cipher
export PILOT_HASH_BIN=$out/bin/pilot_hash
export PILOT_PK_BIN=$out/bin/pilot_pk
export PILOT_PRESET=normal PILOT_CONFIDENCE_LEVEL=0.90 PILOT_SESSION_LIMIT=300
export PILOT_OUTPUT_ROOT=$out/pilot
R=$out/scripts
cd "$out/work"
taskset -c $SAMPLER_CPU bash -c "while :; do echo \"\$(date +%s.%N) \$(cat $freq/scaling_cur_freq)\"; sleep 0.02; done" > "$out/freq.log" &
sampler=$!
trap 'kill $sampler 2>/dev/null || true' EXIT
date -Is > "$out/start.txt"; uptime >> "$out/start.txt"
# One suite, pinned, with its start time in suites.txt and its wall-clock
# seconds in <name>.time.
suite() {
    local name=$1 script=$2 t0 t1
    taskset -c $BENCH_CPU timeout 2 bash -c 'while :; do :; done' || true
    t0=$(date +%s.%N)
    echo "$name $t0" >> "$out/suites.txt"
    taskset -c $BENCH_CPU bash "$R/$script" > "$out/$name.md" 2> "$out/$name.stderr"
    t1=$(date +%s.%N)
    awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f s\n", b - a }' > "$out/$name.time"
}
suite symmetric bench_all.sh
suite hash bench_all_hash.sh
uptime > "$out/mid.txt"
suite pk bench_all_pk_full.sh
date -Is > "$out/end.txt"; uptime >> "$out/end.txt"
command -v vcgencmd > /dev/null && echo "end: $(vcgencmd measure_temp) $(vcgencmd get_throttled)" >> "$out/host.txt"
kill $sampler 2>/dev/null || true
touch "$out/done"
