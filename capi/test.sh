#!/bin/sh
# Builds the C interface and runs its three checks: the known answers through
# the exported functions (cargo test), then a C99 and a C++17 program compiled
# against the headers and linked with the static library.
#
#   capi/test.sh
#
# CC and CXX choose the compilers. Run from any directory.
set -eu
cd "$(dirname "$0")"

cargo test --release --locked
cargo build --release --locked

lib=target/release/libcryptography_c.a
out=target/smoke
mkdir -p "$out"

# What Rust's standard library needs from the system: the list that
# `cargo rustc -- --print native-static-libs` reports for the Linux targets.
case "$(uname -s)" in
    Linux) sys="-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc" ;;
    *) sys="" ;;
esac
warn="-Wall -Wextra -Wpedantic -Werror"

# shellcheck disable=SC2086
${CC:-cc} -std=c99 $warn -Iinclude tests/smoke.c "$lib" $sys -o "$out/smoke_c"
"$out/smoke_c"

# shellcheck disable=SC2086
${CXX:-c++} -std=c++17 $warn -Iinclude tests/smoke.cpp "$lib" $sys -o "$out/smoke_cpp"
"$out/smoke_cpp"
