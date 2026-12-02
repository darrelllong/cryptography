#!/bin/bash
# A/B/C of the Salsa20 loops on singerie: A = dc10608, B = block output by an
# index loop, C = keystream combined by an index loop. Three Pilot runs each,
# interleaved, pinned to CPU 9.
set -euo pipefail
export PATH=$HOME/.cargo/bin:/usr/local/bin:$PATH
src=$HOME/crypto-build-check/cryptography
out=$HOME/bench-runs/ab-salsa
rm -rf "$out" && mkdir -p "$out"
cd "$src"
git checkout --quiet dc10608
build() { cargo build --release --bin pilot_cipher > "$out/build-$1.log" 2>&1; cp target/release/pilot_cipher "$out/$1"; }
build A
python3 - <<'PY'
import pathlib
p = pathlib.Path('src/ciphers/salsa20.rs'); s = p.read_text()
old = """    for (bytes, (word, input)) in out.chunks_exact_mut(WORD_BYTES).zip(x.iter().zip(state)) {
        bytes.copy_from_slice(&word.wrapping_add(*input).to_le_bytes());
    }
"""
assert s.count(old) == 1
p.write_text(s.replace(old, """    for i in 0..STATE_WORDS {
        out[WORD_BYTES * i..WORD_BYTES * (i + 1)]
            .copy_from_slice(&x[i].wrapping_add(state[i]).to_le_bytes());
    }
"""))
PY
build B
git checkout --quiet -- src/ciphers/salsa20.rs
python3 - <<'PY'
import pathlib
p = pathlib.Path('src/ciphers/salsa20.rs'); s = p.read_text()
old = """            let keystream = &self.block[self.offset..self.offset + take];
            for (b, k) in buf[done..done + take].iter_mut().zip(keystream) {
                *b ^= k;
            }
"""
assert s.count(old) == 1
p.write_text(s.replace(old, """            for i in 0..take {
                buf[done + i] ^= self.block[self.offset + i];
            }
"""))
PY
build C
git checkout --quiet -- src/ciphers/salsa20.rs
sha256sum "$out"/A "$out"/B "$out"/C | cut -c1-16
taskset -c 9 timeout 2 bash -c 'while :; do :; done' || true
for run in 1 2 3; do
    for v in A B C; do
        r=$(taskset -c 9 $HOME/pilot-bench/build/cli/bench run_program --preset normal --confidence-level 0.90 --session-limit 300 \
            --output-dir "$out/pilot-$v-$run" --pi "salsa20,MB/s,0,1,1" -- "$out/$v" salsa20 2>&1 | awk '/Reading mean/{m=$5} /Reading CI/{c=$5} /^Rounds:/{n=$2} END{print m, c, n}')
        echo "run $run $v: $r"
    done
done
