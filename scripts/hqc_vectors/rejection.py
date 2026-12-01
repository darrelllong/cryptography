"""Independent HQC v5.1 rejection keys using Python's hashlib.

Run after fetch_hqc_ref.sh:
    python3 -I scripts/hqc_vectors/rejection.py > tests/vectors/hqc_rejection.txt

Uses the upstream count=0 ciphertext for each set, and count=1's key for
the wrong-key case. No Rust hash, XOF, decoder or KEM code is used.
"""

import hashlib
from itertools import islice
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[2]
kat_records = runpy.run_path(str(Path(__file__).with_name("reduce.py")))["kat_records"]
reference = ROOT / "third_party/hqc"
fetch_script = (ROOT / "scripts/fetch_hqc_ref.sh").read_text(encoding="ascii")
expected_commit = re.search(r'^HQC_COMMIT="([0-9a-f]{40})"$', fetch_script, re.M)[1]
actual_commit = subprocess.check_output(
    ["git", "-C", str(reference), "rev-parse", "HEAD"], text=True
).strip()
if actual_commit != expected_commit:
    raise SystemExit("HQC reference is not at the pinned commit; run fetch_hqc_ref.sh")
subprocess.run(
    ["git", "-C", str(reference), "diff", "--quiet", "HEAD", "--", "kats/ref"],
    check=True,
)

print("# HQC v5.1 implicit-rejection answers, independently derived with hashlib.")
print("# Regenerate: python3 -I scripts/hqc_vectors/rejection.py")
print(f"# Upstream v5.1.0 commit: {actual_commit}")
for level, n, k in [(1, 17669, 16), (3, 35851, 24), (5, 57637, 32)]:
    name = f"hqc-{level}"
    source = ROOT / "third_party/hqc/kats/ref" / name / "PQCkemKAT_32.rsp"
    first, second = islice(kat_records(source), 2)
    assert first["count"] == "0" and second["count"] == "1"
    original = bytes.fromhex(first["ct"])
    variants = []
    for index, bit in [(0, 0), ((n + 7) // 8, 3), (len(original) - 1, 7)] + [
        ((n + 7) // 8 - 1, bit) for bit in range(n % 8, 8)
    ]:
        changed = bytearray(original)
        changed[index] ^= 1 << bit
        variants.append((f"flip:{index}:{bit}", changed, first))
    for byte in [0, 255, 170]:
        variants.append((f"fill:{byte}", bytes([byte]) * len(original), first))
    variants.append(("wrong-key", original, second))
    print(f"\nset = {name}")
    for mutation, ciphertext, key in variants:
        seed = bytes.fromhex(key["sk"])
        ek = bytes.fromhex(key["pk"])
        sigma = hashlib.shake_256(seed + bytes([k])).digest(32 + k)[32:]
        h_ek = hashlib.sha3_256(ek + b"\x01").digest()
        rejection = hashlib.sha3_256(h_ek + sigma + ciphertext + b"\x03").hexdigest()
        print(f"mutation = {mutation}")
        print(f"key = {rejection}")
