"""Reduce the HQC team's published vectors to this crate's two vector files.

Usage: python3 -I reduce.py KATS_DIR KAT_OUT RS_OUT RS_PER_SCENARIO

KATS_DIR is the repository's kats/ directory. KAT_OUT receives every record
of kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp with the encapsulation key and the
ciphertext replaced by their SHA-256 digests; RS_OUT receives the first
RS_PER_SCENARIO samples of each scenario of kats/rs/hqc-{1,3,5}/rs.tv, with
the hex bytes written without spaces. Both keep KEY = VALUE lines only.
"""

import hashlib
import sys

SETS = ("hqc-1", "hqc-3", "hqc-5")


def sha256_hex(hex_text):
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


def kat_records(path):
    record = {}
    with open(path, encoding="ascii") as rsp:
        for line in rsp:
            if " = " not in line:
                continue
            key, value = line.rstrip("\n").split(" = ", 1)
            if key == "count" and record:
                yield record
                record = {}
            record[key] = value
    if record:
        yield record


def reduce_kats(kats_dir, out):
    for name in SETS:
        print(f"set = {name}", file=out)
        for record in kat_records(f"{kats_dir}/ref/{name}/PQCkemKAT_32.rsp"):
            print(f"count = {record['count']}", file=out)
            print(f"seed = {record['seed']}", file=out)
            print(f"sk = {record['sk']}", file=out)
            print(f"pk_sha256 = {sha256_hex(record['pk'])}", file=out)
            print(f"ct_sha256 = {sha256_hex(record['ct'])}", file=out)
            print(f"ss = {record['ss']}", file=out)
            print(file=out)


def reduce_rs(kats_dir, out, per_scenario):
    for name in SETS:
        print(f"set = {name}", file=out)
        kept = 0
        with open(f"{kats_dir}/rs/{name}/rs.tv", encoding="ascii") as tv:
            for line in tv:
                line = line.rstrip("\n")
                if line.startswith("# ===== BEGIN SCENARIO:"):
                    scenario = line.split(":", 1)[1].split("(")[0].strip()
                    print(f"scenario = {scenario}", file=out)
                    kept = 0
                elif line.startswith("message = "):
                    kept += 1
                    if kept <= per_scenario:
                        print(file=out)
                if " = " in line and kept <= per_scenario and kept > 0:
                    key, value = line.split(" = ", 1)
                    print(f"{key} = {value.replace(' ', '')}", file=out)


def main():
    kats_dir, kat_out, rs_out, per_scenario = sys.argv[1:5]
    with open(kat_out, "a", encoding="ascii") as out:
        reduce_kats(kats_dir, out)
    with open(rs_out, "a", encoding="ascii") as out:
        reduce_rs(kats_dir, out, int(per_scenario))


if __name__ == "__main__":
    main()
