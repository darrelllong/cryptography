"""Reduce the UOV Round-3 reference KAT files to tests/vectors/uov_r3_kat.txt.

Usage: python3 -I reduce_kat.py COUNTS PARAM=DIR [PARAM=DIR ...]

Each DIR holds the PQCsignKAT_*.rsp files that the reference's NIST harness
wrote for the classic, pkc and pkc_skc builds of one parameter set (in that
order, as the subdirectories classic/, pkc/, pkc_skc/). The three variants
draw the same seed from the KAT DRBG, so they must agree on csk and on every
signature; this script checks that, and the layout facts the test relies on,
before writing one record per count with the large keys as SHA-256 digests.
"""

import hashlib
import os
import sys

CSK_BYTES = 32
PK_SEED_BYTES = 16


def read_rsp(path, wanted):
    records = []
    record = {}
    with open(path, encoding="ascii") as rsp:
        for line in rsp:
            if " = " not in line:
                continue
            key, value = line.rstrip("\n").split(" = ", 1)
            if key == "count" and record:
                records.append(record)
                record = {}
                if len(records) == wanted:
                    return records
            record[key] = value
    if record:
        records.append(record)
    return records[:wanted]


def only_rsp(directory):
    names = [n for n in os.listdir(directory) if n.endswith(".rsp")]
    if len(names) != 1:
        sys.exit(f"{directory}: expected one .rsp file, found {names}")
    return os.path.join(directory, names[0])


def sha256_hex(hex_text):
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


def main():
    counts = int(sys.argv[1])
    for argument in sys.argv[2:]:
        name, directory = argument.split("=", 1)
        classic, pkc, pkc_skc = (
            read_rsp(only_rsp(f"{directory}/{v}"), counts)
            for v in ("classic", "pkc", "pkc_skc")
        )
        if not len(classic) == len(pkc) == len(pkc_skc) == counts:
            sys.exit(f"{name}: expected {counts} records from each variant")
        print(f"set = {name}")
        for c, p, s in zip(classic, pkc, pkc_skc):
            for field in ("count", "seed", "mlen", "msg", "smlen", "sm"):
                if not c[field] == p[field] == s[field]:
                    sys.exit(f"{name} count {c['count']}: variants disagree on {field}")
            epk, esk = c["pk"], c["sk"]
            cpk, csk = s["pk"], s["sk"]
            if p["pk"] != cpk or p["sk"] != esk:
                sys.exit(f"{name} count {c['count']}: pkc keys are not (cpk, esk)")
            if len(csk) != 2 * CSK_BYTES or not esk.startswith(csk):
                sys.exit(f"{name} count {c['count']}: esk does not begin with csk")
            if not epk.endswith(cpk[2 * PK_SEED_BYTES:]):
                sys.exit(f"{name} count {c['count']}: epk does not end with cpk's P3")
            msg, sm = c["msg"], c["sm"]
            if not sm.startswith(msg):
                sys.exit(f"{name} count {c['count']}: sm is not msg || signature")
            print(f"count = {c['count']}")
            print(f"seed = {c['seed']}")
            print(f"msg = {msg}")
            print(f"csk = {csk}")
            print(f"cpk_sha256 = {sha256_hex(cpk)}")
            print(f"epk_sha256 = {sha256_hex(epk)}")
            print(f"esk_sha256 = {sha256_hex(esk)}")
            print(f"sig = {sm[len(msg):]}")
            print()


if __name__ == "__main__":
    main()
