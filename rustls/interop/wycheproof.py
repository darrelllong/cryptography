#!/usr/bin/env python3
"""Fetch Project Wycheproof's test vectors and flatten the ones this
provider's primitives can be given into one text file.

    python3 rustls/interop/wycheproof.py DIRECTORY
    WYCHEPROOF_VECTORS=DIRECTORY/vectors.txt \\
        cargo test --release --test wycheproof -- --ignored

The JSON files are downloaded from github.com/C2SP/wycheproof
(`testvectors_v1`, Apache License 2.0) into DIRECTORY unless already there.
Each line of `vectors.txt` is a kind followed by space-separated fields in
hexadecimal (`-` for an empty one), ending with the expected result
(`valid`, `invalid` or `acceptable`), the test's number and its file.
"""

import json
import os
import sys
import urllib.request

BASE = "https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/"

ECDSA = [
    ("ecdsa_secp256r1_sha256_test", "p256", "sha256"),
    ("ecdsa_secp256r1_sha512_test", "p256", "sha512"),
    ("ecdsa_secp384r1_sha256_test", "p384", "sha256"),
    ("ecdsa_secp384r1_sha384_test", "p384", "sha384"),
    ("ecdsa_secp384r1_sha512_test", "p384", "sha512"),
    ("ecdsa_secp521r1_sha512_test", "p521", "sha512"),
]
RSA_PKCS1 = [
    f"rsa_signature_{bits}_{sha}_test"
    for bits in (2048, 3072, 4096, 8192)
    for sha in ("sha256", "sha384", "sha512")
]
RSA_PSS = [
    "rsa_pss_2048_sha256_mgf1_32_test", "rsa_pss_2048_sha384_mgf1_48_test",
    "rsa_pss_3072_sha256_mgf1_32_test", "rsa_pss_4096_sha256_mgf1_32_test",
    "rsa_pss_4096_sha384_mgf1_48_test", "rsa_pss_4096_sha512_mgf1_64_test",
    "rsa_pss_misc_test",
]
MLDSA = [("mldsa_44_verify_test", "mldsa44"), ("mldsa_65_verify_test", "mldsa65"),
         ("mldsa_87_verify_test", "mldsa87")]
OTHER = ["ed25519_test", "x25519_test", "mlkem_768_test", "mlkem_768_encaps_test",
         "aes_gcm_test", "chacha20_poly1305_test", "hkdf_sha256_test", "hkdf_sha384_test",
         "hmac_sha256_test", "hmac_sha384_test"]

HASH_NAMES = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}
HASH_LENGTHS = {"sha256": 32, "sha384": 48, "sha512": 64}


def load(directory, name):
    file = os.path.join(directory, name + ".json")
    if not os.path.exists(file):
        urllib.request.urlretrieve(BASE + name + ".json", file)
    with open(file) as text:
        return json.load(text)


def h(value):
    return value if value else "-"


def main():
    directory = sys.argv[1]
    os.makedirs(directory, exist_ok=True)
    lines = []

    def emit(kind, fields, test, name):
        lines.append(" ".join([kind, *map(h, fields), test["result"], str(test["tcId"]), name]))

    for name, curve, sha in ECDSA:
        for group in load(directory, name)["testGroups"]:
            key = group["publicKey"]["uncompressed"]
            for test in group["tests"]:
                emit("ecdsa", [curve, sha, key, test["msg"], test["sig"]], test, name)
    for name in RSA_PKCS1:
        for group in load(directory, name)["testGroups"]:
            sha = HASH_NAMES.get(group["sha"])
            if sha is None or group["keySize"] < 2048:
                continue
            key = group["publicKeyAsn"]  # PKCS #1 RSAPublicKey: a certificate's key bits
            for test in group["tests"]:
                emit("rsa-pkcs1", [sha, key, test["msg"], test["sig"]], test, name)
    for name in RSA_PSS:
        for group in load(directory, name)["testGroups"]:
            sha = HASH_NAMES.get(group["sha"])
            # TLS 1.3's form only: MGF1 over the same hash, salt as long as it.
            if (sha is None or group.get("mgfSha") != group["sha"]
                    or group["sLen"] != HASH_LENGTHS[sha] or group["keySize"] < 2048):
                continue
            key = group["publicKeyAsn"]  # PKCS #1 RSAPublicKey: a certificate's key bits
            for test in group["tests"]:
                emit("rsa-pss", [sha, key, test["msg"], test["sig"]], test, name)
    for name, parameter_set in MLDSA:
        for group in load(directory, name)["testGroups"]:
            for test in group["tests"]:
                if test.get("ctx"):
                    continue  # TLS and X.509 use the empty context.
                emit("mldsa", [parameter_set, group["publicKey"], test["msg"], test["sig"]],
                     test, name)
    for group in load(directory, "ed25519_test")["testGroups"]:
        for test in group["tests"]:
            emit("ed25519", [group["publicKey"]["pk"], test["msg"], test["sig"]],
                 test, "ed25519_test")
    for group in load(directory, "x25519_test")["testGroups"]:
        for test in group["tests"]:
            emit("x25519", [test["private"], test["public"], test["shared"]], test, "x25519_test")
    for group in load(directory, "mlkem_768_test")["testGroups"]:
        for test in group["tests"]:
            if all(field in test for field in ("seed", "ek", "c", "K")):
                emit("mlkem768", [test["seed"], test["ek"], test["c"], test["K"]],
                     test, "mlkem_768_test")
    for group in load(directory, "mlkem_768_encaps_test")["testGroups"]:
        for test in group["tests"]:
            emit("mlkem768-encaps", [test["ek"], test["m"], test.get("c", ""), test.get("K", "")],
                 test, "mlkem_768_encaps_test")
    for name, kind in [("aes_gcm_test", "aes-gcm"), ("chacha20_poly1305_test", "chacha20")]:
        for group in load(directory, name)["testGroups"]:
            if group["ivSize"] != 96 or group["tagSize"] != 128 or group["keySize"] == 192:
                continue  # TLS 1.3: 96-bit nonces, 128-bit tags, AES-128 and AES-256.
            for test in group["tests"]:
                emit(kind, [test["key"], test["iv"], test["aad"], test["msg"], test["ct"],
                            test["tag"]], test, name)
    for sha in ("sha256", "sha384"):
        name = f"hkdf_{sha}_test"
        for group in load(directory, name)["testGroups"]:
            for test in group["tests"]:
                emit("hkdf", [sha, test["ikm"], test["salt"], test["info"],
                              format(test["size"], "x"), test["okm"]], test, name)
        name = f"hmac_{sha}_test"
        for group in load(directory, name)["testGroups"]:
            if group["tagSize"] != 8 * HASH_LENGTHS[sha] or group["keySize"] > 512:
                continue  # The Finished MAC: a full tag under a key of one hash length.
            for test in group["tests"]:
                emit("hmac", [sha, test["key"], test["msg"], test["tag"]], test, name)

    output = os.path.join(directory, "vectors.txt")
    with open(output, "w") as text:
        text.write("\n".join(lines) + "\n")
    print(f"{len(lines)} vectors in {output}")


main()
