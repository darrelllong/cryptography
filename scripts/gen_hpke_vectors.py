#!/usr/bin/env python3
"""Convert RFC 9180's test-vector file to tests/vectors/rfc9180_test_vectors.txt.

Usage: python3 -I scripts/gen_hpke_vectors.py test-vectors.json > tests/vectors/rfc9180_test_vectors.txt

The argument is the JSON file RFC 9180 cites as [TestVectors], which URL
below serves. It is read as data and refused unless its SHA-256 is SHA256.
The output is byte-for-byte reproducible. Python 3 standard library only.
"""

import hashlib
import json
import sys

COMMIT = "5f503c564da00b0687b3de75f1dfbdfc4079ad31"
URL = f"https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/{COMMIT}/test-vectors.json"
SHA256 = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"

# The sequence numbers RFC 9180 Appendix A prints under "Encryptions". An
# entry's index in the JSON array "encryptions" is its sequence number.
KEPT_SEQUENCE_NUMBERS = (0, 1, 2, 4, 255, 256)
# How many encryptions a vector has unless its AEAD is the export-only one,
# which has none.
ENCRYPTIONS = 257

# A vector's fields in the order Appendix A prints them. The sender's key
# pair and the PSK inputs are present in the modes that use them.
SUITE_FIELDS = ("kem_id", "kdf_id", "aead_id")
SETUP_FIELDS = (
    "info",
    "ikmE", "pkEm", "skEm",
    "ikmR", "pkRm", "skRm",
    "ikmS", "pkSm", "skSm",
    "psk", "psk_id",
    "enc", "shared_secret", "key_schedule_context", "secret",
    "key", "base_nonce", "exporter_secret",
)
OPTIONAL_FIELDS = {"ikmS", "pkSm", "skSm", "psk", "psk_id"}
ENCRYPTION_FIELDS = ("pt", "aad", "nonce", "ct")
EXPORT_FIELDS = ("exporter_context", "L", "exported_value")
VECTOR_FIELDS = {"mode", "encryptions", "exports", *SUITE_FIELDS, *SETUP_FIELDS}

HEADER = """\
# RFC 9180 (HPKE) test vectors: the file the RFC cites as [TestVectors].
#   source:     {url}
#   commit:     {commit} of cfrg/draft-irtf-cfrg-hpke,
#               the one the RFC's reference names
#   SHA-256:    {sha256}
#               (test-vectors.json)
#   regenerate: python3 -I scripts/gen_hpke_vectors.py test-vectors.json > tests/vectors/rfc9180_test_vectors.txt
#
# All {vectors} vectors are here, each with every setup field, every key-schedule
# field and every export. A vector whose AEAD is not the export-only one has
# {encryptions} encryptions, of which those with sequence numbers {kept}
# are kept: the ones RFC 9180 Appendix A prints.
#
# A set is a ciphersuite, named by its kem_id, kdf_id and aead_id (RFC 9180
# Tables 2, 3 and 5). count is the vector's index in the JSON array. The other
# names are the JSON's own: encryption_<n>_* is the entry of "encryptions"
# with sequence number <n>, and export_<n>_* is entry <n> of "exports". mode
# and L are decimal and every other value is hexadecimal; a name followed by
# nothing has the empty string for its value.
"""


def field(name, value):
    """One `name = value` line; an empty value leaves no trailing space."""
    return f"{name} = {value}".rstrip()


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], "rb") as source:
        data = source.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        sys.exit(f"{sys.argv[1]}: SHA-256 is {digest}, not {SHA256}")
    vectors = json.loads(data)

    kept = ", ".join(map(str, KEPT_SEQUENCE_NUMBERS[:-1]))
    out = [
        HEADER.format(
            url=URL,
            commit=COMMIT,
            sha256=SHA256,
            vectors=len(vectors),
            encryptions=ENCRYPTIONS,
            kept=f"{kept} and {KEPT_SEQUENCE_NUMBERS[-1]}",
        )
    ]
    suite = None
    for count, vector in enumerate(vectors):
        if set(vector) - VECTOR_FIELDS:
            sys.exit(f"vector {count}: unexpected fields {sorted(set(vector) - VECTOR_FIELDS)}")
        if len(vector["encryptions"]) not in (0, ENCRYPTIONS):
            sys.exit(f"vector {count}: {len(vector['encryptions'])} encryptions")
        if suite != tuple(vector[name] for name in SUITE_FIELDS):
            suite = tuple(vector[name] for name in SUITE_FIELDS)
            out.append("set = " + " ".join(f"0x{identifier:04x}" for identifier in suite))
        out.append(field("count", count))
        out.append(field("mode", vector["mode"]))
        for name in SETUP_FIELDS:
            if name in vector:
                out.append(field(name, vector[name]))
            elif name not in OPTIONAL_FIELDS:
                sys.exit(f"vector {count}: no {name}")
        if vector["encryptions"]:
            for sequence_number in KEPT_SEQUENCE_NUMBERS:
                encryption = vector["encryptions"][sequence_number]
                if set(encryption) != set(ENCRYPTION_FIELDS):
                    sys.exit(f"vector {count}: encryption fields {sorted(encryption)}")
                for name in ENCRYPTION_FIELDS:
                    out.append(field(f"encryption_{sequence_number}_{name}", encryption[name]))
        for index, export in enumerate(vector["exports"]):
            if set(export) != set(EXPORT_FIELDS):
                sys.exit(f"vector {count}: export fields {sorted(export)}")
            for name in EXPORT_FIELDS:
                out.append(field(f"export_{index}_{name}", export[name]))
        out.append("")
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main()
