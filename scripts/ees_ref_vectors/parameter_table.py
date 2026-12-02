#!/usr/bin/env python3
"""Write the reference implementation's parameter table in the vector format.

    parameter_table.py <ntru_crypto_ntru_encrypt_param_sets.c> <commit>

The argument is `src/ntru_crypto_ntru_encrypt_param_sets.c` of Security
Innovation's libntruencrypt 1.1.0 (CC0), which generate.sh fetches at the
commit it pins. The file is read as text: every entry of its table is a
brace-delimited list of values in the order of `NTRU_ENCRYPT_PARAM_SET` in
the header beside it. The nine sets this crate implements are printed, one
`<SET>_<FIELD>=<value>` line per field, on standard output.
"""
import hashlib
import re
import sys
from pathlib import Path

# The struct's members, in order (ntru_crypto_ntru_encrypt_param_sets.h).
MEMBERS = ["id", "name", "oid", "der_id", "n_bits", "n", "sec_strength_len", "b_len", "q", "q_bits",
           "is_product_form", "df_r", "dg", "m_len_max", "min_msg_rep_wt", "no_bias_limit", "c_bits",
           "m_len_len", "min_igf_hash_calls", "min_mgf_hash_calls", "hash_algid"]
SETS = ["ees401ep1", "ees443ep1", "ees449ep1", "ees541ep1", "ees677ep1",
        "ees1087ep1", "ees1087ep2", "ees1171ep1", "ees1499ep1"]
# A product-form set packs its three weights into one word, eight bits each.
WEIGHT_BITS = 8

path, commit = Path(sys.argv[1]), sys.argv[2]
source = path.read_bytes()
table = {}
for entry in re.findall(r"\{\s*(NTRU_EES\w+,.*?)\n    \},", source.decode(), re.S):
    values = [v.strip() for v in re.split(r",(?![^{]*\})", re.sub(r"/\*.*?\*/", "", entry, flags=re.S)) if v.strip()]
    assert len(values) == len(MEMBERS), values
    row = dict(zip(MEMBERS, values))
    table[row["name"].strip('"')] = row

print(f"""# The parameter table of Security Innovation's reference implementation of
# NTRUEncrypt (libntruencrypt 1.1.0, CC0), for the nine parameter sets this
# crate implements. Read by ntru_ees_core::tests::parameters_match_the_reference_table.
#
# Source: src/{path.name}
#   of github.com/jschanck-si/NTRUEncrypt at commit
#   {commit}
#   (SHA-256 {hashlib.sha256(source).hexdigest()}).
# Written by scripts/ees_ref_vectors/parameter_table.py, which generate.sh runs.
#
# Every value is the table's, in the table's units: B_LEN and SEC_STRENGTH_LEN
# are octets, OID is three octets in hexadecimal, and a product-form set's
# packed weights are printed as DF1, DF2 and DF3. MIN_IGF_HASH_CALLS and
# MIN_MGF_HASH_CALLS are that implementation's own: for ees443ep1 it has 5 and
# 5 where EESS #1 v3.1 Table 5 gives minCallsR = 8 and minCallsMask = 5.""")
for name in SETS:
    row = table[name]
    tag = name.upper()
    product_form = {"TRUE": 1, "FALSE": 0}[row["is_product_form"]]
    fields = [("N", row["n"]), ("Q", row["q"]), ("PRODUCT_FORM", product_form)]
    if product_form:
        # The packed word is written `df1 + (df2 << 8) + (df3 << 16)`.
        weights = {int(shift or 0): int(weight) for weight, shift in re.findall(r"(\d+)(?:\s*<<\s*(\d+))?", row["df_r"])}
        fields += [(f"DF{index + 1}", weights[index * WEIGHT_BITS]) for index in range(3)]
    else:
        fields.append(("DF", row["df_r"]))
    fields += [("DG", row["dg"]), ("MAX_MSG_LEN_BYTES", row["m_len_max"]), ("DM0", row["min_msg_rep_wt"]),
               ("C_BITS", row["c_bits"]), ("B_LEN", row["b_len"]), ("SEC_STRENGTH_LEN", row["sec_strength_len"]),
               ("OID", "".join(f"{int(octet, 16):02x}" for octet in row["oid"].strip("{}").split(","))),
               ("HASH", row["hash_algid"].removeprefix("NTRU_CRYPTO_HASH_ALGID_")),
               ("MIN_IGF_HASH_CALLS", row["min_igf_hash_calls"]), ("MIN_MGF_HASH_CALLS", row["min_mgf_hash_calls"])]
    print()
    for field, value in fields:
        print(f"{tag}_{field}={value}")
