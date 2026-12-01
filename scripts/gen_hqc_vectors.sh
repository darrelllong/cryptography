#!/usr/bin/env bash
# Regenerate tests/vectors/hqc_kat.txt and tests/vectors/hqc_rs.txt from the
# known-answer files the HQC team publishes in its repository (fetched by
# scripts/fetch_hqc_ref.sh). The files are data; no code from the repository
# is built or run, and the output is byte-for-byte reproducible.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KATS_DIR="${ROOT_DIR}/third_party/hqc/kats"
KAT_OUT="${ROOT_DIR}/tests/vectors/hqc_kat.txt"
RS_OUT="${ROOT_DIR}/tests/vectors/hqc_rs.txt"
HQC_COMMIT="$(sed -n 's/^HQC_COMMIT="\(.*\)"$/\1/p' "${ROOT_DIR}/scripts/fetch_hqc_ref.sh")"
# Reed-Solomon samples kept from each of the eight scenarios of each set.
RS_PER_SCENARIO=5

if [[ "$(git -C "${ROOT_DIR}/third_party/hqc" rev-parse HEAD 2>/dev/null)" != "${HQC_COMMIT}" ]]; then
    echo "third_party/hqc is not at ${HQC_COMMIT}; run scripts/fetch_hqc_ref.sh" >&2
    exit 1
fi

digests() {
    for name in hqc-1 hqc-3 hqc-5; do
        echo "#   ${name}: $(shasum -a 256 "${KATS_DIR}/$1/${name}/$2" | cut -d' ' -f1)"
    done
}

cat > "${KAT_OUT}" <<HDR
# HQC known-answer vectors: every record of the PQCkemKAT_32.rsp files the HQC
# team publishes in https://gitlab.com/pqc-hqc/hqc (kats/ref/hqc-{1,3,5}/),
# release v5.1.0, commit ${HQC_COMMIT}.
#   regenerate: scripts/fetch_hqc_ref.sh, then scripts/gen_hqc_vectors.sh
# SHA-256 of each original file:
$(digests ref PQCkemKAT_32.rsp)
#
# seed is the 48-byte seed of NIST's KAT generator, from whose output key
# generation draws seed_KEM (= sk) and encapsulation draws m and then the
# salt; pk and ct are given by SHA-256 digest, and ss is the shared secret.

HDR

cat > "${RS_OUT}" <<HDR
# HQC Reed-Solomon vectors: the first ${RS_PER_SCENARIO} samples of each scenario of the
# rs.tv files the HQC team publishes in https://gitlab.com/pqc-hqc/hqc
# (kats/rs/hqc-{1,3,5}/), release v5.1.0, commit ${HQC_COMMIT}.
#   regenerate: scripts/fetch_hqc_ref.sh, then scripts/gen_hqc_vectors.sh
# SHA-256 of each original file:
$(digests rs rs.tv)
#
# Each sample: the message, its codeword, a corrupted word, and the decoder's
# syndromes, error-locator polynomial sigma, error positions and output.

HDR

python3 -I "${ROOT_DIR}/scripts/hqc_vectors/reduce.py" "${KATS_DIR}" "${KAT_OUT}" "${RS_OUT}" "${RS_PER_SCENARIO}"
echo "wrote ${KAT_OUT} and ${RS_OUT}"
