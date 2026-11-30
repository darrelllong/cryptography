#!/usr/bin/env bash
# Fetch the UOV Round-3 submission package published by NIST, and the
# specification inside it, for use as a test oracle.
#
# The package is the submitters' own NIST PQC "Additional Digital Signature
# Schemes" Round-3 upload; its SHA-256 is pinned below. It is unpacked under
# the gitignored third_party/uov/ and is only ever compiled and run by
# scripts/gen_uov_ref_vectors.sh; nothing from it is copied into src/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PUBS_DIR="${ROOT_DIR}/pubs"
THIRD_PARTY_DIR="${ROOT_DIR}/third_party/uov"

PACKAGE_URL="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip"
PACKAGE_SHA256="13a1c0e9b3c17022c79e611f27e1210471d7ee0a65b4df6cccb872e8b115c7b9"
SPEC_URL="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV_Specification_R3.pdf"
SPEC_SHA256="ce9044adf1b4e407467968438fa66794882bcaa6411d3509bed72ff54380181a"

mkdir -p "${PUBS_DIR}" "${THIRD_PARTY_DIR}"

tmp_dir="$(mktemp -d -t uov_ref.XXXXXX)"
trap 'rm -rf "${tmp_dir}"' EXIT

check_sha256() {
    local file="$1" want="$2" got
    got="$(shasum -a 256 "${file}" | cut -d' ' -f1)"
    if [[ "${got}" != "${want}" ]]; then
        echo "SHA-256 mismatch for ${file}: got ${got}, want ${want}" >&2
        exit 1
    fi
}

echo "[uov] Fetching the Round-3 specification..."
curl -fsSL "${SPEC_URL}" -o "${tmp_dir}/spec.pdf"
check_sha256 "${tmp_dir}/spec.pdf" "${SPEC_SHA256}"
mv "${tmp_dir}/spec.pdf" "${PUBS_DIR}/uov-round3-specification.pdf"

echo "[uov] Fetching the Round-3 submission package..."
curl -fsSL "${PACKAGE_URL}" -o "${tmp_dir}/UOV-R3.zip"
check_sha256 "${tmp_dir}/UOV-R3.zip" "${PACKAGE_SHA256}"
rm -rf "${THIRD_PARTY_DIR}/UOV-R3"
unzip -q "${tmp_dir}/UOV-R3.zip" -d "${THIRD_PARTY_DIR}"

echo "[uov] Done."
echo "  - ${PUBS_DIR}/uov-round3-specification.pdf"
echo "  - ${THIRD_PARTY_DIR}/UOV-R3"
