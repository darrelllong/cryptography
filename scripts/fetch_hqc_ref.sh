#!/usr/bin/env bash
# Fetch the HQC specification and the HQC team's implementation repository,
# whose published known-answer files are this crate's conformance evidence.
#
# The specification is pinned by SHA-256 and the repository by the commit of
# its v5.1.0 release. The repository is cloned into the gitignored
# third_party/hqc/ and only its kats/ directory is read, by
# scripts/gen_hqc_vectors.sh; nothing from it is copied into src/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PUBS_DIR="${ROOT_DIR}/pubs"
THIRD_PARTY_DIR="${ROOT_DIR}/third_party"

SPEC_URL="https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf"
SPEC_SHA256="45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f"
REPO_URL="https://gitlab.com/pqc-hqc/hqc.git"
HQC_COMMIT="06567ccbad10580d78dd7863b15d23f41076d57f"

mkdir -p "${PUBS_DIR}" "${THIRD_PARTY_DIR}"
tmp_dir="$(mktemp -d -t hqc_ref.XXXXXX)"
trap 'rm -rf "${tmp_dir}"' EXIT

echo "[hqc] Fetching the v5.1 specification..."
curl -fsSL "${SPEC_URL}" -o "${tmp_dir}/spec.pdf"
got="$(shasum -a 256 "${tmp_dir}/spec.pdf" | cut -d' ' -f1)"
if [[ "${got}" != "${SPEC_SHA256}" ]]; then
    echo "SHA-256 mismatch for the specification: got ${got}, want ${SPEC_SHA256}" >&2
    exit 1
fi
mv "${tmp_dir}/spec.pdf" "${PUBS_DIR}/hqc-specification-v5.1.pdf"

echo "[hqc] Fetching the HQC repository at ${HQC_COMMIT} (v5.1.0)..."
rm -rf "${THIRD_PARTY_DIR}/hqc"
git clone -q "${REPO_URL}" "${THIRD_PARTY_DIR}/hqc"
git -C "${THIRD_PARTY_DIR}/hqc" checkout -q "${HQC_COMMIT}"

echo "[hqc] Done."
echo "  - ${PUBS_DIR}/hqc-specification-v5.1.pdf"
echo "  - ${THIRD_PARTY_DIR}/hqc"
