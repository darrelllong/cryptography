#!/usr/bin/env bash
# Regenerate tests/vectors/uov_r3_kat.txt by running the UOV Round-3
# reference implementation as an oracle.
#
# The package is fetched (gitignored) by scripts/fetch_uov_ref.sh. Its
# sources are compiled by explicit path into a scratch directory together with
# NIST's KAT harness from the same package (nistkat/PQCgenKAT_sign.c,
# nistkat/rng.c); the package's own Makefile is not run and nothing is copied
# into this crate. scripts/uov_ref_vectors/reduce_kat.py cross-checks the
# three variants and reduces the 1.7 GB of .rsp output to one small file.
#
# Usage: scripts/gen_uov_ref_vectors.sh [BUILD_DIR]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF_DIR="${ROOT_DIR}/third_party/uov/UOV-R3/Reference_Implementation"
OUT="${ROOT_DIR}/tests/vectors/uov_r3_kat.txt"
PACKAGE_SHA256="$(sed -n 's/^PACKAGE_SHA256="\(.*\)"$/\1/p' "${ROOT_DIR}/scripts/fetch_uov_ref.sh")"

# Records kept per parameter set: the first COUNTS of the harness's 100.
COUNTS=10

if [[ ! -f "${REF_DIR}/nistkat/PQCgenKAT_sign.c" ]]; then
    echo "missing ${REF_DIR}; run scripts/fetch_uov_ref.sh" >&2
    exit 1
fi

BUILD_DIR="${1:-$(mktemp -d -t uov_ref_vectors.XXXXXX)}"
mkdir -p "${BUILD_DIR}"

CC="${CC:-cc}"
CFLAGS=(-O2 -std=c99 -D_NIST_KAT_)
LIBS=(-lcrypto)
for ssl in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
    if [[ -d "${ssl}" ]]; then
        CFLAGS+=(-I"${ssl}/include")
        LIBS=(-L"${ssl}/lib" -lcrypto)
        break
    fi
done

reduce_args=()
for param in Ip Is III V; do
    for variant in classic pkc pkc_skc; do
        case "${variant}" in
            classic) proj="${param}" ;;
            *) proj="${param}_${variant}" ;;
        esac
        dir="${BUILD_DIR}/${param}/${variant}"
        mkdir -p "${dir}"
        "${CC}" "${CFLAGS[@]}" -I"${REF_DIR}/${proj}" -I"${REF_DIR}/nistkat" \
            "${REF_DIR}/${proj}"/*.c "${REF_DIR}/nistkat/rng.c" \
            "${REF_DIR}/nistkat/PQCgenKAT_sign.c" "${LIBS[@]}" -o "${dir}/gen_kat"
        (cd "${dir}" && ./gen_kat > /dev/null)
        echo "uov-${param}-${variant}: $(shasum -a 256 "${dir}"/PQCsignKAT_*.rsp | cut -d' ' -f1)" \
            >> "${BUILD_DIR}/rsp_sha256.txt"
    done
    reduce_args+=("uov-${param}=${BUILD_DIR}/${param}")
done

{
    cat <<HDR
# UOV Round-3 known-answer vectors produced by running the submission's
# reference implementation as an oracle.
#   package:    https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip
#               SHA-256 ${PACKAGE_SHA256}
#   harness:    the package's nistkat/PQCgenKAT_sign.c (NIST's KAT generator)
#   regenerate: scripts/gen_uov_ref_vectors.sh
# The reference was used solely as an oracle to obtain these outputs; no code
# from it was transcribed into this crate.
#
# SHA-256 of each full PQCsignKAT_*.rsp the harness wrote:
HDR
    sed 's/^/#   /' "${BUILD_DIR}/rsp_sha256.txt"
    cat <<HDR
#
# Per parameter set (set = ...), the first ${COUNTS} counts. seed is the 48-byte KAT DRBG
# seed from which key generation and signing draw their randomness; csk is the
# compact secret key (seed_sk); cpk, epk and esk are given by SHA-256 digest;
# sig is the signature s || salt of msg. The classic, pkc and pkc+skc builds
# agree on every field (checked by reduce_kat.py).

HDR
    python3 -I "${ROOT_DIR}/scripts/uov_ref_vectors/reduce_kat.py" "${COUNTS}" "${reduce_args[@]}"
} > "${OUT}"

echo "wrote ${OUT}"
