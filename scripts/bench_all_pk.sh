#!/usr/bin/env bash
# Run the publication-facing EC / Edwards public-key operations through
# pilot-bench and emit a Markdown table.
# Columns: operation, ms/op mean, CI width, runs-to-CI.
# The CI column is the full width of the confidence interval, as pilot-bench
# prints it after "Reading CI"; the interval is the mean plus or minus half of it.
# The CI column header reflects PILOT_CONFIDENCE_LEVEL (pilot-bench's
# default of 95% when unset).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCH="${PILOT_BENCH_CLI:-$HOME/pilot-bench/build/cli/bench}"
PK="${PILOT_PK_BIN:-$ROOT_DIR/target/release/pilot_pk}"
PILOT_PRESET="${PILOT_PRESET:-quick}"
PILOT_PK_ITERS_PERCENT="${PILOT_PK_ITERS_PERCENT:-25}"
PILOT_CONFIDENCE_LEVEL="${PILOT_CONFIDENCE_LEVEL:-}"
# A case whose confidence interval will not converge — public-key key
# generation searches for primes, so its timing has a long tail — would
# otherwise run until someone notices. Each case gets a session limit; a case
# that reaches it is reported with the estimate it had and a mark, not dropped
# and not left running.
PILOT_SESSION_LIMIT="${PILOT_SESSION_LIMIT:-600}"

export PILOT_PK_ITERS_PERCENT

# Displayed confidence percent: pilot-bench defaults to 95% unless the env
# var overrides it.
CI_PCT=95
if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
    CI_PCT=$(awk -v c="${PILOT_CONFIDENCE_LEVEL}" 'BEGIN { printf "%g", c * 100 }')
fi

measure() {
    local name=$1
    local out mean ci rounds
    local extra=()
    if [[ -n "${PILOT_CONFIDENCE_LEVEL}" ]]; then
        extra+=(--confidence-level "${PILOT_CONFIDENCE_LEVEL}")
    fi
    extra+=(--session-limit "${PILOT_SESSION_LIMIT}")
    local status=0
    out=$("$BENCH" run_program --preset "$PILOT_PRESET" "${extra[@]}" \
          --pi "${name},ms/op,0,0,1" \
          -- "$PK" "$name" 2>&1) || status=$?
    mean=$(echo  "$out" | awk '/Reading mean/{print $5}')
    ci=$(echo    "$out" | awk '/Reading CI/{print $5}')
    rounds=$(echo "$out" | awk '/^Rounds:/{print $2}')
    local mark=""
    if [[ "$status" -eq 13 ]]; then
        # Pilot's session-limit code: the numbers are what it had when time ran
        # out, so they are reported with a mark rather than as a converged CI.
        mark=" (limit)"
    elif [[ "$status" -ne 0 ]]; then
        echo "pilot-bench failed for $name with status $status:" >&2
        echo "$out" >&2
        exit 1
    fi
    if [[ -z "$mean" || -z "$ci" || -z "$rounds" ]]; then
        echo "pilot-bench output for $name carried no mean, CI or round count:" >&2
        echo "$out" >&2
        exit 1
    fi
    printf "| %-32s | %10s | %10s | %5s%s |\n" \
           "$name" "$mean" "$ci" "$rounds" "$mark"
}

sep() { echo "|----------------------------------|------------|------------|-------|"; }

hdr() {
    echo ""
    echo "### $1"
    echo ""
    echo "| Operation                        |   ms/op    | CI width (${CI_PCT}%)  | Runs  |"
    sep
}

hdr "ECDSA / ECDH (P-256)"
measure ecdsa_keygen
measure ecdsa_sign
measure ecdsa_verify
measure ecdh_keygen
measure ecdh_agree
measure ecdh_serialize

hdr "ECIES / EC ElGamal (P-256)"
measure ecies_keygen
measure ecies_encrypt
measure ecies_decrypt
measure ec_elgamal_keygen
measure ec_elgamal_encrypt
measure ec_elgamal_decrypt

hdr "Ed25519 / Edwards DH / Edwards ElGamal"
measure ed25519_keygen
measure ed25519_sign
measure ed25519_verify
measure edwards_dh_keygen
measure edwards_dh_agree
measure edwards_dh_serialize
measure edwards_elgamal_keygen
measure edwards_elgamal_encrypt
measure edwards_elgamal_decrypt

hdr "ML-KEM (Kyber)"
measure mlkem512_keygen
measure mlkem512_encaps
measure mlkem512_decaps
measure mlkem768_keygen
measure mlkem768_encaps
measure mlkem768_decaps
measure mlkem1024_keygen
measure mlkem1024_encaps
measure mlkem1024_decaps

hdr "ML-DSA (Dilithium)"
measure mldsa44_keygen
measure mldsa44_sign
measure mldsa44_verify
measure mldsa65_keygen
measure mldsa65_sign
measure mldsa65_verify
measure mldsa87_keygen
measure mldsa87_sign
measure mldsa87_verify

hdr "NTRU (NIST PQC round 3)"
measure ntruhps509_keygen
measure ntruhps509_encaps
measure ntruhps509_decaps
measure ntruhps677_keygen
measure ntruhps677_encaps
measure ntruhps677_decaps
measure ntruhps821_keygen
measure ntruhps821_encaps
measure ntruhps821_decaps
measure ntruhrss701_keygen
measure ntruhrss701_encaps
measure ntruhrss701_decaps

hdr "UOV (NIST additional signatures, round 3)"
measure uov_ip_classic_keygen
measure uov_ip_classic_sign
measure uov_ip_classic_verify
measure uov_ip_pkc_verify
measure uov_ip_pkcskc_keygen
measure uov_ip_pkcskc_sign
measure uov_is_classic_keygen
measure uov_is_classic_sign
measure uov_is_classic_verify
measure uov_is_pkc_verify
measure uov_is_pkcskc_keygen
measure uov_is_pkcskc_sign
measure uov_iii_classic_keygen
measure uov_iii_classic_sign
measure uov_iii_classic_verify
measure uov_iii_pkc_verify
measure uov_iii_pkcskc_keygen
measure uov_iii_pkcskc_sign
measure uov_v_classic_keygen
measure uov_v_classic_sign
measure uov_v_classic_verify
measure uov_v_pkc_verify
measure uov_v_pkcskc_keygen
measure uov_v_pkcskc_sign

echo ""
