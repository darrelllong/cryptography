//! NIST CAVP known answers for `HashDrbg` and `HmacDrbg`: SP 800-90A Rev. 1
//! `Hash_DRBG` and `HMAC_DRBG` with SHA-256.
//!
//! The vectors live in `vectors/hash_drbg_sha256.txt` and
//! `vectors/hmac_drbg_sha256.txt`, transcribed verbatim from the CAVP archive
//! `drbgtestvectors.zip` (CAVS 14.3): from each of `drbgvectors_no_reseed` and
//! `drbgvectors_pr_false`, the first `[SHA-256]` group for each
//! personalization-string length (0, 256) and additional-input length (0, 256):
//! eight groups of fifteen trials, 120 trials per mechanism.
//!
//! The call sequence is the one fixed by NIST's DRBG Validation System
//! document (DRBGVS, section 6.2):
//!
//! - reseed not tested (`drbgvectors_no_reseed`): instantiate, generate
//!   (output discarded), generate (output compared with `ReturnedBits`);
//! - prediction resistance false (`drbgvectors_pr_false`): instantiate,
//!   reseed, generate (discarded), generate (compared).
//!
//! Each field goes to the DRBG as the standard names it: `EntropyInput`,
//! `Nonce` and `PersonalizationString` to `instantiate`,
//! `EntropyInputReseed` and `AdditionalInputReseed` to `reseed`, and each
//! `AdditionalInput` to `generate` (an empty field is the standard's Null).

mod common;

use common::drbgvs::{self, Flow, Trial};
use cryptography::cprng::hash_drbg::HashDrbg;
use cryptography::cprng::hmac_drbg::HmacDrbg;
use cryptography::cprng::DrbgError;

/// The one mechanism under test, driven through the DRBGVS sequence.
trait Mechanism: Sized {
    fn instantiate(entropy: &[u8], nonce: &[u8], personalization: &[u8])
        -> Result<Self, DrbgError>;
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), DrbgError>;
    fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), DrbgError>;
}

impl Mechanism for HashDrbg {
    fn instantiate(
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self, DrbgError> {
        HashDrbg::instantiate(entropy, nonce, personalization)
    }
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), DrbgError> {
        HashDrbg::reseed(self, entropy, additional)
    }
    fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), DrbgError> {
        HashDrbg::generate(self, out, additional)
    }
}

impl Mechanism for HmacDrbg {
    fn instantiate(
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self, DrbgError> {
        HmacDrbg::instantiate(entropy, nonce, personalization)
    }
    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), DrbgError> {
        HmacDrbg::reseed(self, entropy, additional)
    }
    fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), DrbgError> {
        HmacDrbg::generate(self, out, additional)
    }
}

fn run_trial<M: Mechanism>(flow: Flow, trial: &Trial) -> Vec<u8> {
    let mut drbg = M::instantiate(
        trial.one("EntropyInput"),
        trial.one("Nonce"),
        trial.one("PersonalizationString"),
    )
    .expect("CAVP inputs meet the length minimums");
    match flow {
        Flow::NoReseed => assert!(trial.all("EntropyInputReseed").is_empty()),
        Flow::ReseedFirst => drbg
            .reseed(
                trial.one("EntropyInputReseed"),
                trial.one("AdditionalInputReseed"),
            )
            .expect("CAVP reseed input meets the length minimum"),
    }
    let additional = trial.all("AdditionalInput");
    assert_eq!(additional.len(), 2, "COUNT = {}", trial.count);
    let mut out = vec![0u8; trial.one("ReturnedBits").len()];
    drbg.generate(&mut out, additional[0])
        .expect("first request");
    drbg.generate(&mut out, additional[1])
        .expect("second request");
    out
}

fn run_all<M: Mechanism>(which: &str, text: &str, rsp: &str) {
    let groups = drbgvs::parse(text, rsp);
    let mut checked = 0;
    for flow in [Flow::NoReseed, Flow::ReseedFirst] {
        for personalization in [0, 256] {
            for additional in [0, 256] {
                let wanted = [
                    "[SHA-256]".to_owned(),
                    "[PredictionResistance = False]".to_owned(),
                    "[EntropyInputLen = 256]".to_owned(),
                    "[NonceLen = 128]".to_owned(),
                    format!("[PersonalizationStringLen = {personalization}]"),
                    format!("[AdditionalInputLen = {additional}]"),
                    "[ReturnedBitsLen = 1024]".to_owned(),
                ];
                let group = drbgvs::group(&groups, flow, &wanted);
                let failures = drbgvs::mismatches(group, |trial| run_trial::<M>(flow, trial));
                assert!(
                    failures.is_empty(),
                    "{which} {flow:?} pers {personalization} add {additional}:\n{}",
                    failures.join("\n")
                );
                checked += group.trials.len();
            }
        }
    }
    assert_eq!(checked, 120, "{which}");
}

#[test]
fn hash_drbg_sha256_cavp() {
    run_all::<HashDrbg>(
        "Hash_DRBG",
        include_str!("vectors/hash_drbg_sha256.txt"),
        "Hash_DRBG.rsp",
    );
}

#[test]
fn hmac_drbg_sha256_cavp() {
    run_all::<HmacDrbg>(
        "HMAC_DRBG",
        include_str!("vectors/hmac_drbg_sha256.txt"),
        "HMAC_DRBG.rsp",
    );
}
