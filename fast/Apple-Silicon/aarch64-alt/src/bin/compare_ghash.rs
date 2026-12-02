//! Compare Apple-Silicon GHASH alternative output against reference outputs.
//!
//! Usage:
//!   cargo run --release --bin compare_ghash --manifest-path fast/Apple-Silicon/aarch64-alt/Cargo.toml -- [vectors]

use std::hint::black_box;
use std::time::Instant;

use aarch64_alt::ghash_armv8::GhashArmv8;
use aarch64_alt::ghash_reference::{mul_ct, mul_vt};
use aarch64_alt::test_inputs::next_u128;

fn run_correctness(vectors: usize) -> Result<(), String> {
    if !GhashArmv8::is_supported() {
        return Err("ARM FEAT_AES/PMULL path is not available on this machine".to_string());
    }

    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..vectors {
        let x = next_u128(&mut seed);
        let y = next_u128(&mut seed);

        let hw = GhashArmv8::mul(x, y).map_err(|_| "failed to run ARM GHASH".to_string())?;
        let ct = mul_ct(x, y);
        let vt = mul_vt(x, y);
        if hw != ct || ct != vt {
            return Err(format!("mismatch at vector {i}"));
        }
    }
    Ok(())
}

fn run_microbench() -> Result<(), String> {
    if !GhashArmv8::is_supported() {
        return Err("ARM FEAT_AES/PMULL path is not available on this machine".to_string());
    }

    const ITERS: usize = 2_000_000;

    // Operands are generated before timing so all three loops measure the
    // multiply alone, on the same operand sequence.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let operands: Vec<(u128, u128)> = (0..ITERS)
        .map(|_| {
            let x = next_u128(&mut seed);
            let y = next_u128(&mut seed);
            (x, y)
        })
        .collect();

    let mut acc_hw = 0u128;
    let mut acc_ct = 0u128;
    let mut acc_vt = 0u128;

    let t0 = Instant::now();
    for &(x, y) in &operands {
        acc_hw ^= GhashArmv8::mul(x, y).map_err(|_| "ARM GHASH failed".to_string())?;
    }
    let hw_elapsed = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    for &(x, y) in &operands {
        acc_ct ^= mul_ct(x, y);
    }
    let ct_elapsed = t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    for &(x, y) in &operands {
        acc_vt ^= mul_vt(x, y);
    }
    let vt_elapsed = t2.elapsed().as_secs_f64();

    black_box((acc_hw, acc_ct, acc_vt));

    let hw_mops = ITERS as f64 / hw_elapsed / 1_000_000.0;
    let ct_mops = ITERS as f64 / ct_elapsed / 1_000_000.0;
    let vt_mops = ITERS as f64 / vt_elapsed / 1_000_000.0;

    println!(
        "microbench GHASH mul: arm_alt={:.2} Mops/s ct_ref={:.2} Mops/s vt_ref={:.2} Mops/s speedup_vs_ct={:.2}x speedup_vs_vt={:.2}x",
        hw_mops,
        ct_mops,
        vt_mops,
        if ct_mops == 0.0 { 0.0 } else { hw_mops / ct_mops },
        if vt_mops == 0.0 { 0.0 } else { hw_mops / vt_mops },
    );
    Ok(())
}

fn main() {
    aarch64_alt::compare::run(5000, run_correctness, run_microbench);
}
