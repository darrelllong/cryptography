//! Profile Ct ANF helper activity and estimated time share by cipher.
//!
//! Build with:
//!   cargo run --release --features ct_profile --bin profile_ct_anf

#[cfg(feature = "ct_profile")]
mod profile {
    use std::hint::black_box;
    use std::time::{Duration, Instant};

    use cryptography::{
        ct_profile_measure_helper_costs, ct_profile_reset, ct_profile_snapshot, BlockCipher,
        Camellia128Ct, CtAnfProfile, SeedCt, Sm4Ct, Snow3gCt, Zuc128Ct,
    };

    /// The workload of each cipher: one mebibyte.
    const MIB: usize = 1024 * 1024;
    /// Bytes per megabyte: the throughput column is MB/s and means 10^6 bytes.
    const MB: f64 = 1_000_000.0;
    /// Calls of each helper timed to estimate its cost per call. At the 2 to
    /// 15 ns a call that `fast/Apple-Silicon/results/` records, two million
    /// calls are 4 to 30 ms of timed work per helper.
    const HELPER_COST_ITERATIONS: u64 = 2_000_000;

    fn bench_block<C: BlockCipher>(cipher: C) -> Duration {
        let buf_len = MIB - (MIB % C::BLOCK_LEN);
        let mut buf = vec![0u8; buf_len];
        let t0 = Instant::now();
        for chunk in buf.chunks_exact_mut(C::BLOCK_LEN) {
            cipher.encrypt(black_box(chunk));
        }
        let elapsed = t0.elapsed();
        black_box(buf);
        elapsed
    }

    fn bench_stream<F: FnMut(&mut [u8])>(mut fill: F) -> Duration {
        let mut buf = vec![0u8; MIB];
        let t0 = Instant::now();
        fill(&mut buf);
        let elapsed = t0.elapsed();
        black_box(buf);
        elapsed
    }

    fn run_case(name: &str) -> (Duration, CtAnfProfile) {
        let k16 = [0x01u8; 16];
        let iv16 = [0u8; 16];

        ct_profile_reset();
        let elapsed = match name {
            "camellia128ct" => bench_block(Camellia128Ct::new(&k16)),
            "sm4ct" => bench_block(Sm4Ct::new(&k16)),
            "seedct" => bench_block(SeedCt::new(&k16)),
            "snow3gct" => bench_stream(|buf| Snow3gCt::new(&k16, &iv16).fill(buf)),
            "zuc128ct" => bench_stream(|buf| Zuc128Ct::new(&k16, &iv16).fill(buf)),
            _ => panic!("unknown case: {name}"),
        };
        let profile = ct_profile_snapshot();
        (elapsed, profile)
    }

    pub fn run() {
        let helper_cost = ct_profile_measure_helper_costs(HELPER_COST_ITERATIONS);

        println!("# Ct ANF Helper Profile (Apple-Silicon)");
        println!();
        println!(
            "- Helper cost estimate: `subset_mask8={:.2} ns`, `parity128={:.2} ns`, `eval_byte_sbox={:.2} ns`",
            helper_cost.subset_mask8_ns, helper_cost.parity128_ns, helper_cost.eval_byte_sbox_ns
        );
        println!("- Workload: encrypt/fill exactly 1 MiB per cipher");
        println!(
            "- Share numbers are capped at 100% because helper-only models can slightly overestimate elapsed time."
        );
        println!();
        println!("| Cipher | MB/s | subset_mask8 calls | parity128 calls | eval_byte_sbox calls | est eval share | est subset share | est parity share |");
        println!("|---|---:|---:|---:|---:|---:|---:|---:|");

        for name in ["camellia128ct", "sm4ct", "seedct", "snow3gct", "zuc128ct"] {
            let (elapsed, profile) = run_case(name);
            let elapsed_ns = elapsed.as_secs_f64() * 1e9;
            let mbs = MIB as f64 / elapsed.as_secs_f64() / MB;

            // A helper's estimated share of the run, in percent, capped at
            // the whole.
            let share = |calls: u64, cost_ns: f64| {
                (100.0 * (calls as f64 * cost_ns) / elapsed_ns).clamp(0.0, 100.0)
            };
            let eval_share = share(profile.eval_byte_sbox_calls, helper_cost.eval_byte_sbox_ns);
            let subset_share = share(profile.subset_mask8_calls, helper_cost.subset_mask8_ns);
            let parity_share = share(profile.parity128_calls, helper_cost.parity128_ns);

            println!(
                "| `{}` | {:.2} | {} | {} | {} | {:.1}% | {:.1}% | {:.1}% |",
                name,
                mbs,
                profile.subset_mask8_calls,
                profile.parity128_calls,
                profile.eval_byte_sbox_calls,
                eval_share,
                subset_share,
                parity_share
            );
        }
    }
}

#[cfg(feature = "ct_profile")]
fn main() {
    profile::run();
}

#[cfg(not(feature = "ct_profile"))]
fn main() {
    eprintln!("profile_ct_anf requires --features ct_profile");
    std::process::exit(1);
}
