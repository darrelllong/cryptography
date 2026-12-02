//! Throughput benchmarks for all cipher families.
//!
//! Each benchmark encrypts 1 MiB of data in ECB mode. The buffer is prepared by
//! `iter_batched` (setup not timed) so random data generation and allocation
//! never appear in the measurements.
//!
//! Run:
//!   cargo bench --manifest-path benchmarks/Cargo.toml --bench cipher_bench
//!
//! HTML reports land in target/criterion/.

use criterion::measurement::WallTime;
use criterion::{
    criterion_group, criterion_main, BatchSize, BenchmarkGroup, Criterion, Throughput,
};
use cryptography::{
    Aes128, Aes128Ct, Aes192, Aes192Ct, Aes256, Aes256Ct, BlockCipher, Camellia128, Camellia128Ct,
    Camellia192, Camellia192Ct, Camellia256, Camellia256Ct, Cast128, Cast128Ct, ChaCha20, Des,
    DesCt, Grasshopper, GrasshopperCt, Magma, MagmaCt, Present128, Present128Ct, Present80,
    Present80Ct, Rabbit, Salsa20, Seed, SeedCt, Serpent128, Serpent192, Serpent256, Simon128_128,
    Simon128_192, Simon128_256, Simon32_64, Simon48_72, Simon48_96, Simon64_128, Simon64_96,
    Simon96_144, Simon96_96, Sm4, Sm4Ct, Snow3g, Snow3gCt, Speck128_128, Speck128_192,
    Speck128_256, Speck32_64, Speck48_72, Speck48_96, Speck64_128, Speck64_96, Speck96_144,
    Speck96_96, TripleDes, Twofish128, Twofish128Ct, Twofish192, Twofish192Ct, Twofish256,
    Twofish256Ct, XChaCha20, Zuc128, Zuc128Ct,
};
use std::hint::black_box;
use std::time::Duration;

/// The workload of every benchmark: one mebibyte.
const MIB: usize = 1 << 20;

/// The linear congruential generator MMIX uses, modulo 2^64: Knuth, TAOCP
/// Vol. 2, 3rd ed., §3.3.4, Table 1, line 26 gives the multiplier.
const LCG_MULTIPLIER: u64 = 6364136223846793005;
const LCG_INCREMENT: u64 = 1442695040888963407;
/// An arbitrary fixed starting state: 2^64 / π, rounded to an odd integer.
const LCG_SEED: u64 = 0x517cc1b727220a95;
/// Bit k of an LCG modulo a power of two repeats every 2^(k+1) steps, so
/// each output byte is taken above the low half: bits 33 to 40 of the state.
const LCG_OUTPUT_SHIFT: u32 = 33;

/// Deterministic pseudo-random fill, outside every timed region.
fn fill(buf: &mut [u8]) {
    let mut s = LCG_SEED;
    for b in buf.iter_mut() {
        s = s.wrapping_mul(LCG_MULTIPLIER).wrapping_add(LCG_INCREMENT);
        *b = (s >> LCG_OUTPUT_SHIFT) as u8;
    }
}

// ── Generic benchmark helpers ─────────────────────────────────────────────
//
// `iter_batched` keeps setup (buffer allocation + fill) outside the timed
// region. `BatchSize::LargeInput` tells Criterion to prepare one input per
// iteration, which is correct for a 1 MiB buffer.

/// ECB encryption of the whole blocks of one mebibyte of pseudo-random data.
fn bench_one<C: BlockCipher>(g: &mut BenchmarkGroup<'_, WallTime>, name: &str, cipher: C) {
    let blk = C::BLOCK_LEN;
    let n = (MIB / blk) * blk;
    g.throughput(Throughput::Bytes(n as u64));
    g.bench_function(name, |b| {
        b.iter_batched(
            || {
                let mut buf = vec![0u8; n];
                fill(&mut buf);
                buf
            },
            |mut buf| {
                buf.chunks_exact_mut(blk).for_each(|ch| cipher.encrypt(ch));
                black_box(buf)
            },
            BatchSize::LargeInput,
        );
    });
}

/// One mebibyte of keystream over a zeroed buffer. `apply` builds the cipher
/// and runs it, so key and IV setup are inside the timed region.
fn bench_keystream(
    g: &mut BenchmarkGroup<'_, WallTime>,
    name: &str,
    mut apply: impl FnMut(&mut [u8]),
) {
    g.throughput(Throughput::Bytes(MIB as u64));
    g.bench_function(name, |b| {
        b.iter_batched(
            || vec![0u8; MIB],
            |mut buf| {
                apply(&mut buf);
                black_box(buf)
            },
            BatchSize::LargeInput,
        );
    });
}

// ── Simon ─────────────────────────────────────────────────────────────────

fn bench_simon(c: &mut Criterion) {
    let mut g = c.benchmark_group("Simon");

    bench_one(&mut g, "Simon32/64", Simon32_64::new(&[0u8; 8]));
    bench_one(&mut g, "Simon48/72", Simon48_72::new(&[0u8; 9]));
    bench_one(&mut g, "Simon48/96", Simon48_96::new(&[0u8; 12]));
    bench_one(&mut g, "Simon64/96", Simon64_96::new(&[0u8; 12]));
    bench_one(&mut g, "Simon64/128", Simon64_128::new(&[0u8; 16]));
    bench_one(&mut g, "Simon96/96", Simon96_96::new(&[0u8; 12]));
    bench_one(&mut g, "Simon96/144", Simon96_144::new(&[0u8; 18]));
    bench_one(&mut g, "Simon128/128", Simon128_128::new(&[0u8; 16]));
    bench_one(&mut g, "Simon128/192", Simon128_192::new(&[0u8; 24]));
    bench_one(&mut g, "Simon128/256", Simon128_256::new(&[0u8; 32]));

    g.finish();
}

// ── Speck ─────────────────────────────────────────────────────────────────

fn bench_speck(c: &mut Criterion) {
    let mut g = c.benchmark_group("Speck");

    bench_one(&mut g, "Speck32/64", Speck32_64::new(&[0u8; 8]));
    bench_one(&mut g, "Speck48/72", Speck48_72::new(&[0u8; 9]));
    bench_one(&mut g, "Speck48/96", Speck48_96::new(&[0u8; 12]));
    bench_one(&mut g, "Speck64/96", Speck64_96::new(&[0u8; 12]));
    bench_one(&mut g, "Speck64/128", Speck64_128::new(&[0u8; 16]));
    bench_one(&mut g, "Speck96/96", Speck96_96::new(&[0u8; 12]));
    bench_one(&mut g, "Speck96/144", Speck96_144::new(&[0u8; 18]));
    bench_one(&mut g, "Speck128/128", Speck128_128::new(&[0u8; 16]));
    bench_one(&mut g, "Speck128/192", Speck128_192::new(&[0u8; 24]));
    bench_one(&mut g, "Speck128/256", Speck128_256::new(&[0u8; 32]));

    g.finish();
}

// ── AES ───────────────────────────────────────────────────────────────────

fn bench_aes(c: &mut Criterion) {
    let mut g = c.benchmark_group("AES");

    bench_one(&mut g, "AES-128", Aes128::new(&[0u8; 16]));
    bench_one(&mut g, "AES-128-ct", Aes128Ct::new(&[0u8; 16]));
    bench_one(&mut g, "AES-192", Aes192::new(&[0u8; 24]));
    bench_one(&mut g, "AES-192-ct", Aes192Ct::new(&[0u8; 24]));
    bench_one(&mut g, "AES-256", Aes256::new(&[0u8; 32]));
    bench_one(&mut g, "AES-256-ct", Aes256Ct::new(&[0u8; 32]));

    g.finish();
}

// ── DES / Triple-DES ──────────────────────────────────────────────────────

fn bench_des(c: &mut Criterion) {
    let mut g = c.benchmark_group("DES");
    let des_key = [0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1];
    let tdes_2key = [
        0x01, 0x33, 0x45, 0x77, 0x99, 0xBB, 0xCD, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77,
    ];
    let tdes_3key = [
        0x01, 0x33, 0x45, 0x77, 0x99, 0xBB, 0xCD, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ];

    bench_one(
        &mut g,
        "DES",
        Des::new(&des_key).expect("non-weak DES benchmark key"),
    );
    bench_one(
        &mut g,
        "DES-ct",
        DesCt::new(&des_key).expect("non-weak DES benchmark key"),
    );
    bench_one(
        &mut g,
        "3DES-2key",
        TripleDes::new_2key(&tdes_2key).expect("non-weak TDES benchmark key"),
    );
    bench_one(
        &mut g,
        "3DES-3key",
        TripleDes::new_3key(&tdes_3key).expect("non-weak TDES benchmark key"),
    );

    g.finish();
}

// ── PRESENT ───────────────────────────────────────────────────────────────

fn bench_present(c: &mut Criterion) {
    let mut g = c.benchmark_group("PRESENT");

    bench_one(&mut g, "PRESENT-80", Present80::new(&[0u8; 10]));
    bench_one(&mut g, "PRESENT-80-ct", Present80Ct::new(&[0u8; 10]));
    bench_one(&mut g, "PRESENT-128", Present128::new(&[0u8; 16]));
    bench_one(&mut g, "PRESENT-128-ct", Present128Ct::new(&[0u8; 16]));

    g.finish();
}

// ── Serpent ───────────────────────────────────────────────────────────────

fn bench_serpent(c: &mut Criterion) {
    let mut g = c.benchmark_group("Serpent");

    bench_one(&mut g, "Serpent-128", Serpent128::new(&[0u8; 16]));
    bench_one(&mut g, "Serpent-192", Serpent192::new(&[0u8; 24]));
    bench_one(&mut g, "Serpent-256", Serpent256::new(&[0u8; 32]));

    g.finish();
}

// ── Camellia ──────────────────────────────────────────────────────────────

fn bench_camellia(c: &mut Criterion) {
    let mut g = c.benchmark_group("Camellia");

    bench_one(&mut g, "Camellia-128", Camellia128::new(&[0u8; 16]));
    bench_one(&mut g, "Camellia-128-ct", Camellia128Ct::new(&[0u8; 16]));
    bench_one(&mut g, "Camellia-192", Camellia192::new(&[0u8; 24]));
    bench_one(&mut g, "Camellia-192-ct", Camellia192Ct::new(&[0u8; 24]));
    bench_one(&mut g, "Camellia-256", Camellia256::new(&[0u8; 32]));
    bench_one(&mut g, "Camellia-256-ct", Camellia256Ct::new(&[0u8; 32]));

    g.finish();
}

// ── CAST-128 / CAST5 ──────────────────────────────────────────────────────

fn bench_cast128(c: &mut Criterion) {
    let mut g = c.benchmark_group("CAST-128");

    bench_one(&mut g, "CAST-128", Cast128::new(&[0u8; 16]));
    bench_one(&mut g, "CAST-128-ct", Cast128Ct::new(&[0u8; 16]));

    g.finish();
}

// ── Twofish ───────────────────────────────────────────────────────────────

fn bench_twofish(c: &mut Criterion) {
    let mut g = c.benchmark_group("Twofish");

    bench_one(&mut g, "Twofish-128", Twofish128::new(&[0u8; 16]));
    bench_one(&mut g, "Twofish-128-ct", Twofish128Ct::new(&[0u8; 16]));
    bench_one(&mut g, "Twofish-192", Twofish192::new(&[0u8; 24]));
    bench_one(&mut g, "Twofish-192-ct", Twofish192Ct::new(&[0u8; 24]));
    bench_one(&mut g, "Twofish-256", Twofish256::new(&[0u8; 32]));
    bench_one(&mut g, "Twofish-256-ct", Twofish256Ct::new(&[0u8; 32]));

    g.finish();
}

// ── Grasshopper (Kuznyechik) ──────────────────────────────────────────────

fn bench_grasshopper(c: &mut Criterion) {
    let mut g = c.benchmark_group("Grasshopper");

    bench_one(&mut g, "Grasshopper-256", Grasshopper::new(&[0u8; 32]));
    bench_one(&mut g, "Grasshopper-256-ct", GrasshopperCt::new(&[0u8; 32]));

    g.finish();
}

// ── Magma ─────────────────────────────────────────────────────────────────

fn bench_magma(c: &mut Criterion) {
    let mut g = c.benchmark_group("Magma");

    bench_one(&mut g, "Magma-256", Magma::new(&[0u8; 32]));
    bench_one(&mut g, "Magma-256-ct", MagmaCt::new(&[0u8; 32]));

    g.finish();
}

// ── SM4 ───────────────────────────────────────────────────────────────────

fn bench_sm4(c: &mut Criterion) {
    let mut g = c.benchmark_group("SM4");

    bench_one(&mut g, "SM4-128", Sm4::new(&[0u8; 16]));
    bench_one(&mut g, "SM4-128-ct", Sm4Ct::new(&[0u8; 16]));

    g.finish();
}

// ── SEED ──────────────────────────────────────────────────────────────────

fn bench_seed(c: &mut Criterion) {
    let mut g = c.benchmark_group("SEED");

    bench_one(&mut g, "SEED-128", Seed::new(&[0u8; 16]));
    bench_one(&mut g, "SEED-128-ct", SeedCt::new(&[0u8; 16]));

    g.finish();
}

// ── Stream ciphers ───────────────────────────────────────────────────────

fn bench_chacha20(c: &mut Criterion) {
    let mut g = c.benchmark_group("ChaCha20");
    bench_keystream(&mut g, "ChaCha20", |buf| {
        ChaCha20::new(&[0u8; 32], &[0u8; 12]).apply_keystream(buf)
    });
    bench_keystream(&mut g, "XChaCha20", |buf| {
        XChaCha20::new(&[0u8; 32], &[0u8; 24]).apply_keystream(buf)
    });
    g.finish();
}

fn bench_salsa20(c: &mut Criterion) {
    let mut g = c.benchmark_group("Salsa20");
    bench_keystream(&mut g, "Salsa20", |buf| {
        Salsa20::new(&[0u8; 32], &[0u8; 8]).apply_keystream(buf)
    });
    g.finish();
}

fn bench_rabbit(c: &mut Criterion) {
    let mut g = c.benchmark_group("Rabbit");
    bench_keystream(&mut g, "Rabbit", |buf| {
        Rabbit::new(&[0u8; 16], &[0u8; 8]).apply_keystream(buf)
    });
    g.finish();
}

fn bench_snow3g(c: &mut Criterion) {
    let mut g = c.benchmark_group("SNOW 3G");
    bench_keystream(&mut g, "SNOW-3G", |buf| {
        Snow3g::new(&[0u8; 16], &[0u8; 16]).fill(buf)
    });
    bench_keystream(&mut g, "SNOW-3G-ct", |buf| {
        Snow3gCt::new(&[0u8; 16], &[0u8; 16]).fill(buf)
    });
    g.finish();
}

fn bench_zuc(c: &mut Criterion) {
    let mut g = c.benchmark_group("ZUC");
    bench_keystream(&mut g, "ZUC-128", |buf| {
        Zuc128::new(&[0u8; 16], &[0u8; 16]).fill(buf)
    });
    bench_keystream(&mut g, "ZUC-128-ct", |buf| {
        Zuc128Ct::new(&[0u8; 16], &[0u8; 16]).fill(buf)
    });
    g.finish();
}

criterion_group!(
    name = benches;
    // 20 samples with a 1s warmup is ample for block cipher throughput.
    // Variance is typically < 0.5 %, so 100 samples just wastes wall-clock time.
    config = Criterion::default()
        .sample_size(20)
        .warm_up_time(Duration::from_secs(1));
    targets =
    bench_simon,
    bench_speck,
    bench_aes,
    bench_des,
    bench_present,
    bench_serpent,
    bench_camellia,
    bench_cast128,
    bench_twofish,
    bench_grasshopper,
    bench_magma,
    bench_sm4,
    bench_seed,
    bench_chacha20,
    bench_salsa20,
    bench_rabbit,
    bench_snow3g,
    bench_zuc
);
criterion_main!(benches);
