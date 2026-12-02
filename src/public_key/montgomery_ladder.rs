//! RFC 7748 §5's ladder, shared by X25519 and X448. A macro keeps the
//! field operations statically resolved in each curve's own module,
//! including their specialized inversion chains and wiping operations.

macro_rules! define_ladder {
    ($name:ident, $len:expr, $top:expr, $field:path, $mul_a24:expr, $wipe:expr, $clamp:expr) => {
        /// Montgomery ladder with fixed scalar processing and wiped intermediates.
        fn $name(scalar: &[u8; $len], u: &[u8; $len]) -> [u8; $len] {
            use field::{
                fe_add, fe_cswap, fe_from_bytes, fe_invert, fe_mul, fe_sq, fe_sub, fe_to_bytes, Fe,
            };
            use $field as field;
            // The ladder's time must not follow the scalar, on processors
            // whose instruction timing is data-dependent by default as well.
            let _timing = $crate::ct::DataIndependentTiming::enable();
            let mut k = *scalar;
            ($clamp)(&mut k);

            let x1 = fe_from_bytes(u);
            let mut x2 = Fe::ONE;
            let mut z2 = Fe::ZERO;
            let mut x3 = x1;
            let mut z3 = Fe::ONE;
            let mut swap: u64 = 0;
            // One ladder step's intermediates. They live outside the loop so the
            // final step's values, which determine the result, can be wiped below.
            let mut a = Fe::ZERO;
            let mut aa = Fe::ZERO;
            let mut b = Fe::ZERO;
            let mut bb = Fe::ZERO;
            let mut e = Fe::ZERO;
            let mut c = Fe::ZERO;
            let mut d = Fe::ZERO;
            let mut da = Fe::ZERO;
            let mut cb = Fe::ZERO;
            let mut da_plus_cb = Fe::ZERO;
            let mut da_minus_cb = Fe::ZERO;
            let mut da_minus_cb_sq = Fe::ZERO;
            let mut a24_e = Fe::ZERO;
            let mut aa_plus_a24e = Fe::ZERO;

            // The caller fixes the top bit and the scalar clamp for its curve.
            for t in (0..=$top).rev() {
                let byte = t / 8;
                let bit = t % 8;
                let k_t = ((k[byte] >> bit) & 1) as u64;
                swap ^= k_t;
                fe_cswap(&mut x2, &mut x3, swap);
                fe_cswap(&mut z2, &mut z3, swap);
                swap = k_t;

                a = fe_add(&x2, &z2);
                aa = fe_sq(&a);
                b = fe_sub(&x2, &z2);
                bb = fe_sq(&b);
                e = fe_sub(&aa, &bb);
                c = fe_add(&x3, &z3);
                d = fe_sub(&x3, &z3);
                da = fe_mul(&d, &a);
                cb = fe_mul(&c, &b);
                da_plus_cb = fe_add(&da, &cb);
                da_minus_cb = fe_sub(&da, &cb);
                x3 = fe_sq(&da_plus_cb);
                da_minus_cb_sq = fe_sq(&da_minus_cb);
                z3 = fe_mul(&x1, &da_minus_cb_sq);
                x2 = fe_mul(&aa, &bb);
                a24_e = ($mul_a24)(&e);
                aa_plus_a24e = fe_add(&aa, &a24_e);
                z2 = fe_mul(&e, &aa_plus_a24e);
            }
            fe_cswap(&mut x2, &mut x3, swap);
            fe_cswap(&mut z2, &mut z3, swap);

            let mut z2_inv = fe_invert(&z2);
            let mut result = fe_mul(&x2, &z2_inv);

            $crate::ct::zeroize_slice(&mut k[..]);
            let out = fe_to_bytes(&result);
            // The final ladder state is `scalar·u` in projective form, and the last
            // step's intermediates determine it: wipe them with the clamped scalar.
            // (`swap` needs no wipe: it ends as the scalar's bit 0, which clamping
            // clears.)
            for fe in [
                &mut x2,
                &mut z2,
                &mut x3,
                &mut z3,
                &mut z2_inv,
                &mut result,
                &mut a,
                &mut aa,
                &mut b,
                &mut bb,
                &mut e,
                &mut c,
                &mut d,
                &mut da,
                &mut cb,
                &mut da_plus_cb,
                &mut da_minus_cb,
                &mut da_minus_cb_sq,
                &mut a24_e,
                &mut aa_plus_a24e,
            ] {
                ($wipe)(fe);
            }
            out
        }
    };
}
pub(super) use define_ladder;
