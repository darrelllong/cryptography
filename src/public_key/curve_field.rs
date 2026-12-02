//! Montgomery residue operations shared by prime-field curve formulas.
use rump::modular::{MontgomeryContext, MontgomeryResidue, MontgomeryScratch};
use rump::BigUint;

/// Montgomery arithmetic for one prime-field curve.
///
/// Bundles the [`MontgomeryContext`] for `p` with the curve coefficient `a`
/// encoded once and the zero residue. Both Jacobian and Edwards formulas
/// use these values throughout a scalar multiplication.
///
/// Every residue in a curve computation comes from this one context, so the
/// `ContextMismatch` the residue operations report is unreachable here; the
/// methods below unwrap it and keep the formulas readable.
#[derive(Clone, Debug)]
pub(crate) struct CurveField {
    /// Montgomery context for arithmetic mod `p`.
    ctx: MontgomeryContext,
    /// Curve coefficient `a`, encoded once into the Montgomery domain.
    a_mont: MontgomeryResidue,
    /// The zero residue of the field.
    zero: MontgomeryResidue,
}

impl CurveField {
    const SAME_CTX: &'static str = "curve residues share the curve's field context";

    pub(crate) fn new(ctx: MontgomeryContext, curve_a: &BigUint) -> Self {
        let a_mont = ctx.to_residue(curve_a);
        let zero = ctx.to_residue(&BigUint::zero());
        Self { ctx, a_mont, zero }
    }

    /// `a·b` in the Montgomery domain, reusing `scratch` across the ladder.
    #[inline]
    pub(crate) fn mul(
        &self,
        a: &MontgomeryResidue,
        b: &MontgomeryResidue,
        scratch: &mut MontgomeryScratch,
    ) -> MontgomeryResidue {
        self.ctx
            .mul_residue_with(a, b, scratch)
            .expect(Self::SAME_CTX)
    }

    /// `a²` in the Montgomery domain, reusing `scratch` across the ladder.
    #[inline]
    pub(crate) fn sqr(
        &self,
        a: &MontgomeryResidue,
        scratch: &mut MontgomeryScratch,
    ) -> MontgomeryResidue {
        self.ctx
            .square_residue_with(a, scratch)
            .expect(Self::SAME_CTX)
    }

    /// `a + b` in the Montgomery domain (the encoding is linear).
    #[inline]
    pub(crate) fn add(&self, a: &MontgomeryResidue, b: &MontgomeryResidue) -> MontgomeryResidue {
        self.ctx.add_residue(a, b).expect(Self::SAME_CTX)
    }

    /// `a − b` in the Montgomery domain.
    #[inline]
    pub(crate) fn sub(&self, a: &MontgomeryResidue, b: &MontgomeryResidue) -> MontgomeryResidue {
        self.ctx.sub_residue(a, b).expect(Self::SAME_CTX)
    }

    /// Whether `a` is the zero residue.
    #[inline]
    pub(crate) fn is_zero(&self, a: &MontgomeryResidue) -> bool {
        *a == self.zero
    }

    /// The zero residue of the field.
    #[inline]
    pub(crate) fn zero(&self) -> &MontgomeryResidue {
        &self.zero
    }

    /// The one residue of the field.
    #[inline]
    pub(crate) fn one(&self) -> MontgomeryResidue {
        self.ctx.one()
    }

    /// The curve coefficient `a` as a residue.
    #[inline]
    pub(crate) fn a_mont(&self) -> &MontgomeryResidue {
        &self.a_mont
    }

    /// Encode an ordinary value into the Montgomery domain.
    #[inline]
    pub(crate) fn to_residue(&self, value: &BigUint) -> MontgomeryResidue {
        self.ctx.to_residue(value)
    }

    /// The underlying context, for one-shot arithmetic on ordinary values.
    #[inline]
    pub(crate) fn ctx(&self) -> &MontgomeryContext {
        &self.ctx
    }

    /// Decode a residue back to an ordinary value in `[0, p)`.
    #[inline]
    pub(crate) fn decode(&self, a: &MontgomeryResidue) -> BigUint {
        self.ctx.from_residue(a).expect(Self::SAME_CTX)
    }

    /// `value⁻¹ mod p` for an ordinary value, by Fermat's little theorem:
    /// `value^(p − 2)`, valid because `p` is prime. Zero maps to zero.
    pub(crate) fn invert(&self, value: &BigUint) -> BigUint {
        let p_minus_2 = self.ctx.modulus().sub(&BigUint::from_u64(2));
        self.ctx.pow(value, &p_minus_2)
    }
}
