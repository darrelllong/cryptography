//! Shared key material and validation for Edwards DH, ElGamal and EdDSA.
//! Algorithm-specific PEM labels, XML names and public key types stay with
//! their schemes; all three use the same explicit curve and scalar checks.

use super::ec_edwards::{EdwardsMulTable, EdwardsPoint, TwistedEdwardsCurve};
use rump::BigUint;

pub(super) type PublicParts = (TwistedEdwardsCurve, EdwardsPoint, EdwardsMulTable);
pub(super) type PrivateParts = (TwistedEdwardsCurve, BigUint, EdwardsPoint);

fn domain_fields(curve: &TwistedEdwardsCurve) -> Vec<BigUint> {
    vec![
        curve.p.clone(),
        curve.a.clone(),
        curve.d.clone(),
        curve.n.clone(),
        curve.gx.clone(),
        curve.gy.clone(),
    ]
}

pub(super) fn public_fields(curve: &TwistedEdwardsCurve, point: &EdwardsPoint) -> Vec<BigUint> {
    let mut fields = domain_fields(curve);
    fields.extend([point.x.clone(), point.y.clone()]);
    fields
}

pub(super) fn private_fields(curve: &TwistedEdwardsCurve, scalar: &BigUint) -> Vec<BigUint> {
    let mut fields = domain_fields(curve);
    fields.push(scalar.clone());
    fields
}

fn read_domain(fields: &mut std::vec::IntoIter<BigUint>) -> Option<TwistedEdwardsCurve> {
    TwistedEdwardsCurve::from_explicit(
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    )
}

fn checked_public(curve: TwistedEdwardsCurve, point: EdwardsPoint) -> Option<PublicParts> {
    if !curve.is_valid_public_point(&point) {
        return None;
    }
    let table = curve.precompute_mul_table(&point);
    Some((curve, point, table))
}

pub(super) fn public_from_wire(curve: TwistedEdwardsCurve, bytes: &[u8]) -> Option<PublicParts> {
    let point = curve.decode_point(bytes)?;
    checked_public(curve, point)
}

pub(super) fn public_from_fields(fields: Vec<BigUint>) -> Option<PublicParts> {
    if fields.len() != 8 {
        return None;
    }
    let mut fields = fields.into_iter();
    let curve = read_domain(&mut fields)?;
    let point = EdwardsPoint::new(fields.next()?, fields.next()?);
    checked_public(curve, point)
}

pub(super) fn private_from_fields(fields: Vec<BigUint>) -> Option<PrivateParts> {
    if fields.len() != 7 {
        return None;
    }
    let mut fields = fields.into_iter();
    let curve = read_domain(&mut fields)?;
    let scalar = fields.next()?;
    if scalar.is_zero() || scalar >= curve.n {
        return None;
    }
    let point = curve.scalar_mul_base(&scalar);
    Some((curve, scalar, point))
}
