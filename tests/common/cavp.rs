//! Records of NIST CAVP response files, as the vector files under
//! `tests/vectors/` transcribe them: a record is its `key = value` lines, in
//! file order.

use cryptography::vt::BigUint;

/// The value of `key` in `record`. `context` names the record in the panic
/// raised when it has no such field.
pub(crate) fn field<'r>(record: &[(&'r str, &'r str)], key: &str, context: &str) -> &'r str {
    record
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
        .unwrap_or_else(|| panic!("{context}: no {key}"))
}

/// The field `key` of `record`, read as a hexadecimal integer.
pub(crate) fn integer(record: &[(&str, &str)], key: &str, context: &str) -> BigUint {
    BigUint::from_str_radix(field(record, key, context), 16)
        .unwrap_or_else(|| panic!("{context}: {key} is not hexadecimal"))
}
