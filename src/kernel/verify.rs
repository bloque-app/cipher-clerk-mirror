//! Crypto-side checks: signature verification and amount-reveal
//! consistency (a value-in-range check follows for free from the
//! oracle returning a `u64`).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar as DalekScalar;

use crate::crypto::commit::pedersen_h;
use crate::crypto::{verify_signature, Amount, AuthKey, Signature};
use crate::error::EventStatus;
use crate::state::{Oracle, Reveal};

/// Verify that the oracle's reveal is consistent with the public
/// `Amount`: `value · G + blinding · H` must reproduce the commitment
/// point. The reveal's `value` is a `u64`, so the bound `value < 2^64`
/// holds by Rust's type system — no separate range proof is needed.
pub fn verify_reveal(amount: &Amount, reveal: &Reveal) -> Result<u64, EventStatus> {
    let commit_point = amount.to_point().ok_or(EventStatus::InvalidAmount)?;
    let blinding = reveal
        .blinding
        .to_dalek()
        .ok_or(EventStatus::BlindingMismatch)?;
    let v_scalar = DalekScalar::from(reveal.value);
    let expected: RistrettoPoint = &v_scalar * RISTRETTO_BASEPOINT_TABLE + blinding * pedersen_h();
    if expected != commit_point {
        return Err(EventStatus::BlindingMismatch);
    }
    Ok(reveal.value)
}

/// Reveal `amount` via the oracle and verify the reveal. Returns the
/// plaintext value (private — must not appear on public output) for
/// use in downstream invariant checks.
pub fn reveal_and_check(amount: &Amount, o: &mut dyn Oracle) -> Result<u64, EventStatus> {
    let reveal = o.reveal_amount(amount);
    verify_reveal(amount, &reveal)
}

/// Verify a signature; thin wrapper that maps to `EventStatus`.
pub fn check_signature(auth_key: &AuthKey, msg: &[u8], sig: &Signature) -> Result<(), EventStatus> {
    if verify_signature(auth_key, msg, sig) {
        Ok(())
    } else {
        Err(EventStatus::InvalidSignature)
    }
}
