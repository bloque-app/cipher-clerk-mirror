//! Crypto-side checks: Schnorr verification of transfer authorizations
//! and Pedersen-commitment opening (range) checks via witness data.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar as DalekScalar;

use crate::crypto::{pedersen_h, verify_schnorr, Commit, AuthKey, Signature};
use crate::error::EventStatus;
use crate::state::{AmountOpening, Oracle};

/// Verify that a witness-supplied opening `(bits, blinding)` is consistent
/// with the public commitment `c`:
///   1. each bit is 0 or 1
///   2. recombination `Σ bits[i] · 2^i` is a u64 (auto-true given bits = [u8; 64])
///   3. `value · G + blinding · H == c`
///
/// On success returns the recovered (point, value) for downstream use.
/// On failure returns the relevant `EventStatus`.
pub fn verify_amount_opening(c: &Commit, opening: &AmountOpening) -> Result<u64, EventStatus> {
    // (1) bit validity
    let mut value: u64 = 0;
    for (i, &b) in opening.bits.iter().enumerate() {
        if b > 1 {
            return Err(EventStatus::RangeCheckFailed);
        }
        value |= (b as u64) << i;
    }

    // (3) commitment consistency: value·G + blinding·H == c
    let commit_point = c.to_point().ok_or(EventStatus::InvalidCommitment)?;
    let blinding = opening
        .blinding
        .to_dalek()
        .ok_or(EventStatus::BlindingMismatch)?;
    let v_scalar = DalekScalar::from(value);
    let expected: RistrettoPoint = &v_scalar * RISTRETTO_BASEPOINT_TABLE + blinding * pedersen_h();
    if expected != commit_point {
        return Err(EventStatus::BlindingMismatch);
    }
    Ok(value)
}

/// Open `c` via the witness and verify the opening. Returns the plaintext
/// value (private — must not appear on public output) for use in
/// downstream invariant checks (e.g. zero-sum on the plaintext side, or
/// flag-based balance constraints).
pub fn open_and_check(c: &Commit, w: &mut dyn Oracle) -> Result<u64, EventStatus> {
    let opening = w.open_amount(c);
    verify_amount_opening(c, &opening)
}

/// Verify a Schnorr signature; thin wrapper that maps to `EventStatus`.
pub fn check_signature(pk: &AuthKey, msg: &[u8], sig: &Signature) -> Result<(), EventStatus> {
    if verify_schnorr(pk, msg, sig) {
        Ok(())
    } else {
        Err(EventStatus::InvalidSignature)
    }
}
