//! Cryptographic primitives.
//!
//! The kernel uses none of this. `AuthKey`, `Signature`,
//! `verify_signature` and (for off-chain tooling) `sign` serve the
//! `signatures` helper; `Amount` and `Blinding` serve the private
//! tier's Pedersen commitments. The lower-level primitives
//! (`pedersen_h`, `blake2b_512`, `SCHNORR_DOMAIN`) are exposed for
//! interop tooling.

pub mod commit;
pub mod hash;
pub mod scalar;
pub mod sig;

pub use commit::{Amount, pedersen_h};
pub use hash::{blake2b_256, blake2b_512};
pub use scalar::Blinding;
pub use sig::{AuthKey, SCHNORR_DOMAIN, Signature, verify_signature};

#[cfg(feature = "signing")]
pub use sig::{Keypair, SecretKey, sign};
