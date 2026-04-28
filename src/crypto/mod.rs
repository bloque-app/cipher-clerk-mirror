//! Cryptographic primitives.
//!
//! Most users only need `Amount`, `Blinding`, `AuthKey`, `Signature`,
//! `verify_signature`, and (for off-chain helpers) `sign`. The
//! lower-level primitives (`pedersen_h`, `blake2b_512`,
//! `SCHNORR_DOMAIN`) are exposed for users building custom oracles
//! or interop helpers but rarely needed in application code.

pub mod commit;
pub mod hash;
pub mod scalar;
pub mod sig;

pub use commit::{pedersen_h, Amount};
pub use hash::{blake2b_256, blake2b_512};
pub use scalar::Blinding;
pub use sig::{verify_signature, AuthKey, Signature, SCHNORR_DOMAIN};

#[cfg(feature = "signing")]
pub use sig::{sign, Keypair, SecretKey};
