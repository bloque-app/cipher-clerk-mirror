//! Cryptographic primitives: Ristretto255 group, Pedersen commitments,
//! Schnorr signatures, blake2b hashing.
//!
//! The kernel only uses *verification* paths from this module. Signing and
//! commitment-generation helpers live behind the `signing` feature.

pub mod commit;
pub mod hash;
pub mod scalar;
pub mod sig;

pub use commit::{pedersen_h, Commit, ARCHIVED_COMMIT_LEN};
pub use hash::{blake2b_256, blake2b_512, Hasher};
pub use scalar::Scalar;
pub use sig::{verify_schnorr, AuthKey, Signature, SCHNORR_DOMAIN};
#[cfg(feature = "signing")]
pub use sig::sign_schnorr;
