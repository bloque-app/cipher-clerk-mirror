#[cfg(not(feature = "pvm-precompile"))]
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use curve25519_dalek::traits::IsIdentity;

use crate::crypto::hash::blake2b_512;

/// An authorization key. Used to verify that a transfer was approved
/// by the holder of the matching secret. 32 bytes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(transparent)]
pub struct AuthKey(pub [u8; 32]);

impl AuthKey {
    /// Whether this is the encoding of the identity point: the all-zero
    /// bytes, the only encoding that decompresses to it. The identity
    /// verifies every signature (`s·G = R + e·0`), so it never
    /// authorizes anything.
    pub fn is_identity(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

/// A public key owns accounts by its bytes when used standalone.
impl From<AuthKey> for crate::ids::Owner {
    fn from(key: AuthKey) -> Self {
        key.0
    }
}

/// A 64-byte Schnorr signature. The kernel checks none; the
/// `signatures` helper turns verified ones into an authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl Signature {
    pub const ZERO: Self = Self {
        r: [0u8; 32],
        s: [0u8; 32],
    };
}

pub const SCHNORR_DOMAIN: &[u8] = b"cipher-clerk/schnorr/v1";

/// Verify a signature against an auth key and message. Returns `true`
/// iff the signature is valid. The identity key is refused: any
/// `(R = s·G, s)` would verify under it.
pub fn verify_signature(auth_key: &AuthKey, msg: &[u8], sig: &Signature) -> bool {
    let p = match CompressedRistretto::from_slice(&auth_key.0)
        .ok()
        .and_then(|c| c.decompress())
    {
        Some(p) if !p.is_identity() => p,
        _ => return false,
    };
    let big_r = match CompressedRistretto::from_slice(&sig.r)
        .ok()
        .and_then(|c| c.decompress())
    {
        Some(p) => p,
        None => return false,
    };
    let s = match DalekScalar::from_canonical_bytes(sig.s).into_option() {
        Some(s) => s,
        None => return false,
    };
    let e_wide = blake2b_512(SCHNORR_DOMAIN, &[&sig.r, &auth_key.0, msg]);
    #[cfg(feature = "pvm-precompile")]
    let e = zkpvm_precompiles::Scalar::from_canonical_bytes_unchecked(
        zkpvm_precompiles::scalar_from_bytes_mod_order_wide(&e_wide),
    )
    .0;
    #[cfg(not(feature = "pvm-precompile"))]
    let e = DalekScalar::from_bytes_mod_order_wide(&e_wide);

    #[cfg(feature = "pvm-precompile")]
    let (lhs, rhs) = {
        use zkpvm_precompiles::{
            RISTRETTO_BASEPOINT_TABLE as G, RistrettoPoint as ZRP, Scalar as ZScalar,
        };
        let sz: ZScalar = s.into();
        let ez: ZScalar = e.into();
        let pz = ZRP::from_dalek(p);
        let lhs = (&sz * &G).into_dalek();
        let rhs = big_r + (&ez * &pz).into_dalek();
        (lhs, rhs)
    };
    #[cfg(not(feature = "pvm-precompile"))]
    let (lhs, rhs) = {
        let lhs = &s * RISTRETTO_BASEPOINT_TABLE;
        let rhs = big_r + e * p;
        (lhs, rhs)
    };
    lhs == rhs
}

/// Domain-separation tag for hedged Schnorr nonce derivation.
#[cfg(feature = "signing")]
const SCHNORR_NONCE_DOMAIN: &[u8] = b"cipher-clerk/schnorr-nonce/v1";

/// Sign a message with a secret key. Off-VM helper, gated behind the
/// `signing` feature; production transfers are signed off-chain by
/// whichever wallet/keymanager owns the secret.
///
/// The nonce is hedged: `k = H(secret, entropy, msg)` with 32 bytes of
/// `rng` output as `entropy`. A repeated or predictable `rng` then
/// degrades to deterministic nonces, which never repeat across
/// messages, instead of leaking the secret key.
#[cfg(feature = "signing")]
pub fn sign<R: rand_core::RngCore + rand_core::CryptoRng>(
    sk: &SecretKey,
    msg: &[u8],
    rng: &mut R,
) -> Signature {
    use zeroize::Zeroize;

    let sk = &sk.0;
    let mut entropy = [0u8; 32];
    rng.fill_bytes(&mut entropy);
    let mut sk_bytes = sk.to_bytes();
    let mut nonce_bytes = blake2b_512(SCHNORR_NONCE_DOMAIN, &[&sk_bytes, &entropy, msg]);
    sk_bytes.zeroize();
    entropy.zeroize();
    #[cfg(feature = "pvm-precompile")]
    let mut k = zkpvm_precompiles::Scalar::from_canonical_bytes_unchecked(
        zkpvm_precompiles::scalar_from_bytes_mod_order_wide(&nonce_bytes),
    )
    .0;
    #[cfg(not(feature = "pvm-precompile"))]
    let mut k = DalekScalar::from_bytes_mod_order_wide(&nonce_bytes);
    nonce_bytes.zeroize();
    #[cfg(feature = "pvm-precompile")]
    let (big_r, pk) = {
        use zkpvm_precompiles::{RISTRETTO_BASEPOINT_TABLE as G, Scalar as ZScalar};
        let kz: ZScalar = k.into();
        let skz: ZScalar = (*sk).into();
        ((&kz * &G).compress(), (&skz * &G).compress())
    };
    #[cfg(not(feature = "pvm-precompile"))]
    let (big_r, pk) = (
        (&k * RISTRETTO_BASEPOINT_TABLE).compress(),
        (sk * RISTRETTO_BASEPOINT_TABLE).compress(),
    );
    let e_wide = blake2b_512(SCHNORR_DOMAIN, &[big_r.as_bytes(), pk.as_bytes(), msg]);
    #[cfg(feature = "pvm-precompile")]
    let e = zkpvm_precompiles::Scalar::from_canonical_bytes_unchecked(
        zkpvm_precompiles::scalar_from_bytes_mod_order_wide(&e_wide),
    )
    .0;
    #[cfg(not(feature = "pvm-precompile"))]
    let e = DalekScalar::from_bytes_mod_order_wide(&e_wide);
    // `s = k + e * sk` routes through the shim's typed Scalar
    // arithmetic on PVM (each op is one ECALL); off PVM, through
    // dalek's operators directly.
    #[cfg(feature = "pvm-precompile")]
    let s = {
        use zkpvm_precompiles::Scalar as ZScalar;
        let s_typed = ZScalar(k) + ZScalar(e) * ZScalar(*sk);
        s_typed.0
    };
    #[cfg(not(feature = "pvm-precompile"))]
    let s = k + e * sk;
    k.zeroize();
    Signature {
        r: big_r.to_bytes(),
        s: s.to_bytes(),
    }
}

/// A secret signing key. Constructable in `signing` mode via
/// `SecretKey::generate` or `SecretKey::from_bytes`.
///
/// The library does not store secret keys on-chain — they live in the
/// caller's wallet/keystore. `SecretKey` is the in-memory handle used
/// by helpers like `Transfer::signed_by`.
///
/// `SecretKey` is deliberately *not* `Copy` (so passing it around takes
/// explicit `clone()` calls) and zeros its memory on drop. The
/// matching public key derives from `public_key()` and can be cloned
/// freely.
#[cfg(feature = "signing")]
#[derive(Clone)]
pub struct SecretKey(DalekScalar);

#[cfg(feature = "signing")]
impl Drop for SecretKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[cfg(feature = "signing")]
impl zeroize::ZeroizeOnDrop for SecretKey {}

#[cfg(feature = "signing")]
impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Don't print the secret. Useful for derive(Debug) in test
        // structs that hold a SecretKey.
        f.write_str("SecretKey(<redacted>)")
    }
}

#[cfg(feature = "signing")]
impl SecretKey {
    /// Draw a fresh secret key from a CSPRNG.
    pub fn generate<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Self {
        let mut buf = [0u8; 64];
        rng.fill_bytes(&mut buf);
        #[cfg(feature = "pvm-precompile")]
        return Self(
            zkpvm_precompiles::Scalar::from_canonical_bytes_unchecked(
                zkpvm_precompiles::scalar_from_bytes_mod_order_wide(&buf),
            )
            .0,
        );
        #[cfg(not(feature = "pvm-precompile"))]
        Self(DalekScalar::from_bytes_mod_order_wide(&buf))
    }

    /// Build from canonical 32 bytes; returns `None` if non-canonical
    /// or zero (whose public key is the identity).
    pub fn from_bytes(b: [u8; 32]) -> Option<Self> {
        DalekScalar::from_canonical_bytes(b)
            .into_option()
            .filter(|s| *s != DalekScalar::ZERO)
            .map(Self)
    }

    /// Canonical 32-byte serialization. Used by wallets / keystores to
    /// persist or transport the secret. Drop on the returned array
    /// won't zeroize, so the caller is responsible for handling it
    /// carefully (encrypt at rest, zeroize after use).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The matching public key.
    pub fn public_key(&self) -> AuthKey {
        #[cfg(feature = "pvm-precompile")]
        let p = {
            use zkpvm_precompiles::{RISTRETTO_BASEPOINT_TABLE as G, Scalar as ZScalar};
            let sz: ZScalar = self.0.into();
            (&sz * &G).compress()
        };
        #[cfg(not(feature = "pvm-precompile"))]
        let p = (&self.0 * RISTRETTO_BASEPOINT_TABLE).compress();
        AuthKey(p.to_bytes())
    }

    /// Build a `Keypair` from this secret. Convenience over `Keypair {
    /// secret: self, public: self.public_key() }`.
    pub fn into_keypair(self) -> Keypair {
        let public = self.public_key();
        Keypair {
            secret: self,
            public,
        }
    }

    /// Sign `msg` with a fresh nonce drawn from `rng`.
    pub fn sign<R: rand_core::RngCore + rand_core::CryptoRng>(
        &self,
        msg: &[u8],
        rng: &mut R,
    ) -> Signature {
        sign(self, msg, rng)
    }
}

/// Convenience: a (secret, public) keypair. Most users start here.
/// Not `Copy` (its `SecretKey` field isn't); use `kp.secret.clone()`
/// or pass `&kp.secret` if you need to share without consuming.
#[cfg(feature = "signing")]
#[derive(Clone)]
pub struct Keypair {
    pub secret: SecretKey,
    pub public: AuthKey,
}

#[cfg(feature = "signing")]
impl Keypair {
    /// A keypair drawn from `rng`.
    pub fn generate<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Self {
        let secret = SecretKey::generate(rng);
        let public = secret.public_key();
        Self { secret, public }
    }

    /// A keypair from the operating system's source: the host-side
    /// convenience over [`Self::generate`].
    #[cfg(feature = "helpers")]
    pub fn from_os_rng() -> Self {
        Self::generate(&mut rand_core::OsRng)
    }
}
