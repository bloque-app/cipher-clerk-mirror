/// Who owns an account or registers a journal's accounts: an identity
/// id under VOS, or a public key standalone. Never zero.
pub type Owner = [u8; 32];

/// A space's id: what a payment names as its source and destination,
/// and what a pseudo-account names as its peer.
pub type SpaceId = [u8; 32];

macro_rules! id_newtype {
    ($name:ident, $size:expr) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(
            feature = "transport",
            derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
            rkyv(derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord))
        )]
        #[repr(transparent)]
        pub struct $name(pub [u8; $size]);

        impl $name {
            pub const ZERO: Self = Self([0u8; $size]);

            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; $size]
            }

            pub fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }

            /// A random id drawn from `rng`, for host-side tooling. A VOS
            /// agent derives ids from its batch's seed instead, so every
            /// replica agrees.
            #[cfg(feature = "helpers")]
            pub fn random(rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng)) -> Self {
                let mut buf = [0u8; $size];
                rng.fill_bytes(&mut buf);
                Self(buf)
            }

            /// A random id from the operating system's source: the
            /// host-side convenience over [`Self::random`].
            #[cfg(feature = "helpers")]
            pub fn from_os_rng() -> Self {
                Self::random(&mut rand_core::OsRng)
            }
        }

        impl From<[u8; $size]> for $name {
            fn from(b: [u8; $size]) -> Self {
                Self(b)
            }
        }
    };
}

id_newtype!(AccountId, 16);
id_newtype!(TransferId, 16);
id_newtype!(JournalId, 16);
id_newtype!(TxTemplateId, 16);
id_newtype!(ExternalId, 32);
