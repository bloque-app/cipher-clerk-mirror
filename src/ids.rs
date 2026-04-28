use rkyv::{Archive, Deserialize, Serialize};

macro_rules! id_newtype {
    ($name:ident, $size:expr) => {
        #[derive(
            Archive, Serialize, Deserialize,
            Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
        )]
        #[rkyv(derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord))]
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
        }

        impl From<[u8; $size]> for $name {
            fn from(b: [u8; $size]) -> Self { Self(b) }
        }
    };
}

id_newtype!(AccountId, 16);
id_newtype!(TransferId, 16);
id_newtype!(JournalId, 16);
id_newtype!(EntryId, 16);
id_newtype!(TxTemplateId, 16);
id_newtype!(ExternalId, 32);
