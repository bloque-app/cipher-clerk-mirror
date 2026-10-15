//! Journal record: the scope accounts live and transact in.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record};
use crate::ids::{JournalId, Owner};

/// A journal: a scope inside which accounts transfer to each other.
/// Journals never transact with each other directly.
///
/// The host writes journals; the kernel only reads them. `registrar` is
/// who creates accounts in this journal: a role or grant under VOS, a
/// public key standalone. `code` is an application tag the kernel does
/// not interpret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
pub struct Journal {
    pub id: JournalId,
    pub registrar: Owner,
    pub code: u16,
    pub reserved: [u8; 32],
}

impl Journal {
    pub fn new(id: JournalId, registrar: impl Into<Owner>, code: u16) -> Self {
        Self {
            id,
            registrar: registrar.into(),
            code,
            reserved: [0; 32],
        }
    }
}

/// A row of the journals table, which the host writes.
impl Record for Journal {
    const VERSION: u8 = 1;
}

/// The version, then the fields in declaration order.
impl Codec for Journal {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.id.encode(out);
        self.registrar.encode(out);
        self.code.encode(out);
        self.reserved.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(Journal {
            id: Codec::decode(input)?,
            registrar: Codec::decode(input)?,
            code: Codec::decode(input)?,
            reserved: Codec::decode(input)?,
        })
    }
}
