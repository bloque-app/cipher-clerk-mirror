//! Journal record: the scope accounts live and transact in.

use alloc::vec::Vec;
use rkyv::{Archive, Deserialize, Serialize};

use crate::codec::Codec;
use crate::ids::{JournalId, Owner};

/// A journal: a scope inside which accounts transfer to each other.
/// Journals never transact with each other directly.
///
/// The host writes journals; the kernel only reads them. `registrar` is
/// who creates accounts in this journal: a role or grant under VOS, a
/// public key standalone. `code` is an application tag the kernel does
/// not interpret.
#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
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

impl Codec for Journal {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id.encode(out);
        self.registrar.encode(out);
        self.code.encode(out);
        self.reserved.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Journal {
            id: Codec::decode(input)?,
            registrar: Codec::decode(input)?,
            code: Codec::decode(input)?,
            reserved: Codec::decode(input)?,
        })
    }
}
