//! Journal record — accounting scope.

use rkyv::{Archive, Deserialize, Serialize};

use crate::crypto::AuthKey;
use crate::ids::JournalId;

/// A journal: a named scope inside which accounts live and transfer to
/// each other. Journals never transact with each other directly.
///
/// `registrar_auth_key` is the authority that may create new accounts
/// in this journal. Bootstrapped off-kernel: the host writes the first
/// journal of a chain directly into `LedgerState`, then everything
/// downstream (including new accounts in this journal) is kernel-proven.
///
/// `code` is a user-defined journal type tag (e.g. "general-ledger",
/// "settlement", etc.) — opaque to the kernel.
#[derive(Archive, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct Journal {
    pub id: JournalId,
    pub registrar_auth_key: AuthKey,
    pub code: u16,
    pub reserved: [u8; 32],
}

impl Journal {
    pub fn new(id: JournalId, registrar: AuthKey, code: u16) -> Self {
        Self {
            id,
            registrar_auth_key: registrar,
            code,
            reserved: [0u8; 32],
        }
    }
}
