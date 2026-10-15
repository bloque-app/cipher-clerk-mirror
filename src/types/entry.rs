//! One line of a transfer: an account, a direction, a layer and an
//! amount.

use alloc::vec::Vec;

use crate::codec::Codec;
use crate::ids::AccountId;
use crate::types::flags::{Direction, Layer};

use super::account::Account;

/// One side of a double entry. An entry is addressed as its transfer's
/// id and its position, and stamped by its transfer's timestamp.
///
/// `ledger` and `code` are the client's labels: zero-sum groups entries
/// by `(ledger, layer)`, and the kernel refuses an entry whose labels
/// differ from its account's (`EntryLedgerMismatch`).
///
/// An entry only ever travels inside its transfer, whose version fixes
/// its layout, so its encoding carries no version of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct Entry<V> {
    pub account_id: AccountId,
    pub direction: Direction,
    pub layer: Layer,
    pub amount: V,
    pub ledger: u32,
    pub code: u16,
}

impl<V> Entry<V> {
    pub fn debit(account_id: AccountId, layer: Layer, amount: V, ledger: u32, code: u16) -> Self {
        Self {
            account_id,
            direction: Direction::Debit,
            layer,
            amount,
            ledger,
            code,
        }
    }

    pub fn credit(account_id: AccountId, layer: Layer, amount: V, ledger: u32, code: u16) -> Self {
        Self {
            account_id,
            direction: Direction::Credit,
            layer,
            amount,
            ledger,
            code,
        }
    }

    /// An entry on `account`, labelled with its ledger and code.
    pub fn on(account: &Account<V>, direction: Direction, layer: Layer, amount: V) -> Self {
        Self {
            account_id: account.id,
            direction,
            layer,
            amount,
            ledger: account.ledger,
            code: account.code,
        }
    }
}

/// The fields in declaration order.
impl<V: Codec> Codec for Entry<V> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.account_id.encode(out);
        self.direction.encode(out);
        self.layer.encode(out);
        self.amount.encode(out);
        self.ledger.encode(out);
        self.code.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Entry {
            account_id: Codec::decode(input)?,
            direction: Codec::decode(input)?,
            layer: Codec::decode(input)?,
            amount: Codec::decode(input)?,
            ledger: Codec::decode(input)?,
            code: Codec::decode(input)?,
        })
    }
}
