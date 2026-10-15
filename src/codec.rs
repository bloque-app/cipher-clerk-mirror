//! Canonical byte encodings.
//!
//! [`Codec`] gives a value one byte form. `encode` appends it to a
//! buffer; `decode` reads one value off the front of its input and
//! refuses bytes `encode` never makes, so values nest inside larger
//! records without a length of their own. Records, amounts and a value
//! model's per-event witness implement it, so a host can store, log and
//! compare them byte for byte.

use alloc::vec::Vec;

use crate::ids::{AccountId, ExternalId, JournalId, TransferId, TxTemplateId};
use crate::types::{AccountFlags, Direction, Layer, TransferFlags};

/// A canonical byte form, read off the front of an input.
pub trait Codec: Sized {
    fn encode(&self, out: &mut Vec<u8>);

    /// `None` for bytes `encode` never makes, including a truncated
    /// input.
    fn decode(input: &mut &[u8]) -> Option<Self>;
}

/// The bytes of one value.
pub fn to_bytes<T: Codec>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

/// One value that spans all of `bytes`, with nothing after it.
pub fn from_bytes<T: Codec>(mut bytes: &[u8]) -> Option<T> {
    let value = T::decode(&mut bytes)?;
    bytes.is_empty().then_some(value)
}

/// Reads `N` bytes off the front of `input`.
pub fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = input.split_first_chunk::<N>()?;
    *input = rest;
    Some(*head)
}

impl Codec for () {
    fn encode(&self, _: &mut Vec<u8>) {}

    fn decode(_: &mut &[u8]) -> Option<Self> {
        Some(())
    }
}

impl<const N: usize> Codec for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        take(input)
    }
}

macro_rules! little_endian {
    ($($int:ty),*) => {$(
        impl Codec for $int {
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }

            fn decode(input: &mut &[u8]) -> Option<Self> {
                Some(<$int>::from_le_bytes(take(input)?))
            }
        }
    )*};
}

little_endian!(u16, u32, u64);

/// `0`, or `1` followed by the value.
impl<T: Codec> Codec for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => out.push(0),
            Some(value) => {
                out.push(1);
                value.encode(out);
            }
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        match take(input)? {
            [0] => Some(None),
            [1] => Some(Some(T::decode(input)?)),
            _ => None,
        }
    }
}

/// A `u32` count, then each item.
impl<T: Codec> Codec for Vec<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        // A count past `u32::MAX` cannot be held in memory on any
        // target this crate supports.
        (self.len() as u32).encode(out);
        for item in self {
            item.encode(out);
        }
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        let count = u32::decode(input)?;
        // No allocation from the count: a forged count runs out of input.
        let mut items = Vec::new();
        for _ in 0..count {
            items.push(T::decode(input)?);
        }
        Some(items)
    }
}

macro_rules! id_codec {
    ($($id:ident),*) => {$(
        impl Codec for $id {
            fn encode(&self, out: &mut Vec<u8>) {
                self.0.encode(out);
            }

            fn decode(input: &mut &[u8]) -> Option<Self> {
                Some($id(take(input)?))
            }
        }
    )*};
}

id_codec!(AccountId, TransferId, JournalId, TxTemplateId, ExternalId);

impl Codec for Direction {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        match take(input)? {
            [0] => Some(Direction::Debit),
            [1] => Some(Direction::Credit),
            _ => None,
        }
    }
}

impl Codec for Layer {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.as_byte());
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        match take(input)? {
            [0] => Some(Layer::Settled),
            [1] => Some(Layer::Pending),
            [2] => Some(Layer::Encumbrance),
            _ => None,
        }
    }
}

impl Codec for AccountFlags {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(AccountFlags(u16::decode(input)?))
    }
}

impl Codec for TransferFlags {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(TransferFlags(u16::decode(input)?))
    }
}
