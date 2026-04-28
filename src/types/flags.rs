use rkyv::{Archive, Deserialize, Serialize};

#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(u8)]
pub enum Layer {
    Settled = 0,
    Pending = 1,
    Encumbrance = 2,
}

impl Layer {
    pub const COUNT: usize = 3;

    pub fn as_index(self) -> usize { self as usize }
}

#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(u8)]
pub enum Direction {
    Debit = 0,
    Credit = 1,
}

#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct AccountFlags(pub u16);

impl AccountFlags {
    pub const NONE: Self = Self(0);
    pub const BALANCE_MUST_NOT_BE_NEGATIVE: Self = Self(1 << 0);
    pub const ISSUER:                       Self = Self(1 << 1);
    pub const CLOSED:                       Self = Self(1 << 2);
    // bits 3..16 reserved.

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl core::ops::BitOr for AccountFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { self.union(rhs) }
}

#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(transparent)]
pub struct TransferFlags(pub u16);

impl TransferFlags {
    pub const NONE:           Self = Self(0);
    /// Transfer is part of an atomic chain; if any sibling fails the whole chain rolls back.
    pub const LINKED:         Self = Self(1 << 0);
    /// Caller-supplied timestamp (host-attested); kernel trusts it instead of deriving.
    pub const IMPORTED:       Self = Self(1 << 1);
    /// This transfer mints / burns: zero-sum is waived, issuer signature required.
    pub const ISSUANCE:       Self = Self(1 << 2);
    /// Reopens the debit account (clears `CLOSED`) atomically with this transfer.
    pub const CLOSING_DEBIT:  Self = Self(1 << 3);
    /// Reopens the credit account.
    pub const CLOSING_CREDIT: Self = Self(1 << 4);
    // bits 5..16 reserved.

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for TransferFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { self.union(rhs) }
}
