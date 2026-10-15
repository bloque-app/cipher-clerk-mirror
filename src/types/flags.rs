//! Balance layers, entry direction, and per-account and per-transfer
//! flags. All `Copy`, all `repr(u8)` or `repr(transparent)`. The
//! kernel's zero-sum invariant holds per `(ledger, layer)`.

/// One of an account's two balances; the kernel enforces zero-sum on
/// each on its own.
///
/// - [`Layer::Settled`]: finalized balance.
/// - [`Layer::Pending`]: the reservations of two-phase transfers, which
///   only a `PENDING` transfer writes and only its post or void
///   releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(u8)]
pub enum Layer {
    Settled = 0,
    Pending = 1,
    // 2 reserved.
}

impl Layer {
    pub const COUNT: usize = 2;

    pub fn as_index(self) -> usize {
        self as usize
    }

    /// The layer's byte in an encoding, matched explicitly so a new
    /// layer needs its own.
    pub fn as_byte(self) -> u8 {
        match self {
            Layer::Settled => 0,
            Layer::Pending => 1,
        }
    }
}

/// Direction of a single [`super::Entry`]: debit (left side) or
/// credit (right side). The kernel's zero-sum invariant counts debits
/// negative and credits positive within each `(ledger, layer)` group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(u8)]
pub enum Direction {
    Debit = 0,
    Credit = 1,
}

/// Bit-field of per-account flags. Set at account creation by the
/// registrar; the kernel honors them on every transfer touching the
/// account. Use the named constants and `|` to compose; `contains` to
/// test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(transparent)]
pub struct AccountFlags(pub u16);

impl AccountFlags {
    pub const NONE: Self = Self(0);
    pub const BALANCE_MUST_NOT_BE_NEGATIVE: Self = Self(1 << 0);
    // Bit 1 reserved.
    pub const CLOSED: Self = Self(1 << 2);
    /// Every credit needs the owner's authority, so the account takes
    /// no unsolicited push: on a credit-normal account, which otherwise
    /// any payer may credit. A pseudo-account carries it, and so may a
    /// merchant who accepts payments only through its own flows.
    pub const CREDITS_NEED_OWNER: Self = Self(1 << 3);
    // bits 4..16 reserved.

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
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// Bit-field of per-transfer flags controlling kernel behavior.
/// Compose with `|`; test with `contains`. Mutually exclusive sets
/// (e.g. `LINKED` standalone vs. `POST_PENDING_TRANSFER` /
/// `VOID_PENDING_TRANSFER` referencing a prior `PENDING`) are checked
/// at apply time and reported as `EventStatus` errors, not silent
/// rejections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
#[repr(transparent)]
pub struct TransferFlags(pub u16);

impl TransferFlags {
    pub const NONE: Self = Self(0);
    /// Transfer is part of an atomic chain; if any sibling fails the whole chain rolls back.
    pub const LINKED: Self = Self(1 << 0);
    /// Caller-supplied timestamp (host-attested); kernel trusts it instead of deriving.
    pub const IMPORTED: Self = Self(1 << 1);
    // Bit 2 reserved (was ISSUANCE before we decided issuance is just an
    // account-flag opt-out from the negativity check, no transfer-flag needed).
    /// Atomically sets `CLOSED` on every debited account at the end of
    /// this transfer. The transfer must succeed against the open
    /// account(s) first; the close is the last side-effect.
    ///
    /// Note: in a multi-debit transfer this closes ALL debited
    /// accounts. To close only one, structure the transfer with a
    /// single debit account.
    pub const CLOSING_DEBIT: Self = Self(1 << 3);
    /// Mirror: atomically sets `CLOSED` on every credited account.
    pub const CLOSING_CREDIT: Self = Self(1 << 4);
    /// Two-phase: this transfer's entries are reservations on
    /// Layer::Pending (kernel enforces). Use POST_PENDING_TRANSFER or
    /// VOID_PENDING_TRANSFER to finalize.
    pub const PENDING: Self = Self(1 << 5);
    /// Two-phase: finalize a prior PENDING transfer by releasing the
    /// reservation (Pending layer) and applying the deltas to Settled.
    /// Requires `pending_id` set; `entries` must be empty (kernel
    /// auto-derives them from the pending transfer).
    pub const POST_PENDING_TRANSFER: Self = Self(1 << 6);
    /// Two-phase: cancel a prior PENDING transfer by releasing the
    /// reservation without applying to Settled. Requires `pending_id`
    /// set; `entries` must be empty.
    pub const VOID_PENDING_TRANSFER: Self = Self(1 << 7);
    // bits 8..16 reserved.

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for TransferFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}
