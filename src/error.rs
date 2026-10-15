//! Per-event outcomes: [`EventResult`] and the [`EventStatus`] taxonomy.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record};

/// The outcome of one event: the timestamp it was applied at, or 0
/// when it was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "transport",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
    rkyv(derive(Debug, PartialEq, Eq))
)]
pub struct EventResult {
    pub timestamp: u64,
    pub status: EventStatus,
}

impl EventResult {
    pub(crate) fn refused(status: EventStatus) -> Self {
        Self {
            timestamp: 0,
            status,
        }
    }
}

/// The record a host logs per event.
impl Record for EventResult {
    const VERSION: u8 = 1;
}

/// The version, the timestamp, then the status's number.
impl Codec for EventResult {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.timestamp.encode(out);
        self.status.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(EventResult {
            timestamp: Codec::decode(input)?,
            status: Codec::decode(input)?,
        })
    }
}

/// Declares the enum as written, and `ALL`, its every variant in
/// declaration order, so the list cannot miss one.
macro_rules! listed {
    (
        $(#[$attr:meta])*
        pub enum $name:ident {
            $($(#[$variant_attr:meta])* $variant:ident = $number:literal,)*
        }
    ) => {
        $(#[$attr])*
        pub enum $name {
            $($(#[$variant_attr])* $variant = $number,)*
        }

        impl $name {
            /// Every status, in declaration order, which is number order.
            pub const ALL: &'static [$name] = &[$($name::$variant),*];
        }
    };
}

listed! {
    /// Why an event was refused, or `Created`. Every refusal is a status,
    /// never a panic. Each status's number is part of the encoding and
    /// never changes; numbers of retired statuses stay reserved.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(
        feature = "transport",
        derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize),
        rkyv(derive(Debug, PartialEq, Eq))
    )]
    #[repr(u32)]
    pub enum EventStatus {
        Created = 0,

        // ----- fields -----
        IdMustNotBeZero = 1,
        JournalIdMustNotBeZero = 2,
        /// An account is created with `ledger` 0.
        LedgerMustNotBeZero = 3,
        EntriesMustNotBeEmpty = 4,
        // 5, 6, 7 reserved.
        /// An account is created with the zero owner.
        InvalidOwner = 8,

        // ----- existence and two-phase -----
        AccountNotFound = 20,
        TransferNotFound = 21,
        // 22 reserved.
        JournalNotFound = 23,
        AccountIdAlreadyExists = 24,
        TransferIdAlreadyExists = 25,
        TransferAlreadyVoided = 26,
        PendingTransferAlreadyPosted = 27,
        PendingTransferAlreadyVoided = 28,
        PendingIdMustBeSet = 29,
        PendingIdMustNotBeSet = 30,
        PendingTransferNotMarkedPending = 31,
        PendingFlagRequiresPendingLayer = 32,
        PendingFinalizationMustHaveNoEntries = 33,
        PendingFinalizationMustNotVoid = 34,
        /// An entry on the Pending layer outside a `PENDING` transfer: only
        /// a reservation writes that layer, and only its post or void
        /// releases it.
        PendingLayerRequiresPendingFlag = 35,
        /// A `PENDING` transfer with a zero timeout: every reservation
        /// expires.
        PendingTimeoutMustBeNonzero = 36,
        /// A timeout on a transfer that is not `PENDING`.
        TimeoutReservedForPendingTransfer = 37,
        /// A post at or after the reservation's expiry, which may only be
        /// voided then.
        PendingTransferExpired = 38,

        // ----- consistency -----
        AccountsMustHaveSameJournal = 40,
        /// An entry's `ledger` or `code` differs from the account it touches.
        EntryLedgerMismatch = 41,
        // 42 reserved.
        VoidEntriesMustMirror = 43,
        // 44 reserved.
        /// A void of a two-phase transfer, or a `PENDING` transfer that
        /// voids: a reservation ends by its own post or void.
        VoidMustNotBeTwoPhase = 45,
        // 60–64 reserved.

        // ----- amounts and closing -----
        UnbalancedTransfer = 80,
        BalanceMustNotBeNegative = 81,
        /// A balance side would leave the value model's range.
        OverflowsBalance = 82,
        DebitAccountAlreadyClosed = 83,
        CreditAccountAlreadyClosed = 84,
        // 85, 86 reserved.
        BalancesMustBeZeroOnCreate = 87,
        /// A value witness is missing or malformed, as opposed to proving a
        /// false statement.
        InvalidWitness = 88,
        /// A close of an account holding reservations, which a closed
        /// account could never post or void, or a `PENDING` transfer that
        /// closes.
        ClosingRequiresNoPendingBalance = 89,

        // ----- idempotency and chains -----
        ExternalIdAlreadyUsed = 100,
        LinkedEventFailed = 101,
        LinkedChainOpen = 102,

        // ----- timestamps -----
        TimestampMustBeZero = 120,
        ImportedTimestampMustPostdateAccount = 121,
        ImportedTimestampMustBeNonzero = 122,

        // ----- authority -----
        /// The event's authority lacks an owner the rule requires, or the
        /// journal's registrar.
        Unauthorized = 140,
        /// `IMPORTED` without the host marker.
        ImportedRequiresHost = 141,
    }
}

impl EventStatus {
    /// The status's number.
    pub fn code(self) -> u32 {
        self as u32
    }

    /// The status numbered `code`, if any.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|status| status.code() == code)
    }

    /// Whether a retry could succeed: the event was refused only
    /// because another event in its chain was.
    pub fn transient(self) -> bool {
        matches!(self, Self::LinkedEventFailed | Self::LinkedChainOpen)
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Created)
    }
}

/// The status's number, a `u32`.
impl Codec for EventStatus {
    fn encode(&self, out: &mut Vec<u8>) {
        self.code().encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Self::from_code(u32::decode(input)?)
    }
}
