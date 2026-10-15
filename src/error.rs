use rkyv::{Archive, Deserialize, Serialize};

/// Outcome of attempting one event in a batch. The wire shape mirrors
/// TigerBeetle's `Create*Result` (a `{timestamp, status}` struct) so
/// failures are first-class and replayable inside the zkVM proof.
#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
pub struct EventResult {
    pub timestamp: u64,
    pub status: EventStatus,
}

#[derive(Archive, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[rkyv(derive(Debug, PartialEq, Eq))]
#[repr(u32)]
pub enum EventStatus {
    Created = 0,

    // ----- field validity -----
    IdMustNotBeZero = 1,
    JournalIdMustNotBeZero = 2,
    /// An account is created with `ledger` 0.
    LedgerMustNotBeZero = 3,
    EntriesMustNotBeEmpty = 4,
    // 5 reserved.
    DuplicateEntryId = 6,
    SignatureCountMismatch = 7,

    // ----- existence -----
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
    /// A post or void carries `void_of`, or a `void_of` names a `PENDING`
    /// transfer: a pending ends only by its own post or void.
    PendingFinalizationMustNotVoid = 34,

    // ----- cross-field consistency -----
    AccountsMustHaveSameJournal = 40,
    /// An entry's `ledger` or `code` differs from the account it touches.
    EntryLedgerMismatch = 41,
    // 42 reserved.
    VoidEntriesMustMirror = 43,
    /// An entry's `transfer_id` differs from its transfer's `id`.
    EntryTransferIdMismatch = 44,

    // ----- crypto -----
    InvalidSignature = 60,
    InvalidAmount = 61,
    RangeCheckFailed = 62,
    BlindingMismatch = 63,
    /// An account's auth key is the identity point.
    InvalidAuthKey = 64,

    // ----- balance / invariant -----
    UnbalancedTransfer = 80,
    BalanceMustNotBeNegative = 81,
    // 82 reserved.
    BalancesMustBeZeroOnCreate = 87,
    DebitAccountAlreadyClosed = 83,
    CreditAccountAlreadyClosed = 84,
    // 85, 86 reserved (formerly IssuanceRequires* — issuance is now
    // expressed as an account-flag opt-out from the negativity check,
    // no special transfer path).

    // ----- idempotency / chain -----
    ExternalIdAlreadyUsed = 100,
    LinkedEventFailed = 101,
    LinkedChainOpen = 102,

    // ----- timestamp / imported -----
    TimestampMustBeZero = 120,
    ImportedTimestampMustPostdateAccount = 121,
    ImportedTimestampMustBeNonzero = 122,
}

impl EventStatus {
    /// Whether a retry could plausibly succeed. Mirrors TB's `transient`
    /// classifier — useful for clients deciding whether to surface a
    /// hard error or back off.
    pub fn transient(self) -> bool {
        matches!(self, Self::LinkedEventFailed | Self::LinkedChainOpen)
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Created)
    }
}

/// Kernel-fatal errors: things that mean the prover/host is buggy or
/// adversarial, distinct from a per-event business failure. These should
/// never escape to a verifier — they short-circuit the whole batch.
#[derive(Debug)]
pub enum Error {
    /// Witness data was inconsistent with public input (e.g. opening
    /// did not commit to the claimed point).
    WitnessInconsistent,
    /// State Merkle path failed to verify against the trusted root.
    InvalidStateProof,
    /// Internal invariant violated. Indicates a bug in the kernel.
    Internal,
}
