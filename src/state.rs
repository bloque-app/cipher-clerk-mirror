//! Storage and oracle abstractions.
//!
//! `LedgerState` is the host-supplied storage view: point reads and
//! writes on single keys. The host owns the storage and any roots,
//! proofs or witnesses over it; the kernel only sees the trait.
//!
//! `Oracle` is the kernel's read-only port to *private* inputs that
//! aren't on the wire: the integer value behind an `Amount`, and fresh
//! blinding factors for kernel-computed amounts.

use crate::crypto::{Amount, Blinding};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::types::{Account, Journal, Transfer};

/// Status of a `PENDING` transfer's two-phase lifecycle.
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStatus {
    /// Reservation is live; can be posted or voided.
    Pending,
    /// Reservation was finalized via POST_PENDING_TRANSFER.
    Posted,
    /// Reservation was cancelled via VOID_PENDING_TRANSFER.
    Voided,
}

impl PendingStatus {
    /// Canonical 1-byte lifecycle code, the wire encoding of the
    /// pending-status set.
    pub fn code(self) -> u8 {
        match self {
            PendingStatus::Pending => 0,
            PendingStatus::Posted => 1,
            PendingStatus::Voided => 2,
        }
    }

    /// Inverse of [`Self::code`]; `None` for an unknown code.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(PendingStatus::Pending),
            1 => Some(PendingStatus::Posted),
            2 => Some(PendingStatus::Voided),
            _ => None,
        }
    }
}

/// What the oracle returns when the kernel asks "what's hidden behind
/// this amount?" Holds the integer value (so it must be in `[0, 2^64)`
/// — the type forces it) and the blinding that opens the commitment.
pub struct Reveal {
    pub value: u64,
    pub blinding: Blinding,
}

/// A caller-supplied opening of an `Amount` commitment: the `amount` it
/// opens plus the `(value, blinding)` that produce it
/// (`value·G + blinding·H == amount`).
///
/// A storage/oracle backend that holds openings off-ledger — e.g. the
/// VOS clerk-ledger actor, which receives a `Vec<Opening>` alongside a
/// transfer and answers `Oracle::reveal_amount` by byte-matching on
/// `amount` — uses this as its wire type. rkyv-archivable so it crosses
/// such an ABI; field order is the wire contract (do not reorder).
#[derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub amount: Amount,
    pub value: u64,
    pub blinding: Blinding,
}

impl Opening {
    /// The `(value, blinding)` half as a [`Reveal`] — what an `Oracle`
    /// hands back once it has matched on `amount`.
    pub fn reveal(&self) -> Reveal {
        Reveal {
            value: self.value,
            blinding: self.blinding,
        }
    }
}

pub trait Oracle {
    /// Reveal the integer value and blinding that produce this `Amount`.
    /// The kernel checks consistency: `value · G + blinding · H == amount`.
    ///
    /// This is the ONLY `Oracle` method any current kernel path calls
    /// (see `kernel::verify`), hence the only one a consumer must impl.
    fn reveal_amount(&mut self, amount: &Amount) -> Reveal;

    /// Draw a fresh blinding scalar for an amount the kernel constructs
    /// (e.g. a new rolling balance). Each call must return a distinct
    /// value; that's an oracle obligation.
    ///
    /// Defaulted: no kernel path constructs commitments needing fresh
    /// blindings (balance updates use the Pedersen homomorphism).
    /// Override only if your path actually draws blindings.
    fn next_blinding(&mut self) -> Blinding {
        unimplemented!("Oracle::next_blinding: no kernel path draws fresh blindings yet")
    }
}

pub trait LedgerState {
    fn get_account(&self, id: &AccountId, o: &mut dyn Oracle) -> Option<Account>;
    fn put_account(&mut self, a: Account, o: &mut dyn Oracle);

    fn get_transfer(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<Transfer>;
    fn put_transfer(&mut self, t: Transfer, o: &mut dyn Oracle);

    fn external_id_seen(&self, eid: &ExternalId, o: &mut dyn Oracle) -> bool;
    fn mark_external_id(&mut self, eid: &ExternalId, o: &mut dyn Oracle);

    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool;
    fn mark_transfer_voided(&mut self, id: &TransferId, o: &mut dyn Oracle);

    /// Read a journal record. Journals are bootstrapped off-kernel —
    /// the host writes the first journal directly. `CreateAccount`
    /// events authorize against the journal's `registrar_auth_key`.
    fn get_journal(&self, id: &JournalId, o: &mut dyn Oracle) -> Option<Journal>;

    /// Persist a journal record. Off-kernel callers use this to
    /// bootstrap; `apply_account_creations` does not touch journals.
    fn put_journal(&mut self, j: Journal, o: &mut dyn Oracle);

    /// Two-phase pending status. Returns `None` if `id` is not a
    /// PENDING transfer; otherwise the lifecycle state.
    fn pending_status(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<PendingStatus>;

    /// Record the lifecycle state of a PENDING transfer.
    fn mark_pending_status(&mut self, id: &TransferId, status: PendingStatus, o: &mut dyn Oracle);
}
