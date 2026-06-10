//! Storage and oracle abstractions.
//!
//! `LedgerState` is the host-supplied storage view. Reads return the
//! current state; writes update it. The host owns the actual storage
//! (in-memory map, persistent KV, Merkle witness adapter) — the kernel
//! only sees the trait.
//!
//! `Oracle` is the kernel's read-only port to *private* inputs that
//! aren't on the wire: the integer value behind an `Amount`, the
//! Merkle path that proves a key's membership in state, and fresh
//! blinding factors for kernel-computed amounts. On the main VM the
//! oracle reads from the actor's local memory; inside a zkVM, from
//! the prover's witness.

use crate::crypto::{Amount, Blinding};
use crate::ids::{AccountId, ExternalId, JournalId, TransferId};
use crate::types::{Account, Journal, Transfer};

/// Status of a `PENDING` transfer's two-phase lifecycle.
#[derive(
    rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, Clone, Copy, Debug, PartialEq, Eq,
)]
pub enum PendingStatus {
    /// Reservation is live; can be posted or voided.
    Pending,
    /// Reservation was finalized via POST_PENDING_TRANSFER.
    Posted,
    /// Reservation was cancelled via VOID_PENDING_TRANSFER.
    Voided,
}

impl PendingStatus {
    /// Canonical 1-byte lifecycle code — the wire encoding shared by the
    /// VOS clerk-ledger actor state, [`crate::snapshot::PendingEntry`],
    /// and the state-root leaf content
    /// ([`crate::state_root::pending_leaf_content`]).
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

/// A blake2b Merkle authentication path. The host's tree implementation
/// dictates the shape; the kernel verifies it against a root it trusts.
pub struct MerklePath {
    pub leaf: [u8; 32],
    pub siblings: alloc::vec::Vec<[u8; 32]>,
    pub directions: alloc::vec::Vec<bool>,
}

pub trait Oracle {
    /// Reveal the integer value and blinding that produce this `Amount`.
    /// The kernel checks consistency: `value · G + blinding · H == amount`.
    ///
    /// This is the ONLY `Oracle` method any current kernel path calls
    /// (see `kernel::verify`), hence the only one a consumer must impl.
    fn reveal_amount(&mut self, amount: &Amount) -> Reveal;

    /// Produce a Merkle path the kernel will verify against a known root.
    ///
    /// DEFAULTED (D5): no current kernel path calls this — it is forward
    /// surface for an unbuilt state-transition circuit. Providing a
    /// default frees the (today ~15) `Oracle` impls from writing dead
    /// `unimplemented!()` stubs. The default is never reached in practice
    /// because nothing calls it; when a circuit genuinely needs Merkle
    /// paths it should introduce its own oracle surface (a dedicated
    /// trait) rather than lean on this panic.
    fn merkle_path(&mut self, _key: &[u8; 32]) -> MerklePath {
        unimplemented!("Oracle::merkle_path: no kernel path consumes Merkle paths yet")
    }

    /// Draw a fresh blinding scalar for an amount the kernel constructs
    /// (e.g. a new rolling balance). Each call must return a distinct
    /// value; that's an oracle obligation.
    ///
    /// DEFAULTED (D5) for the same reason as [`Oracle::merkle_path`] — no
    /// current kernel path constructs commitments needing fresh blindings
    /// (balance updates use the Pedersen homomorphism). Override only if
    /// your path actually draws blindings.
    fn next_blinding(&mut self) -> Blinding {
        unimplemented!("Oracle::next_blinding: no kernel path draws fresh blindings yet")
    }
}

pub trait LedgerState {
    /// Root commitment over the entire ledger state.
    fn root(&self) -> [u8; 32];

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
    fn mark_pending_status(
        &mut self,
        id: &TransferId,
        status: PendingStatus,
        o: &mut dyn Oracle,
    );
}

/// Read-only adapter over any `LedgerState`. Wraps a borrowed
/// reference to the underlying state and panics on every write
/// method.
///
/// Use when you need to hand a `LedgerState` to code that should not
/// mutate it — VOS-style refine-phase sub-actors are the canonical
/// case (only the parent's accumulate phase persists). The adapter
/// implements `LedgerState` so it slots into existing kernel APIs;
/// any accidental `put_*` / `mark_*` call panics with a clear
/// message, surfacing the host bug loudly instead of silently
/// dropping the write.
///
/// ```rust,ignore
/// use cipher_clerk::state::{LedgerState, SnapshotLedger};
///
/// fn refine_phase<S: LedgerState>(persistent: &S) {
///     let snapshot = SnapshotLedger::new(persistent);
///     // hand `snapshot` to a stateless sub-actor — any write panics.
///     // Reads pass through to the underlying state.
///     let _root = snapshot.root();
/// }
/// ```
///
/// Note: the kernel's `apply_batch` does call write methods, so a
/// `SnapshotLedger` cannot be used as the kernel's state during
/// refine. The intended use is for *queries* (balance reads, history
/// reads, root recomputation) inside refine. The refine path that
/// produces a state-delta to ship back to the parent's accumulate
/// will land in v0.2 alongside the zkVM integration — see
/// [`docs/src/reference/vos-integration.md`](https://github.com/virto-network/cipher-clerk/blob/master/docs/src/reference/vos-integration.md).
pub struct SnapshotLedger<'a, L: LedgerState + ?Sized> {
    inner: &'a L,
}

impl<'a, L: LedgerState + ?Sized> SnapshotLedger<'a, L> {
    pub fn new(inner: &'a L) -> Self {
        Self { inner }
    }
}

impl<L: LedgerState + ?Sized> LedgerState for SnapshotLedger<'_, L> {
    fn root(&self) -> [u8; 32] {
        self.inner.root()
    }
    fn get_account(&self, id: &AccountId, o: &mut dyn Oracle) -> Option<Account> {
        self.inner.get_account(id, o)
    }
    fn put_account(&mut self, _a: Account, _o: &mut dyn Oracle) {
        panic!("SnapshotLedger: put_account called — refine phase must not mutate state");
    }
    fn get_transfer(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<Transfer> {
        self.inner.get_transfer(id, o)
    }
    fn put_transfer(&mut self, _t: Transfer, _o: &mut dyn Oracle) {
        panic!("SnapshotLedger: put_transfer called — refine phase must not mutate state");
    }
    fn external_id_seen(&self, eid: &ExternalId, o: &mut dyn Oracle) -> bool {
        self.inner.external_id_seen(eid, o)
    }
    fn mark_external_id(&mut self, _eid: &ExternalId, _o: &mut dyn Oracle) {
        panic!("SnapshotLedger: mark_external_id called — refine phase must not mutate state");
    }
    fn transfer_voided(&self, id: &TransferId, o: &mut dyn Oracle) -> bool {
        self.inner.transfer_voided(id, o)
    }
    fn mark_transfer_voided(&mut self, _id: &TransferId, _o: &mut dyn Oracle) {
        panic!("SnapshotLedger: mark_transfer_voided called — refine phase must not mutate state");
    }
    fn get_journal(&self, id: &JournalId, o: &mut dyn Oracle) -> Option<Journal> {
        self.inner.get_journal(id, o)
    }
    fn put_journal(&mut self, _j: Journal, _o: &mut dyn Oracle) {
        panic!("SnapshotLedger: put_journal called — refine phase must not mutate state");
    }
    fn pending_status(&self, id: &TransferId, o: &mut dyn Oracle) -> Option<PendingStatus> {
        self.inner.pending_status(id, o)
    }
    fn mark_pending_status(
        &mut self,
        _id: &TransferId,
        _status: PendingStatus,
        _o: &mut dyn Oracle,
    ) {
        panic!("SnapshotLedger: mark_pending_status called — refine phase must not mutate state");
    }
}

#[cfg(all(test, feature = "helpers"))]
mod snapshot_tests {
    use super::*;
    use crate::helpers::{MemLedger, MemOracle};

    #[test]
    fn snapshot_reads_pass_through() {
        let mut inner = MemLedger::new();
        let mut oracle = MemOracle::new();
        // bootstrap_journal is on MemLedger directly, not LedgerState.
        let pk = crate::crypto::AuthKey([1u8; 32]);
        let jid = inner.bootstrap_journal(pk, 1);
        let snap = SnapshotLedger::new(&inner);
        // Read passes through.
        assert!(snap.get_journal(&jid, &mut oracle).is_some());
        assert_eq!(snap.root(), inner.root());
    }

    #[test]
    #[should_panic(expected = "refine phase must not mutate")]
    fn snapshot_put_account_panics() {
        let inner = MemLedger::new();
        let mut snap = SnapshotLedger::new(&inner);
        let mut oracle = MemOracle::new();
        snap.put_account(crate::types::Account::default(), &mut oracle);
    }

    #[test]
    #[should_panic(expected = "refine phase must not mutate")]
    fn snapshot_mark_pending_status_panics() {
        let inner = MemLedger::new();
        let mut snap = SnapshotLedger::new(&inner);
        let mut oracle = MemOracle::new();
        snap.mark_pending_status(
            &TransferId::ZERO,
            PendingStatus::Pending,
            &mut oracle,
        );
    }
}
