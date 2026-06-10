//! Byte-equality pin: the ungated, alloc-free
//! [`cipher_clerk::state_root::composite_state_root`] must produce the
//! SAME 32-byte root as the `helpers`-gated reference impl
//! [`cipher_clerk::helpers::MemLedger::root`] over identical content.
//!
//! This is the safety net moved out of the vos `clerk-ledger` actor
//! (`smt_root_matches_mem_ledger_for_same_content`). If cipher-clerk's
//! leaf encoding or composite-root shape ever drifts between the two
//! impls, this fires loudly.
//!
//! Gated on `helpers` because the reference (`MemLedger`) needs it.
//! Run with `cargo test --features helpers --test state_root_mem_ledger`.

#![cfg(feature = "helpers")]

use cipher_clerk::crypto::AuthKey;
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::ids::{AccountId, ExternalId, JournalId, TransferId};
use cipher_clerk::state::{LedgerState, PendingStatus};
use cipher_clerk::state_root::composite_state_root;
use cipher_clerk::types::{Account, Direction, Journal, Transfer};

#[test]
fn state_root_matches_mem_ledger() {
    let registrar = AuthKey([0xAA; 32]);
    let code: u16 = 7;

    // ── ungated composite_state_root side ────────────────────────
    let mut accounts: Vec<Account> = Vec::new();
    let mut transfers: Vec<Transfer> = Vec::new();
    // Journal with a FIXED id (not random) so it matches the MemLedger
    // journal id below.
    let journal = Journal::new(JournalId([0xCA; 16]), registrar, code);
    // Three accounts, ascending by id (precondition of
    // composite_state_root).
    for byte in [0x01u8, 0x02, 0x03] {
        let mut a = Account::new(
            AccountId([byte; 16]),
            journal.id,
            AuthKey([byte; 32]),
            1u32,
            1u16,
            Direction::Debit,
        );
        a.timestamp = 1_000;
        accounts.push(a);
    }
    // One transfer pointing at the journal.
    let mut t = Transfer::default();
    t.id = TransferId([0x10; 16]);
    t.journal_id = journal.id;
    t.correlation_id = t.id;
    transfers.push(t.clone());

    // Bookkeeping sets — one entry each so the new sub-SMTs are
    // exercised, not just empty placeholders.
    let eid = [0xE7u8; 32];
    let voided_id = [0x77u8; 16];
    let pending_id = t.id.0;
    let external_ids = [eid];
    let voided = [voided_id];
    let pending = [(pending_id, PendingStatus::Posted.code())];

    let our_root = composite_state_root(
        &accounts,
        &transfers,
        Some(&journal),
        &external_ids,
        &voided,
        &pending,
    );

    // ── reference (MemLedger) side ───────────────────────────────
    let mut mem = MemLedger::new();
    let mut oracle = MemOracle::new();
    // Force MemLedger's journal to the same id so journals_smt leaves
    // match byte-for-byte. Insert the journal leaf with the same
    // LEAF_JOURNAL = 2 domain tag the canonical encoder uses.
    mem.journals_smt.insert(journal.id.0, &{
        let archive = rkyv::to_bytes::<rkyv::rancor::Error>(&journal).expect("journal rkyv encode");
        let mut out = Vec::with_capacity(archive.len() + 1);
        out.push(2u8); // LEAF_JOURNAL
        out.extend_from_slice(archive.as_ref());
        out
    });
    mem.journals.insert(journal.id.0, journal.clone());
    for a in &accounts {
        mem.put_account(a.clone(), &mut oracle);
    }
    mem.put_transfer(t.clone(), &mut oracle);
    mem.mark_external_id(&ExternalId(eid), &mut oracle);
    mem.mark_transfer_voided(&TransferId(voided_id), &mut oracle);
    mem.mark_pending_status(&TransferId(pending_id), PendingStatus::Posted, &mut oracle);
    let reference_root = mem.root();

    assert_eq!(
        our_root, reference_root,
        "composite_state_root must match cipher_clerk::helpers::MemLedger::root byte-for-byte"
    );
}
