//! Quick-start: bootstrap a journal, create two accounts, post a
//! balanced transfer with a hidden amount, verify the kernel accepted it.
//!
//! Run with:
//!   cargo run --features signing --example quickstart

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use mini_clerk::crypto::{sign, Amount, AuthKey, Blinding};
use mini_clerk::error::EventStatus;
use mini_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use mini_clerk::kernel::apply::signing_message_for;
use mini_clerk::kernel::create_account::signing_message_for as account_signing_message_for;
use mini_clerk::kernel::CreateAccount;
use mini_clerk::state::{LedgerState, MerklePath, Oracle, Reveal};
use mini_clerk::types::{Account, Direction, Entry, Journal, Layer, Transfer};

// =================================================================
// 1. Minimal in-memory storage (you'd plug in a real backend here).
// =================================================================

#[derive(Default)]
struct MemLedger {
    accounts: BTreeMap<[u8; 16], Account>,
    transfers: BTreeMap<[u8; 16], Transfer>,
    external_ids: BTreeSet<[u8; 32]>,
    voided: BTreeSet<[u8; 16]>,
    journals: BTreeMap<[u8; 16], Journal>,
}

impl LedgerState for MemLedger {
    fn root(&self) -> [u8; 32] { [0u8; 32] }
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> { self.accounts.get(&id.0).cloned() }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) { self.accounts.insert(a.id.0, a); }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> { self.transfers.get(&id.0).cloned() }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) { self.transfers.insert(t.id.0, t); }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool { self.external_ids.contains(&eid.0) }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) { self.external_ids.insert(eid.0); }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool { self.voided.contains(&id.0) }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) { self.voided.insert(id.0); }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> { self.journals.get(&id.0).cloned() }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) { self.journals.insert(j.id.0, j); }
}

// =================================================================
// 2. A simple oracle: a side-table of (Amount → known opening). The
//    oracle is what lets the kernel verify amount commitments are
//    real positive values without seeing the values directly on chain.
// =================================================================

#[derive(Default)]
struct MemOracle { openings: BTreeMap<[u8; 32], (u64, Blinding)> }

impl Oracle for MemOracle {
    fn reveal_amount(&mut self, a: &Amount) -> Reveal {
        let (value, blinding) = self.openings.get(&a.0).copied().expect("missing opening");
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath { leaf: [0u8; 32], siblings: vec![], directions: vec![] }
    }
    fn next_blinding(&mut self) -> Blinding { Blinding::ZERO }
}

// =================================================================
// 3. Tiny helpers: random IDs and a key pair.
// =================================================================

fn random_id_16() -> [u8; 16] { let mut b = [0u8; 16]; OsRng.fill_bytes(&mut b); b }

fn new_keypair() -> (DalekScalar, AuthKey) {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    let sk = DalekScalar::from_bytes_mod_order_wide(&buf);
    let pk = (&sk * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes();
    (sk, AuthKey(pk))
}

// =================================================================
// 4. The flow.
// =================================================================

fn main() {
    let mut ledger = MemLedger::default();
    let mut oracle = MemOracle::default();

    // ----- bootstrap a journal (off-kernel, one-time) -----
    let journal_id = JournalId(random_id_16());
    let (registrar_sk, registrar_auth) = new_keypair();
    ledger.put_journal(Journal::new(journal_id, registrar_auth, 1), &mut oracle);

    // ----- create two accounts via kernel-proven CreateAccount events -----
    let (alice_sk, alice_auth) = new_keypair();
    let (_bob_sk, bob_auth) = new_keypair();
    let alice = Account::new(
        AccountId(random_id_16()), journal_id, alice_auth, 840, 100, Direction::Debit,
    );
    let bob = Account::new(
        AccountId(random_id_16()), journal_id, bob_auth, 840, 200, Direction::Credit,
    );
    let creates = vec![
        CreateAccount {
            signature: sign(&registrar_sk, &account_signing_message_for(&alice).unwrap(), &mut OsRng),
            account: alice.clone(),
        },
        CreateAccount {
            signature: sign(&registrar_sk, &account_signing_message_for(&bob).unwrap(), &mut OsRng),
            account: bob.clone(),
        },
    ];
    let create_results = mini_clerk::apply_account_creations(&mut ledger, &creates, &mut oracle, 500_000);
    for r in &create_results { assert_eq!(r.status, EventStatus::Created); }
    println!("created two accounts: alice (asset) and bob (liability)");

    // ----- build a balanced transfer -----
    // Same blinding on both entries → identical commitments → zero-sum
    // holds trivially. (For different blindings the signer must
    // coordinate them so debit and credit sides match.)
    let value = 100u64;
    let blinding = Blinding::random(&mut OsRng);
    let amount = Amount::commit(value, &blinding);
    oracle.openings.insert(amount.0, (value, blinding));

    let tx_id = TransferId(random_id_16());
    let entries = vec![
        Entry::debit(EntryId(random_id_16()), tx_id, journal_id, alice.id, Layer::Settled, amount, 840, 100),
        Entry::credit(EntryId(random_id_16()), tx_id, journal_id, bob.id, Layer::Settled, amount, 840, 200),
    ];
    let mut transfer = Transfer::new(
        tx_id, journal_id, TxTemplateId(random_id_16()),
        entries, vec![/* signatures filled below */],
    );

    // Alice signs (she's the only debited account).
    let msg = signing_message_for(&transfer).unwrap();
    transfer.signatures = vec![sign(&alice_sk, &msg, &mut OsRng)];

    // ----- apply -----
    let results = mini_clerk::apply_batch(&mut ledger, &[transfer], &mut oracle, 1_000_000);
    println!("transfer status:           {:?}", results[0].status);
    println!("kernel-stamped timestamp:  {}", results[0].timestamp);
    assert_eq!(results[0].status, EventStatus::Created);

    let alice_after = &ledger.accounts[&alice.id.0];
    println!(
        "alice settled-layer dr (first 8 bytes): {:02x?}",
        &alice_after.balances[Layer::Settled as usize].dr.0[..8]
    );

    println!("\nBalanced double-entry transfer posted with hidden amount.");
}
