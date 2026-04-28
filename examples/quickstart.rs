//! Quick-start example: open two accounts, post a balanced transfer,
//! verify the resulting state.
//!
//! Run with:
//!   cargo run --features signing --example quickstart

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use rand_core::{OsRng, RngCore};

use mini_clerk::crypto::{sign, Amount, AuthKey, Blinding, Signature};
use mini_clerk::error::EventStatus;
use mini_clerk::ids::{AccountId, EntryId, ExternalId, JournalId, TransferId, TxTemplateId};
use mini_clerk::kernel::apply::signing_message_for;
use mini_clerk::kernel::create_account::signing_message_for as account_signing_message_for;
use mini_clerk::kernel::CreateAccount;
use mini_clerk::state::{LedgerState, MerklePath, Oracle, Reveal};
use mini_clerk::types::{
    Account, AccountFlags, BalancePair, Direction, Entry, Journal, Layer, Transfer, TransferFlags,
};

// =================================================================
// 1. A minimal in-memory ledger (you'd plug in real storage here).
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
    fn get_account(&self, id: &AccountId, _: &mut dyn Oracle) -> Option<Account> {
        self.accounts.get(&id.0).cloned()
    }
    fn put_account(&mut self, a: Account, _: &mut dyn Oracle) {
        self.accounts.insert(a.id.0, a);
    }
    fn get_transfer(&self, id: &TransferId, _: &mut dyn Oracle) -> Option<Transfer> {
        self.transfers.get(&id.0).cloned()
    }
    fn put_transfer(&mut self, t: Transfer, _: &mut dyn Oracle) {
        self.transfers.insert(t.id.0, t);
    }
    fn external_id_seen(&self, eid: &ExternalId, _: &mut dyn Oracle) -> bool {
        self.external_ids.contains(&eid.0)
    }
    fn mark_external_id(&mut self, eid: &ExternalId, _: &mut dyn Oracle) {
        self.external_ids.insert(eid.0);
    }
    fn transfer_voided(&self, id: &TransferId, _: &mut dyn Oracle) -> bool {
        self.voided.contains(&id.0)
    }
    fn mark_transfer_voided(&mut self, id: &TransferId, _: &mut dyn Oracle) {
        self.voided.insert(id.0);
    }
    fn get_journal(&self, id: &JournalId, _: &mut dyn Oracle) -> Option<Journal> {
        self.journals.get(&id.0).cloned()
    }
    fn put_journal(&mut self, j: Journal, _: &mut dyn Oracle) {
        self.journals.insert(j.id.0, j);
    }
}

// =================================================================
// 2. A simple Oracle: a side-table of (Amount → known opening).
//    The oracle is what lets the kernel verify a transfer's amounts
//    are real positive values. In production it's backed by whatever
//    state the actor has access to (private memory, a witness file
//    inside a zkVM, etc.).
// =================================================================

#[derive(Default)]
struct MemOracle {
    openings: BTreeMap<[u8; 32], (u64, Blinding)>,
}

impl Oracle for MemOracle {
    fn reveal_amount(&mut self, a: &Amount) -> Reveal {
        let (value, blinding) = self
            .openings
            .get(&a.0)
            .copied()
            .expect("oracle missing opening for an amount the kernel asked about");
        Reveal { value, blinding }
    }
    fn merkle_path(&mut self, _: &[u8; 32]) -> MerklePath {
        MerklePath { leaf: [0u8; 32], siblings: vec![], directions: vec![] }
    }
    fn next_blinding(&mut self) -> Blinding { Blinding::ZERO }
}

// =================================================================
// 3. Tiny helpers for generating random IDs and a key pair.
// =================================================================

fn random_id_16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}

/// Return a (secret-key, auth-key) pair. In a real app the secret
/// stays in the wallet/keystore; here we return both for the demo.
fn new_keypair() -> (DalekScalar, AuthKey) {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    let sk = DalekScalar::from_bytes_mod_order_wide(&buf);
    let pk_bytes = (&sk * RISTRETTO_BASEPOINT_TABLE).compress().to_bytes();
    (sk, AuthKey(pk_bytes))
}

// =================================================================
// 4. The actual flow.
// =================================================================

fn main() {
    let mut ledger = MemLedger::default();
    let mut oracle = MemOracle::default();

    // ----- bootstrap a journal (off-kernel, one-time) -----
    // The host writes the first journal directly. Its registrar key is
    // the authority that may sign new accounts into existence.
    let journal_id = JournalId(random_id_16());
    let (registrar_sk, registrar_auth) = new_keypair();
    ledger.put_journal(
        Journal::new(journal_id, registrar_auth, /* code */ 1),
        &mut oracle,
    );

    // ----- create two accounts via kernel-proven CreateAccount events -----
    let (alice_sk, alice_auth) = new_keypair();
    let (_bob_sk, bob_auth) = new_keypair();

    let alice = Account {
        id: AccountId(random_id_16()),
        journal_id,
        auth_key: alice_auth,
        ledger: 840,         // ISO 4217 USD as an example tag
        code: 100,           // user-defined account category
        flags: AccountFlags::NONE,
        normal_balance: Direction::Debit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };
    let bob = Account {
        id: AccountId(random_id_16()),
        journal_id,
        auth_key: bob_auth,
        ledger: 840,
        code: 200,
        flags: AccountFlags::NONE,
        normal_balance: Direction::Credit,
        balances: [BalancePair::ZERO; Layer::COUNT],
        timestamp: 0,
    };

    let alice_msg = account_signing_message_for(&alice).expect("encode account");
    let bob_msg = account_signing_message_for(&bob).expect("encode account");
    let creates = vec![
        CreateAccount {
            account: alice.clone(),
            signature: sign(&registrar_sk, &alice_msg, &mut OsRng),
        },
        CreateAccount {
            account: bob.clone(),
            signature: sign(&registrar_sk, &bob_msg, &mut OsRng),
        },
    ];
    let create_results = mini_clerk::apply_account_creations(
        &mut ledger,
        &creates,
        &mut oracle,
        500_000,
    );
    for (i, r) in create_results.iter().enumerate() {
        assert_eq!(r.status, EventStatus::Created, "create #{i}: {:?}", r);
    }
    println!("created two accounts: alice (asset) and bob (liability)");

    // ----- build a balanced transfer -----
    // Alice debits 100, Bob credits 100. Using the *same* blinding on
    // both entries makes their commitments byte-identical, which
    // satisfies the per-(ledger, layer) zero-sum invariant trivially.
    let amount_value: u64 = 100;
    let blinding = Blinding::random(&mut OsRng);
    let amount = Amount::commit(amount_value, &blinding);

    // Tell the oracle how to open this commitment when the kernel asks.
    oracle.openings.insert(amount.0, (amount_value, blinding));

    let tx_id = TransferId(random_id_16());
    let mut transfer = Transfer {
        id: tx_id,
        journal_id,
        tx_template_id: TxTemplateId(random_id_16()),
        external_id: None,
        correlation_id: tx_id,
        void_of: None,
        flags: TransferFlags::NONE,
        timestamp: 0, // kernel stamps
        entries: vec![
            Entry {
                id: EntryId(random_id_16()),
                transfer_id: tx_id,
                journal_id,
                account_id: alice.id,
                direction: Direction::Debit,
                layer: Layer::Settled,
                amount,
                ledger: 840,
                code: 100,
                timestamp: 0,
            },
            Entry {
                id: EntryId(random_id_16()),
                transfer_id: tx_id,
                journal_id,
                account_id: bob.id,
                direction: Direction::Credit,
                layer: Layer::Settled,
                amount,
                ledger: 840,
                code: 200,
                timestamp: 0,
            },
        ],
        signatures: vec![Signature::ZERO], // placeholder, filled below
    };

    // ----- alice signs (she's the only debited account here) -----
    let msg = signing_message_for(&transfer).expect("encode signing payload");
    transfer.signatures = vec![sign(&alice_sk, &msg, &mut OsRng)];

    // ----- apply -----
    let batch_seed_timestamp = 1_000_000u64;
    let results = mini_clerk::apply_batch(
        &mut ledger,
        &[transfer],
        &mut oracle,
        batch_seed_timestamp,
    );

    // ----- inspect -----
    println!("transfer status:        {:?}", results[0].status);
    println!("kernel-stamped timestamp: {}", results[0].timestamp);
    assert_eq!(results[0].status, EventStatus::Created);

    let alice_after = &ledger.accounts[&alice.id.0];
    println!(
        "alice's settled-layer dr commitment (first 8 bytes): {:02x?}",
        &alice_after.balances[Layer::Settled as usize].dr.0[..8]
    );

    // Anyone watching the public state sees only opaque commitment
    // bytes — the value (100) is recoverable only by a party that
    // holds the blinding (or has been given a viewing key, when those
    // land).
    println!("\nEverything checks out: balanced double-entry transfer");
    println!("posted with hidden amounts and a single signature.");
}
