//! End-to-end cross-clerk flow at the library level.
//!
//! Mirrors the CLI's send/receive/settle/reconcile sequence: two
//! independent `MemLedger`s, one voucher between them, two
//! settlement claims that reconcile to identity.

#![cfg(all(
    feature = "helpers",
    feature = "viewing-keys",
    feature = "voucher",
    feature = "settlement"
))]

use cipher_clerk::crypto::{Amount, Keypair};
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::proof::Proof;
use cipher_clerk::settlement::{SettlementClaim, reconcile, sum_commits};
use cipher_clerk::viewing_keys::{EncryptedEnvelope, SpendKey};
use cipher_clerk::voucher::Voucher;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;

/// Set up a single clerk: ledger, oracle, journal, registrar key.
fn bootstrap_clerk() -> (MemLedger, MemOracle, JournalId, Keypair) {
    let mut ledger = MemLedger::new();
    let oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    (ledger, oracle, journal, registrar)
}

fn open_account(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
    currency: u32,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let account = Account::open(kind, journal, kp.public, currency, BankCode::Checking);
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(account.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (account, kp)
}

#[test]
fn cross_clerk_send_receive_settle_reconcile() {
    // ----- two clerks -----
    let (mut l1, mut o1, j1, c1_registrar) = bootstrap_clerk();
    let (mut l2, mut o2, j2, c2_registrar) = bootstrap_clerk();

    // ----- accounts -----
    let (alice, alice_kp) = open_account(
        &mut l1,
        &mut o1,
        j1,
        &c1_registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
    );
    let (bob, bob_kp) = open_account(
        &mut l2,
        &mut o2,
        j2,
        &c2_registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
    );
    let (vault1, vault1_kp) = open_account(
        &mut l1,
        &mut o1,
        j1,
        &c1_registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
    );

    // Fund alice via clerk1's vault: debit vault, credit alice.
    let fund_amt = o1.commit(1000);
    let fund_t = Transfer::builder(j1)
        .debit(&vault1, Layer::Settled, fund_amt)
        .credit(&alice, Layer::Settled, fund_amt)
        .signed_with(&[(&vault1, &vault1_kp.secret)]);
    let r = l1.apply_batch_with_openings(&[fund_t], &mut o1, 600_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // Pseudo-accounts for cross-clerk routing.
    let (outgoing_to_c2, _outgoing_kp) = open_account(
        &mut l1,
        &mut o1,
        j1,
        &c1_registrar,
        AccountKind::Liability,
        Iso4217::USD.as_ledger_id(),
    );
    let (incoming_from_c1, incoming_kp) = open_account(
        &mut l2,
        &mut o2,
        j2,
        &c2_registrar,
        AccountKind::Asset,
        Iso4217::USD.as_ledger_id(),
    );

    // ----- clerk1: local debit + voucher emission -----
    let send_amount: u64 = 100;
    let amt = o1.commit(send_amount);
    let blinding = o1.openings.get(&amt.0).copied().unwrap().1;

    let local_debit = Transfer::builder(j1)
        .debit(&alice, Layer::Settled, amt)
        .credit(&outgoing_to_c2, Layer::Settled, amt)
        .signed_with(&[(&alice, &alice_kp.secret)]);
    let r = l1.apply_batch_with_openings(&[local_debit], &mut o1, 700_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // bob's IVK pubkey. (His signing key doubles as his SpendKey.)
    let bob_spend = SpendKey::from_bytes(bob_kp.secret.to_bytes()).unwrap();
    let bob_ivk = bob_spend.incoming_viewing_key();

    let envelope = EncryptedEnvelope::seal(
        send_amount,
        &blinding,
        &bob_ivk.public(),
        &Voucher::envelope_aad(&amt),
    )
    .unwrap();
    let voucher = Voucher::sign(
        amt,
        envelope,
        [0u8; 32],
        [1u8; 32],
        Proof::default(),
        &c1_registrar.secret,
    );

    // ----- clerk2: voucher in, decrypt, local credit -----
    assert_eq!(voucher.verify_signature(&c1_registrar.public), Ok(()));
    let (recovered_value, recovered_blinding) = voucher
        .envelope
        .open(&bob_ivk, &Voucher::envelope_aad(&voucher.amount_commit))
        .unwrap();
    assert_eq!(recovered_value, send_amount);
    assert_eq!(recovered_blinding.0, blinding.0);
    // Re-commit must equal the voucher's amount_commit.
    assert_eq!(
        Amount::commit(recovered_value, &recovered_blinding).0,
        voucher.amount_commit.0
    );
    // Record opening on clerk2's oracle so the local credit's negativity
    // checks have honest openings.
    o2.openings.insert(
        voucher.amount_commit.0,
        (recovered_value, recovered_blinding),
    );

    let local_credit = Transfer::builder(j2)
        .debit(&incoming_from_c1, Layer::Settled, voucher.amount_commit)
        .credit(&bob, Layer::Settled, voucher.amount_commit)
        .signed_with(&[(&incoming_from_c1, &incoming_kp.secret)]);
    let r = l2.apply_batch_with_openings(&[local_credit], &mut o2, 800_000);
    assert_eq!(r[0].status, EventStatus::Created);

    // ----- settlement: each clerk produces a claim against the other -----
    // Mirrors the CLI's `settle` command: net = (outgoing.cr - .dr) - (incoming.dr - .cr).
    fn net_flow(
        ledger: &MemLedger,
        outgoing_id: Option<AccountId>,
        incoming_id: Option<AccountId>,
        layer_idx: usize,
    ) -> RistrettoPoint {
        let outgoing_pt = outgoing_id
            .and_then(|id| ledger.accounts.get(&id.0))
            .map(|a| {
                let bp = &a.balances[layer_idx];
                let cr = bp.cr.to_point().unwrap_or_else(RistrettoPoint::identity);
                let dr = bp.dr.to_point().unwrap_or_else(RistrettoPoint::identity);
                cr - dr
            })
            .unwrap_or_else(RistrettoPoint::identity);
        let incoming_pt = incoming_id
            .and_then(|id| ledger.accounts.get(&id.0))
            .map(|a| {
                let bp = &a.balances[layer_idx];
                let dr = bp.dr.to_point().unwrap_or_else(RistrettoPoint::identity);
                let cr = bp.cr.to_point().unwrap_or_else(RistrettoPoint::identity);
                dr - cr
            })
            .unwrap_or_else(RistrettoPoint::identity);
        outgoing_pt - incoming_pt
    }

    let layer_idx = Layer::Settled.as_index();
    let net_c1 = net_flow(&l1, Some(outgoing_to_c2.id), None, layer_idx);
    let net_c2 = net_flow(&l2, None, Some(incoming_from_c1.id), layer_idx);

    let claim_c1 = SettlementClaim::sign(
        c1_registrar.public,
        c2_registrar.public,
        Iso4217::USD.as_ledger_id(),
        500_000,
        u64::MAX,
        Amount::from_point(&net_c1),
        &c1_registrar.secret,
    );
    let claim_c2 = SettlementClaim::sign(
        c2_registrar.public,
        c1_registrar.public,
        Iso4217::USD.as_ledger_id(),
        500_000,
        u64::MAX,
        Amount::from_point(&net_c2),
        &c2_registrar.secret,
    );

    // ----- reconcile -----
    assert_eq!(reconcile(&claim_c1, &claim_c2), Ok(()));
    let sum = sum_commits(&claim_c1.net_flow, &claim_c2.net_flow);
    // Net flows should cancel: +100*G + b*H + -(100*G + b*H) = identity.
    assert_eq!(sum.0, [0u8; 32]);
}
