//! Property test for bilateral settlement: random sequences of
//! cross-clerk vouchers in both directions must always reconcile to
//! identity at every snapshot.

#![cfg(all(
    feature = "helpers",
    feature = "viewing-keys",
    feature = "voucher",
    feature = "settlement"
))]

use cipher_clerk::crypto::{Amount, Blinding, Keypair};
use cipher_clerk::helpers::{MemLedger, MemOracle};
use cipher_clerk::prelude::*;
use cipher_clerk::proof::Proof;
use cipher_clerk::settlement::{SettlementClaim, reconcile, sum_commits};
use cipher_clerk::viewing_keys::{EncryptedEnvelope, SpendKey};
use cipher_clerk::voucher::Voucher;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Direction12 {
    OneToTwo, // clerk1 → clerk2
    TwoToOne, // clerk2 → clerk1
}

fn dir_strategy() -> impl Strategy<Value = Direction12> {
    prop_oneof![Just(Direction12::OneToTwo), Just(Direction12::TwoToOne)]
}

#[derive(Debug, Clone)]
struct Step {
    dir: Direction12,
    amount: u32, // small range so we don't blow past funded balance
}

fn step_strategy() -> impl Strategy<Value = Step> {
    (dir_strategy(), 1u32..50).prop_map(|(dir, amount)| Step { dir, amount })
}

struct Clerk {
    ledger: MemLedger,
    oracle: MemOracle,
    journal: JournalId,
    registrar: Keypair,
    user: Account,
    user_kp: Keypair,
    outgoing_to_peer: Account,
    outgoing_kp: Keypair,
    incoming_from_peer: Account,
    incoming_kp: Keypair,
}

fn open_account(
    ledger: &mut MemLedger,
    oracle: &mut MemOracle,
    journal: JournalId,
    registrar: &Keypair,
    kind: AccountKind,
) -> (Account, Keypair) {
    let kp = Keypair::generate();
    let acct = Account::open(kind, journal, kp.public, Iso4217::USD, BankCode::Checking);
    let r = cipher_clerk::apply_account_creations(
        ledger,
        &[CreateAccount::signed(acct.clone(), &registrar.secret)],
        oracle,
        500_000,
    );
    assert_eq!(r[0].status, EventStatus::Created);
    (acct, kp)
}

fn bootstrap() -> Clerk {
    let mut ledger = MemLedger::new();
    let mut oracle = MemOracle::new();
    let registrar = Keypair::generate();
    let journal = ledger.bootstrap_journal(registrar.public, 1);
    let (user, user_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
    );
    let (vault, vault_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
    );
    let (outgoing, outgoing_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Liability,
    );
    let (incoming, incoming_kp) = open_account(
        &mut ledger,
        &mut oracle,
        journal,
        &registrar,
        AccountKind::Asset,
    );

    // Fund the user generously.
    let fund = oracle.commit(1_000_000);
    let t = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, fund)
        .credit(&user, Layer::Settled, fund)
        .signed_with(&[(&vault, &vault_kp.secret)]);
    let r = ledger.apply_batch_with_openings(&[t], &mut oracle, 600_000);
    assert_eq!(r[0].status, EventStatus::Created);

    Clerk {
        ledger,
        oracle,
        journal,
        registrar,
        user,
        user_kp,
        outgoing_to_peer: outgoing,
        outgoing_kp,
        incoming_from_peer: incoming,
        incoming_kp,
    }
}

fn point_for(account: &Account, layer_idx: usize) -> RistrettoPoint {
    let bp = &account.balances[layer_idx];
    let dr = bp.dr.to_point().unwrap_or_else(RistrettoPoint::identity);
    let cr = bp.cr.to_point().unwrap_or_else(RistrettoPoint::identity);
    cr - dr
}

fn settled_idx() -> usize {
    Layer::Settled.as_index()
}

/// Cross-clerk transfer: sender debits its `user`, credits its
/// `outgoing_to_peer`; receiver debits its `incoming_from_peer`,
/// credits its `user`. Same Pedersen commit on both sides so blindings
/// line up at settlement time.
fn cross_transfer(
    sender: &mut Clerk,
    receiver: &mut Clerk,
    receiver_clerk_pk: AuthKey,
    amount: u64,
    ts: u64,
) -> bool {
    let blinding = Blinding::random(&mut rand_core::OsRng);
    let amt = Amount::commit(amount, &blinding);
    sender.oracle.openings.insert(amt.0, (amount, blinding));
    receiver.oracle.openings.insert(amt.0, (amount, blinding));

    let st = Transfer::builder(sender.journal)
        .debit(&sender.user, Layer::Settled, amt)
        .credit(&sender.outgoing_to_peer, Layer::Settled, amt)
        .signed_with(&[(&sender.user, &sender.user_kp.secret)]);
    let r = sender
        .ledger
        .apply_batch_with_openings(&[st], &mut sender.oracle, ts);
    if r[0].status != EventStatus::Created {
        return false;
    }

    // Build the voucher — only used here to demonstrate the encrypted
    // path; we don't decrypt because the receiver already has the
    // opening from the shared (commit, blinding) above.
    let recipient_spend = SpendKey::from_bytes(receiver.user_kp.secret.to_bytes()).unwrap();
    let recipient_ivk_pk = recipient_spend.incoming_viewing_key().public();
    let envelope = EncryptedEnvelope::seal(
        amount,
        &blinding,
        &recipient_ivk_pk,
        &Voucher::envelope_aad(&amt),
    )
    .unwrap();
    let _voucher = Voucher::sign(
        amt,
        envelope,
        sender.ledger.root(),
        sender.ledger.root(),
        Proof::default(),
        &sender.registrar.secret,
    );
    let _ = receiver_clerk_pk;

    let rt = Transfer::builder(receiver.journal)
        .debit(&receiver.incoming_from_peer, Layer::Settled, amt)
        .credit(&receiver.user, Layer::Settled, amt)
        .signed_with(&[(&receiver.incoming_from_peer, &receiver.incoming_kp.secret)]);
    let r = receiver
        .ledger
        .apply_batch_with_openings(&[rt], &mut receiver.oracle, ts);
    r[0].status == EventStatus::Created
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20,
        .. ProptestConfig::default()
    })]

    #[test]
    fn bilateral_settlement_always_reconciles(
        steps in proptest::collection::vec(step_strategy(), 1..15),
    ) {
        let mut c1 = bootstrap();
        let mut c2 = bootstrap();
        let c1_pk = c1.registrar.public;
        let c2_pk = c2.registrar.public;
        let mut ts = 700_000u64;

        for step in &steps {
            ts += 100;
            let v = step.amount as u64;
            match step.dir {
                Direction12::OneToTwo => {
                    let _ = cross_transfer(&mut c1, &mut c2, c2_pk, v, ts);
                }
                Direction12::TwoToOne => {
                    let _ = cross_transfer(&mut c2, &mut c1, c1_pk, v, ts);
                }
            }

            // Snapshot reconcile invariant. Net flow from c1 to c2 =
            // (c1.outgoing.cr − .dr) − (c1.incoming.dr − .cr).
            let layer = settled_idx();
            let net_c1 =
                point_for(&c1.ledger.accounts[&c1.outgoing_to_peer.id.0], layer)
                    - {
                        let a = &c1.ledger.accounts[&c1.incoming_from_peer.id.0];
                        let bp = &a.balances[layer];
                        let dr = bp.dr.to_point().unwrap_or_else(RistrettoPoint::identity);
                        let cr = bp.cr.to_point().unwrap_or_else(RistrettoPoint::identity);
                        dr - cr
                    };
            let net_c2 =
                point_for(&c2.ledger.accounts[&c2.outgoing_to_peer.id.0], layer)
                    - {
                        let a = &c2.ledger.accounts[&c2.incoming_from_peer.id.0];
                        let bp = &a.balances[layer];
                        let dr = bp.dr.to_point().unwrap_or_else(RistrettoPoint::identity);
                        let cr = bp.cr.to_point().unwrap_or_else(RistrettoPoint::identity);
                        dr - cr
                    };

            let claim_c1 = SettlementClaim::sign(
                c1_pk, c2_pk, Iso4217::USD.as_ledger_id(),
                500_000, u64::MAX,
                Amount::from_point(&net_c1),
                &c1.registrar.secret,
            );
            let claim_c2 = SettlementClaim::sign(
                c2_pk, c1_pk, Iso4217::USD.as_ledger_id(),
                500_000, u64::MAX,
                Amount::from_point(&net_c2),
                &c2.registrar.secret,
            );
            prop_assert!(reconcile(&claim_c1, &claim_c2).is_ok());
            // Sum-of-commits is identity at every snapshot.
            let sum = sum_commits(&claim_c1.net_flow, &claim_c2.net_flow);
            prop_assert_eq!(sum.0, [0u8; 32]);
        }
    }
}
