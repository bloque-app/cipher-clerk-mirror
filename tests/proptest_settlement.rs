//! Property test for bilateral settlement: random sequences of
//! cross-clerk transfers in both directions always reconcile, at every
//! snapshot, from each clerk's pseudo-account rows.

#![cfg(all(feature = "helpers", feature = "settlement"))]

use cipher_clerk::helpers::MemLedger;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::{SettlementClaim, reconcile};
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

/// One clerk: its operator key registers accounts and signs claims;
/// a user wallet; the pseudo-accounts toward its peer.
struct Clerk {
    ledger: MemLedger,
    journal: JournalId,
    operator: Keypair,
    user: Account<Value>,
    /// What the clerk owes its peer: credit-normal.
    outgoing_to_peer: Account<Value>,
    /// What the peer owes the clerk: debit-normal.
    incoming_from_peer: Account<Value>,
}

impl Clerk {
    fn operator(&self) -> Owner {
        self.operator.public.0
    }

    fn apply(&mut self, t: Transfer<Value>, owners: &[Owner], ts: u64) -> EventStatus {
        let event = Authorized::new(t, Authority::of(owners.iter().copied()));
        cipher_clerk::apply_batch(&mut self.ledger, &[event], ts)[0].status
    }

    /// The net flow to the peer: what the clerk owes it, less what it
    /// is owed.
    fn net_flow(&self) -> i128 {
        let net = |a: &Account<Value>| self.ledger.accounts[&a.id.0].net(Layer::Settled);
        net(&self.outgoing_to_peer) - net(&self.incoming_from_peer)
    }
}

fn bootstrap() -> Clerk {
    let mut ledger = MemLedger::new();
    let operator = Keypair::generate();
    let journal = ledger.bootstrap_journal(operator.public, 1);
    let usd = Iso4217::USD;
    let open =
        |kind, holder| Account::open(kind, journal, holder, usd, BankCode::Checking).unwrap();
    let ops = Holder::Operator(operator.public.0);
    let user = open(
        AccountKind::Liability,
        Holder::User(Keypair::generate().public.0),
    );
    let vault = open(AccountKind::Asset, ops);
    let outgoing = open(AccountKind::Liability, ops);
    let incoming = open(AccountKind::Asset, ops);
    let creations = [&user, &vault, &outgoing, &incoming]
        .map(|a| Authorized::new(a.clone(), Authority::of([operator.public.0])));
    cipher_clerk::apply_account_creations(&mut ledger, &creations, 500_000);
    let mut clerk = Clerk {
        ledger,
        journal,
        operator,
        user,
        outgoing_to_peer: outgoing,
        incoming_from_peer: incoming,
    };
    // Fund the user generously.
    let fund = Transfer::builder(journal)
        .debit(&vault, Layer::Settled, Value(1_000_000))
        .credit(&clerk.user, Layer::Settled, Value(1_000_000))
        .build();
    let operator = clerk.operator();
    assert_eq!(
        clerk.apply(fund, &[operator], 600_000),
        EventStatus::Created
    );
    clerk
}

/// Cross-clerk transfer: the sender debits its user into its
/// outgoing-to-peer account on the user's authority; the receiver
/// debits its incoming-from-peer account, whose growth its operator
/// vouches for, and credits its user.
fn cross_transfer(sender: &mut Clerk, receiver: &mut Clerk, amount: u64, ts: u64) -> bool {
    let out = Transfer::builder(sender.journal)
        .debit(&sender.user, Layer::Settled, Value(amount))
        .credit(&sender.outgoing_to_peer, Layer::Settled, Value(amount))
        .build();
    let user = sender.user.owner;
    if sender.apply(out, &[user], ts) != EventStatus::Created {
        return false;
    }
    let incoming = Transfer::builder(receiver.journal)
        .debit(&receiver.incoming_from_peer, Layer::Settled, Value(amount))
        .credit(&receiver.user, Layer::Settled, Value(amount))
        .build();
    let operator = receiver.operator();
    receiver.apply(incoming, &[operator], ts) == EventStatus::Created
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
        let mut ts = 700_000u64;

        for step in &steps {
            ts += 100;
            let v = u64::from(step.amount);
            let moved = match step.dir {
                Direction12::OneToTwo => cross_transfer(&mut c1, &mut c2, v, ts),
                Direction12::TwoToOne => cross_transfer(&mut c2, &mut c1, v, ts),
            };
            prop_assert!(moved);

            let usd = Iso4217::USD.as_ledger_id();
            let claim = |me: &Clerk, peer: &Clerk| SettlementClaim::sign(
                me.operator.public, peer.operator.public, usd,
                500_000, u64::MAX, me.net_flow(), &me.operator.secret,
            );
            let claim_c1 = claim(&c1, &c2);
            let claim_c2 = claim(&c2, &c1);
            prop_assert!(reconcile(&claim_c1, &claim_c2).is_ok());
            prop_assert_eq!(claim_c1.net_flow + claim_c2.net_flow, 0);
        }
    }
}
