//! The predicates over one account row: available balance under holds,
//! as the kernel leaves it.

#![cfg(feature = "helpers")]

use proptest::prelude::*;

use cipher_clerk::predicates::{balance_at_least, balance_at_most, balance_within};
use cipher_clerk::prelude::*;

mod spaces;
use spaces::*;

const DAY: u64 = 86_400_000;

/// A reservation of `amount` from `payer` to `payee`, and its post.
fn reserve(
    space: &mut Space,
    payer: &Account<Value>,
    payee: &Account<Value>,
    amount: u64,
) -> TransferId {
    let reservation = TransferBuilder::new(space.fresh(), space.journal)
        .debit(payer, Layer::Pending, Value(amount))
        .credit(payee, Layer::Pending, Value(amount))
        .flags(TransferFlags::PENDING)
        .timeout(DAY)
        .build();
    let id = reservation.id;
    assert_eq!(
        space.apply(reservation, &[payer.owner]),
        EventStatus::Created
    );
    id
}

#[test]
fn a_hold_counts_against_the_payer_and_a_reservation_for_the_payee_does_not() {
    let mut space = Space::new(SPACE_A);
    let alice = space.funded(ALICE, USD, 100);
    let bob = space.open(BOB, Direction::Credit, USD);
    let pending = reserve(&mut space, &alice, &bob, 30);
    let (alice_now, bob_now) = (space.account(alice.id), space.account(bob.id));

    assert_eq!(alice_now.available(), 70);
    assert!(balance_at_least(&alice_now, Value(70)));
    assert!(!balance_at_least(&alice_now, Value(71)));
    assert!(balance_at_most(&alice_now, Value(70)));
    assert!(!balance_at_most(&alice_now, Value(69)));
    // Bob's side counts only once the payee captures it.
    assert!(!balance_at_least(&bob_now, Value(1)));

    let post = TransferBuilder::new(space.fresh(), space.journal)
        .finalizing(pending)
        .flags(TransferFlags::POST_PENDING_TRANSFER)
        .build();
    assert_eq!(space.apply(post, &[BOB]), EventStatus::Created);
    let (alice_now, bob_now) = (space.account(alice.id), space.account(bob.id));
    assert!(balance_within(&alice_now, Value(70), Value(70)));
    assert!(balance_within(&bob_now, Value(30), Value(30)));
}

#[test]
fn an_asset_and_an_overdrawn_account_read_on_their_normal_side() {
    let mut space = Space::new(SPACE_A);
    let reserve_account = space.open(OPERATOR, Direction::Debit, USD);
    let wallet = space.open(ALICE, Direction::Credit, USD);
    let issue = TransferBuilder::new(space.fresh(), space.journal)
        .debit(&reserve_account, Layer::Settled, Value(100))
        .credit(&wallet, Layer::Settled, Value(100))
        .build();
    assert_eq!(space.apply(issue, &[OPERATOR]), EventStatus::Created);
    // Alice's unflagged wallet pays out more than it holds.
    let bob = space.open(BOB, Direction::Credit, USD);
    let overdraw = TransferBuilder::new(space.fresh(), space.journal)
        .debit(&wallet, Layer::Settled, Value(150))
        .credit(&bob, Layer::Settled, Value(150))
        .build();
    assert_eq!(space.apply(overdraw, &[ALICE]), EventStatus::Created);
    let (asset, overdrawn) = (space.account(reserve_account.id), space.account(wallet.id));

    // The asset grew on its debit side.
    assert!(balance_within(&asset, Value(100), Value(100)));
    // Below zero: at most anything, at least nothing.
    assert_eq!(overdrawn.available(), -50);
    assert!(balance_at_most(&overdrawn, Value(0)));
    assert!(!balance_at_least(&overdrawn, Value(0)));
    assert!(!balance_within(&overdrawn, Value(0), Value(u64::MAX)));
}

#[test]
fn the_thresholds_meet_at_their_edges() {
    let mut space = Space::new(SPACE_A);
    let empty = space.open(ALICE, Direction::Credit, USD);
    let full = space.funded(BOB, USD, u64::MAX);

    assert!(balance_at_least(&empty, Value(0)));
    assert!(balance_at_most(&empty, Value(0)));
    assert!(balance_at_least(&full, Value(u64::MAX)));
    assert!(balance_at_most(&full, Value(u64::MAX)));
    assert!(!balance_within(&full, Value(1), Value(0)));
}

proptest! {
    /// Each predicate is the comparison it names, on the Settled net
    /// less the holds on the reducing side.
    #[test]
    fn the_predicates_compare_the_available_balance(
        settled in (any::<u64>(), any::<u64>()),
        pending in (any::<u64>(), any::<u64>()),
        credit_normal in any::<bool>(),
        low in any::<u64>(),
        high in any::<u64>(),
    ) {
        let normal = if credit_normal { Direction::Credit } else { Direction::Debit };
        let mut account =
            Account::<Value>::new(AccountId([1; 16]), JournalId([2; 16]), ALICE, USD, 1u16, normal);
        account.balances[Layer::Settled.as_index()] =
            BalancePair { dr: Value(settled.0), cr: Value(settled.1) };
        account.balances[Layer::Pending.as_index()] =
            BalancePair { dr: Value(pending.0), cr: Value(pending.1) };
        let (dr, cr) = (i128::from(settled.0), i128::from(settled.1));
        let available = if credit_normal {
            cr - dr - i128::from(pending.0)
        } else {
            dr - cr - i128::from(pending.1)
        };

        prop_assert_eq!(account.available(), available);
        prop_assert_eq!(balance_at_least(&account, Value(low)), available >= i128::from(low));
        prop_assert_eq!(balance_at_most(&account, Value(high)), available <= i128::from(high));
        prop_assert_eq!(
            balance_within(&account, Value(low), Value(high)),
            i128::from(low) <= available && available <= i128::from(high)
        );
    }
}
