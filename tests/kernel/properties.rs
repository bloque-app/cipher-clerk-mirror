//! Properties over random event sequences: zero-sum per currency and
//! layer, negativity with holds, the two-phase lifecycle, voids,
//! chains, the authority rule, determinism, and malformed input.
//!
//! Each property is a generic function run by its own `TestRunner`, so
//! `spec!` instantiates it per value model like any other test.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};

use super::support::*;

const OWNERS: [Owner; 5] = [BANK, ALICE, BOB, CAROL, MALLORY];
const LAYERS: [Layer; 2] = [Layer::Settled, Layer::Pending];
const NEVER_NEGATIVE: AccountFlags = AccountFlags::BALANCE_MUST_NOT_BE_NEGATIVE;

/// The accounts every property draws from: `(owner, normal, ledger,
/// flagged)`. The first six are in USD.
const SHAPES: [(Owner, Direction, u32, bool); 8] = [
    (BANK, Direction::Debit, USD, false),
    (BANK, Direction::Debit, USD, true),
    (ALICE, Direction::Credit, USD, true),
    (BOB, Direction::Credit, USD, true),
    (CAROL, Direction::Credit, USD, false),
    (MALLORY, Direction::Debit, USD, false),
    (ALICE, Direction::Credit, EUR, true),
    (BANK, Direction::Debit, EUR, false),
];
const IN_USD: usize = 6;

/// A book holding [`SHAPES`]; their flags only when `flags`.
fn universe<V: Model>(flags: bool) -> (Book<V>, Vec<Account<V>>) {
    let mut book = Book::new();
    let accounts = SHAPES
        .iter()
        .map(|&(owner, normal, ledger, flagged)| {
            let id = book.id();
            let flags = if flags && flagged {
                NEVER_NEGATIVE
            } else {
                AccountFlags::NONE
            };
            let account = Account::new(id, book.journal, owner, ledger, 1u16, normal);
            book.create(account.with_flags(flags))
        })
        .collect();
    (book, accounts)
}

fn everyone() -> Authority {
    Authority::of(OWNERS)
}

/// The owners whose bits are set in `mask`.
fn owners_in(mask: u8) -> Authority {
    Authority::of(
        (0..OWNERS.len())
            .filter(|i| mask >> i & 1 == 1)
            .map(|i| OWNERS[i]),
    )
}

/// Runs `test` on `cases` values of `strategy`, panicking with the
/// shrunk failure.
fn check<S: Strategy>(
    cases: u32,
    strategy: S,
    test: impl Fn(S::Value) -> Result<(), TestCaseError>,
) {
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    if let Err(failure) = TestRunner::new(config).run(&strategy, test) {
        panic!("{failure}");
    }
}

fn layer(i: u8) -> Layer {
    LAYERS[usize::from(i) % 2]
}

// ----- zero-sum -----

/// Debit/credit pairs on any two accounts, and now and then a stray
/// entry or a mislabelled one; a reservation, all on the Pending
/// layer, or an ordinary transfer, all on Settled.
#[derive(Clone, Debug)]
struct Shape {
    /// Debit account, credit account, amount.
    pairs: Vec<(usize, usize, u64)>,
    stray: Option<(usize, bool, u64)>,
    mislabel: bool,
    pending: bool,
}

fn shapes() -> impl Strategy<Value = Shape> {
    (
        prop::collection::vec((0..8usize, 0..8usize, 0..1_000u64), 1..=3),
        prop::option::weighted(0.15, (0..8usize, any::<bool>(), 1..1_000u64)),
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.2),
    )
        .prop_map(|(pairs, stray, mislabel, pending)| Shape {
            pairs,
            stray,
            mislabel,
            pending,
        })
}

fn shaped<V: Model>(book: &mut Book<V>, accounts: &[Account<V>], shape: &Shape) -> Transfer<V> {
    let layer = if shape.pending {
        Layer::Pending
    } else {
        Layer::Settled
    };
    let mut t = book.builder();
    if shape.pending {
        t = t.flags(TransferFlags::PENDING).timeout(TIMEOUT);
    }
    for &(d, c, amount) in &shape.pairs {
        t = t.debit(&accounts[d], layer, V::amount(amount)).credit(
            &accounts[c],
            layer,
            V::amount(amount),
        );
    }
    if let Some((i, debit, amount)) = shape.stray {
        let direction = if debit {
            Direction::Debit
        } else {
            Direction::Credit
        };
        t = t.entry(Entry::on(&accounts[i], direction, layer, V::amount(amount)));
    }
    let mut t = t.build();
    if shape.mislabel {
        t.entries[0].ledger ^= 1;
    }
    t
}

/// Whether every `(ledger, layer)` group of entry labels balances.
fn balanced<V: Model>(t: &Transfer<V>) -> bool {
    let mut groups: BTreeMap<(u32, u8), i128> = BTreeMap::new();
    for e in &t.entries {
        let sign = match e.direction {
            Direction::Debit => 1,
            Direction::Credit => -1,
        };
        *groups.entry((e.ledger, e.layer.as_byte())).or_default() +=
            sign * i128::from(V::plain(&e.amount));
    }
    groups.values().all(|sum| *sum == 0)
}

/// Every currency's debits equal its credits on every layer, across
/// the whole ledger.
fn trial_balance<V: Model>(book: &Book<V>) -> Result<(), TestCaseError> {
    for ledger in [USD, EUR] {
        for layer in LAYERS {
            let (mut dr, mut cr) = (0u128, 0u128);
            for a in book.ledger.accounts.values().filter(|a| a.ledger == ledger) {
                dr += u128::from(V::plain(&a.balance(layer).dr));
                cr += u128::from(V::plain(&a.balance(layer).cr));
            }
            prop_assert_eq!(dr, cr, "ledger {} layer {:?}", ledger, layer);
        }
    }
    Ok(())
}

fn zero_sum_holds_per_currency_and_layer<V: Model>() {
    check(64, prop::collection::vec(shapes(), 1..12), |plans| {
        let (mut book, accounts) = universe::<V>(false);
        for shape in &plans {
            let t = shaped(&mut book, &accounts, shape);
            let balanced = balanced(&t);
            let status = book.apply(vec![(t, everyone())])[0].status;
            if balanced {
                prop_assert_ne!(status, EventStatus::UnbalancedTransfer);
            } else {
                prop_assert_eq!(status, EventStatus::UnbalancedTransfer);
            }
            trial_balance(&book)?;
        }
        Ok(())
    });
}

// ----- negativity -----

#[derive(Clone, Debug)]
enum Op {
    Pay(usize, usize, u64),
    Reserve(usize, usize, u64),
    Finalize(usize, bool),
}

/// Operations within one currency, so they balance.
fn ops() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..IN_USD, 0..IN_USD, 1..200u64).prop_map(|(d, c, a)| Op::Pay(d, c, a)),
        2 => (0..IN_USD, 0..IN_USD, 1..200u64).prop_map(|(d, c, a)| Op::Reserve(d, c, a)),
        2 => (any::<usize>(), any::<bool>()).prop_map(|(k, post)| Op::Finalize(k, post)),
    ]
}

/// The transfer an operation stands for, given the pendings so far.
fn operation<V: Model>(
    book: &mut Book<V>,
    accounts: &[Account<V>],
    pendings: &[TransferId],
    op: &Op,
) -> Option<Transfer<V>> {
    Some(match *op {
        Op::Pay(d, c, a) => book
            .builder()
            .debit(&accounts[d], Layer::Settled, V::amount(a))
            .credit(&accounts[c], Layer::Settled, V::amount(a))
            .build(),
        Op::Reserve(d, c, a) => book
            .builder()
            .debit(&accounts[d], Layer::Pending, V::amount(a))
            .credit(&accounts[c], Layer::Pending, V::amount(a))
            .flags(TransferFlags::PENDING)
            .timeout(TIMEOUT)
            .build(),
        Op::Finalize(k, post) => {
            let pending = *pendings.get(k % pendings.len().max(1))?;
            let flag = if post {
                TransferFlags::POST_PENDING_TRANSFER
            } else {
                TransferFlags::VOID_PENDING_TRANSFER
            };
            book.finalize(pending, flag)
        }
    })
}

/// Whether a flagged account's available balance is non-negative.
fn covered<V: Model>(book: &Book<V>, id: AccountId) -> bool {
    book.available(id) >= 0
}

fn flagged_nets_never_fall_below_zero<V: Model>() {
    check(96, prop::collection::vec(ops(), 1..24), |ops| {
        let (mut book, accounts) = universe::<V>(true);
        let flagged: Vec<AccountId> = accounts
            .iter()
            .filter(|a| a.flags.contains(NEVER_NEGATIVE))
            .map(|a| a.id)
            .collect();
        let mut pendings = Vec::new();
        for op in &ops {
            let Some(t) = operation(&mut book, &accounts, &pendings, op) else {
                continue;
            };
            if t.flags.contains(TransferFlags::PENDING) {
                pendings.push(t.id);
            }
            // The same event on a copy with no account flagged.
            let mut unflagged = book.clone();
            for a in unflagged.ledger.accounts.values_mut() {
                a.flags = a.flags.difference(NEVER_NEGATIVE);
            }
            let shadow = unflagged.apply(vec![(t.clone(), everyone())])[0].status;
            let status = book.apply(vec![(t, everyone())])[0].status;

            if status == EventStatus::BalanceMustNotBeNegative {
                // A refusal is justified: the event would take a net
                // below zero.
                prop_assert_eq!(shadow, EventStatus::Created);
                prop_assert!(flagged.iter().any(|id| !covered(&unflagged, *id)));
            } else {
                prop_assert_eq!(status, shadow);
            }
            for id in &flagged {
                prop_assert!(covered(&book, *id), "{:?} after {:?}", id, op);
            }
        }
        Ok(())
    });
}

// ----- two-phase -----

/// Plain balances: per account and layer, `[dr, cr]`.
type Plain = BTreeMap<[u8; 16], [[u128; 2]; Layer::COUNT]>;

fn plain_balances<V: Model>(book: &Book<V>) -> Plain {
    book.ledger
        .accounts
        .iter()
        .map(|(id, a)| {
            (
                *id,
                a.balances
                    .each_ref()
                    .map(|p| [V::plain(&p.dr), V::plain(&p.cr)].map(u128::from)),
            )
        })
        .collect()
}

/// Adds or removes `amount` on one side of one layer.
fn move_plain(plain: &mut Plain, e: &(AccountId, Direction, u64), layer: Layer, add: bool) {
    let side = &mut plain.get_mut(&e.0.0).unwrap()[layer.as_index()][e.1 as usize];
    let amount = u128::from(e.2);
    if add {
        *side += amount;
    } else {
        *side -= amount;
    }
}

fn the_two_phase_lifecycle_matches_its_reference<V: Model>() {
    check(96, prop::collection::vec(ops(), 1..24), |ops| {
        let (mut book, accounts) = universe::<V>(false);
        let mut expected = plain_balances(&book);
        // Each pending's entries and its lifecycle, as the reference
        // keeps them.
        let mut pendings: Vec<TransferId> = Vec::new();
        let mut entries: BTreeMap<[u8; 16], Vec<(AccountId, Direction, u64)>> = BTreeMap::new();
        let mut lifecycle: BTreeMap<[u8; 16], PendingStatus> = BTreeMap::new();
        for op in &ops {
            let Some(t) = operation(&mut book, &accounts, &pendings, op) else {
                continue;
            };
            let plain: Vec<_> = t
                .entries
                .iter()
                .map(|e| (e.account_id, e.direction, V::plain(&e.amount)))
                .collect();
            // The payer reserves; the payee captures or releases.
            let authority = match op {
                Op::Finalize(..) => {
                    let pending = t.pending_id.unwrap();
                    Authority::of(
                        entries[&pending.0]
                            .iter()
                            .filter(|e| e.1 == Direction::Credit)
                            .map(|e| book.account(e.0).owner),
                    )
                }
                _ => everyone(),
            };
            let status = book.apply(vec![(t.clone(), authority)])[0].status;
            match op {
                Op::Pay(..) => {
                    prop_assert_eq!(status, EventStatus::Created);
                    for e in &plain {
                        move_plain(&mut expected, e, Layer::Settled, true);
                    }
                }
                Op::Reserve(..) => {
                    prop_assert_eq!(status, EventStatus::Created);
                    for e in &plain {
                        move_plain(&mut expected, e, Layer::Pending, true);
                    }
                    pendings.push(t.id);
                    entries.insert(t.id.0, plain);
                    lifecycle.insert(t.id.0, PendingStatus::Pending);
                }
                Op::Finalize(..) => {
                    let pending = t.pending_id.unwrap();
                    let post = t.flags.contains(TransferFlags::POST_PENDING_TRANSFER);
                    match lifecycle[&pending.0] {
                        PendingStatus::Pending => {
                            prop_assert_eq!(status, EventStatus::Created);
                            for e in &entries[&pending.0] {
                                move_plain(&mut expected, e, Layer::Pending, false);
                                if post {
                                    move_plain(&mut expected, e, Layer::Settled, true);
                                }
                            }
                            lifecycle.insert(
                                pending.0,
                                if post {
                                    PendingStatus::Posted
                                } else {
                                    PendingStatus::Voided
                                },
                            );
                        }
                        PendingStatus::Posted => {
                            prop_assert_eq!(status, EventStatus::PendingTransferAlreadyPosted)
                        }
                        PendingStatus::Voided => {
                            prop_assert_eq!(status, EventStatus::PendingTransferAlreadyVoided)
                        }
                    }
                }
            }
            prop_assert_eq!(&plain_balances(&book), &expected);
            prop_assert_eq!(&book.ledger.pending_statuses, &lifecycle);
        }
        Ok(())
    });
}

// ----- voids -----

#[derive(Clone, Debug)]
enum Voiding {
    Pay(usize, usize, u64),
    Void(usize),
}

fn voidings() -> impl Strategy<Value = Voiding> {
    prop_oneof![
        (0..IN_USD, 0..IN_USD, 1..500u64).prop_map(|(d, c, a)| Voiding::Pay(d, c, a)),
        any::<usize>().prop_map(Voiding::Void),
    ]
}

fn a_void_undoes_its_original_exactly_once<V: Model>() {
    check(96, prop::collection::vec(voidings(), 1..24), |ops| {
        let (mut book, accounts) = universe::<V>(false);
        let mut expected = plain_balances(&book);
        // Every transfer created, voids included, and those voided.
        let mut created: Vec<Transfer<V>> = Vec::new();
        let mut voided: BTreeSet<[u8; 16]> = BTreeSet::new();
        for op in &ops {
            let t = match *op {
                Voiding::Pay(d, c, a) => book.pay(&accounts[d], &accounts[c], a),
                Voiding::Void(k) if !created.is_empty() => {
                    let original = &created[k % created.len()];
                    original.mirrored(book.id())
                }
                Voiding::Void(_) => continue,
            };
            let status = book.apply(vec![(t.clone(), everyone())])[0].status;
            if t.void_of.is_some_and(|o| voided.contains(&o.0)) {
                prop_assert_eq!(status, EventStatus::TransferAlreadyVoided);
                continue;
            }
            prop_assert_eq!(status, EventStatus::Created);
            for e in &t.entries {
                let e = (e.account_id, e.direction, V::plain(&e.amount));
                move_plain(&mut expected, &e, Layer::Settled, true);
            }
            if let Some(original) = t.void_of {
                voided.insert(original.0);
            }
            created.push(t);
            prop_assert_eq!(&plain_balances(&book), &expected);
            prop_assert_eq!(&book.ledger.voided, &voided);
        }
        Ok(())
    });
}

// ----- chains -----

/// Per event: whether it links to the next, and whether it fails.
fn plans() -> impl Strategy<Value = Vec<(bool, bool)>> {
    prop::collection::vec((any::<bool>(), prop::bool::weighted(0.2)), 1..=10)
}

/// What the chain semantics make of a plan.
fn chain_spec(plan: &[(bool, bool)]) -> Vec<EventStatus> {
    let mut out = vec![EventStatus::Created; plan.len()];
    let mut start = 0;
    while start < plan.len() {
        let Some(end) = (start..plan.len()).find(|&k| !plan[k].0) else {
            out[start..].fill(EventStatus::LinkedChainOpen);
            break;
        };
        if let Some(failed) = (start..=end).find(|&k| plan[k].1) {
            out[start..=end].fill(EventStatus::LinkedEventFailed);
            out[failed] = EventStatus::Unauthorized;
        }
        start = end + 1;
    }
    out
}

fn chains_commit_or_roll_back_whole<V: Model>() {
    check(96, plans(), |plan| {
        let (mut book, cash, wallet) = pair::<V>();
        let mut events = Vec::new();
        for (k, &(linked, fails)) in plan.iter().enumerate() {
            let flags = if linked {
                TransferFlags::LINKED
            } else {
                TransferFlags::NONE
            };
            let t = book.pay(&cash, &wallet, k as u64 + 1).with_flags(flags);
            events.push((t, if fails { by(&[MALLORY]) } else { by(&[BANK]) }));
        }
        let ids: Vec<TransferId> = events.iter().map(|(t, _)| t.id).collect();
        let expected = chain_spec(&plan);

        let results = book.apply(events);

        prop_assert_eq!(statuses(&results), expected.clone());
        let mut settled = 0;
        for (k, (id, want)) in ids.iter().zip(&expected).enumerate() {
            let created = *want == EventStatus::Created;
            prop_assert_eq!(book.ledger.transfers.contains_key(&id.0), created);
            if created {
                settled += k as i128 + 1;
            }
        }
        prop_assert_eq!(book.net(wallet.id, Layer::Settled), settled);
        Ok(())
    });
}

// ----- the authority rule -----

/// The rule's table, restated: only a credit to a credit-normal
/// account goes without its owner, and not when it closes it or the
/// account refuses pushes.
fn owner_needed(
    direction: Direction,
    normal: Direction,
    closing_credit: bool,
    refuses_pushes: bool,
) -> bool {
    match (direction, normal) {
        (Direction::Credit, Direction::Credit) => closing_credit || refuses_pushes,
        _ => true,
    }
}

fn the_authority_rule_holds_for_any_shape_and_authority<V: Model>() {
    let strategy = (
        prop::collection::vec((0..IN_USD, 0..IN_USD, 0..100u64), 1..=3),
        prop::bool::weighted(0.2),
        0..32u8,
        prop::option::weighted(0.3, 0..64u8),
        0..64u8,
    );
    check(
        256,
        strategy,
        |(pairs, closing_credit, mask, named, refusing)| {
            let (mut book, accounts) = universe::<V>(false);
            // Now and then accounts that refuse pushes, as their rows say.
            for (i, account) in accounts.iter().enumerate().take(IN_USD) {
                if refusing >> i & 1 == 1 {
                    let row = book.ledger.accounts.get_mut(&account.id.0).unwrap();
                    row.flags = row.flags | AccountFlags::CREDITS_NEED_OWNER;
                }
            }
            let mut t = book.builder();
            for &(d, c, amount) in &pairs {
                t = t
                    .debit(&accounts[d], Layer::Settled, V::amount(amount))
                    .credit(&accounts[c], Layer::Settled, V::amount(amount));
            }
            if closing_credit {
                t = t.flags(TransferFlags::CLOSING_CREDIT);
            }
            let t = t.build();
            // Now and then limited to the accounts whose bits are set.
            let in_set = |i: usize| named.is_none_or(|bits| bits >> i & 1 == 1);
            let authority = match named {
                None => owners_in(mask),
                Some(_) => owners_in(mask)
                    .limited_to((0..IN_USD).filter(|&i| in_set(i)).map(|i| accounts[i].id)),
            };
            let index = |e: &Entry<V>| accounts.iter().position(|a| a.id == e.account_id).unwrap();
            let acts_for = |e: &Entry<V>| {
                let a = book.account(e.account_id);
                authority.holds(&a.owner) && in_set(index(e))
            };
            let allowed = t.entries.iter().all(|e| {
                let a = book.account(e.account_id);
                let refuses = a.flags.contains(AccountFlags::CREDITS_NEED_OWNER);
                !owner_needed(e.direction, a.normal_balance, closing_credit, refuses) || acts_for(e)
            }) && t.entries.iter().any(acts_for);

            let status = book.apply(vec![(t, authority)])[0].status;

            let expected = if allowed {
                EventStatus::Created
            } else {
                EventStatus::Unauthorized
            };
            prop_assert_eq!(status, expected);
            Ok(())
        },
    );
}

/// F25's two attacks, with any accomplices but the victim: a credit
/// that drains a debit-normal account, and a debit of one that
/// fabricates a deposit.
fn the_two_f25_attacks_fail_without_the_victim<V: Model>() {
    let strategy = (1..1_000u64, 2..IN_USD - 1, 0..32u8);
    check(128, strategy, |(amount, beneficiary, mask)| {
        let (mut book, accounts) = universe::<V>(false);
        let (cash, mallory_asset) = (&accounts[0], &accounts[5]);
        let accomplices = owners_in(mask);
        let authority = Authority::of(accomplices.owners().iter().copied().filter(|o| *o != BANK));
        let drain = book.pay(mallory_asset, cash, amount);
        let deposit = book.pay(cash, &accounts[beneficiary], amount);

        let results = book.apply(vec![(drain, authority.clone()), (deposit, authority)]);

        prop_assert_eq!(statuses(&results), vec![EventStatus::Unauthorized; 2]);
        prop_assert_eq!(book.net(cash.id, Layer::Settled), 0);
        Ok(())
    });
}

/// Before a reservation expires only its payee posts or voids it; at
/// or after expiry it cannot be posted, and its payer, its payee or the
/// host voids it.
fn finalization_follows_the_payee_until_expiry<V: Model>() {
    let strategy = (
        (0..IN_USD, 2..5usize, 1..500u64, any::<bool>()),
        (0..64u8, 1..1_000u64, 0..2_000u64),
    );
    check(
        512,
        strategy,
        |((payer, payee, amount, post), (mask, timeout, delay))| {
            let (mut book, accounts) = universe::<V>(false);
            let pending = book
                .builder()
                .debit(&accounts[payer], Layer::Pending, V::amount(amount))
                .credit(&accounts[payee], Layer::Pending, V::amount(amount))
                .flags(TransferFlags::PENDING)
                .timeout(timeout)
                .build();
            let flag = if post {
                TransferFlags::POST_PENDING_TRANSFER
            } else {
                TransferFlags::VOID_PENDING_TRANSFER
            };
            let finalize = book.finalize(pending.id, flag);
            // Bit 5 is the host marker.
            let authority = if mask >> 5 & 1 == 1 {
                owners_in(mask).with_host()
            } else {
                owners_in(mask)
            };
            let holds = |i: usize| authority.holds(&accounts[i].owner);
            let expected = if delay < timeout {
                if holds(payee) {
                    EventStatus::Created
                } else {
                    EventStatus::Unauthorized
                }
            } else if post {
                EventStatus::PendingTransferExpired
            } else if authority.is_host() || holds(payee) || holds(payer) {
                EventStatus::Created
            } else {
                EventStatus::Unauthorized
            };

            let created_at = book.tick();
            let created = book.apply_at(vec![(pending, everyone())], created_at);
            let finalized = book.apply_at(vec![(finalize, authority)], created_at + delay);

            prop_assert_eq!(created[0].status, EventStatus::Created);
            prop_assert_eq!(finalized[0].status, expected);
            Ok(())
        },
    );
}

// ----- determinism -----

fn the_same_batch_on_the_same_state_gives_the_same_bytes<V: Model>() {
    let strategy = prop::collection::vec((ops(), any::<bool>()), 1..12);
    check(48, strategy, |plan| {
        let (mut book, accounts) = universe::<V>(true);
        let mut pendings = Vec::new();
        let mut events = Vec::new();
        for (op, linked) in &plan {
            if let Some(t) = operation(&mut book, &accounts, &pendings, op) {
                if t.flags.contains(TransferFlags::PENDING) {
                    pendings.push(t.id);
                }
                let mut t = t;
                if *linked {
                    t.flags = t.flags | TransferFlags::LINKED;
                }
                events.push((t, everyone()));
            }
        }
        let mut twin = book.clone();

        let ours = book.apply(events.clone());
        let theirs = twin.apply(events);

        prop_assert_eq!(&ours, &theirs);
        let rows = |b: &Book<V>| -> Vec<Vec<u8>> {
            let accounts = b.ledger.accounts.values().map(codec::to_bytes);
            accounts
                .chain(b.ledger.transfers.values().map(codec::to_bytes))
                .collect()
        };
        prop_assert_eq!(rows(&book), rows(&twin));
        prop_assert_eq!(&book.ledger.pending_statuses, &twin.ledger.pending_statuses);
        prop_assert_eq!(&book.ledger.voided, &twin.ledger.voided);
        prop_assert_eq!(&book.ledger.external_ids, &twin.ledger.external_ids);
        Ok(())
    });
}

// ----- malformed input -----

fn arbitrary_bytes_never_panic_the_kernel<V: Model>() {
    check(256, prop::collection::vec(any::<u8>(), 0..512), |bytes| {
        let (mut book, _) = universe::<V>(true);
        if let Some(t) = codec::from_bytes::<Transfer<V>>(&bytes) {
            // What decodes re-encodes to the same bytes.
            prop_assert_eq!(&codec::to_bytes(&t), &bytes);
            let _ = book.apply(vec![(t, everyone().with_host())]);
        }
        if let Some(a) = codec::from_bytes::<Account<V>>(&bytes) {
            prop_assert_eq!(&codec::to_bytes(&a), &bytes);
            let ts = book.tick();
            let _ = apply_account_creations(
                &mut book.ledger,
                &[Authorized::new(a, by(&[REGISTRAR]))],
                ts,
            );
        }
        Ok(())
    });
}

/// Transfers with every field random, ids drawn from a small pool so
/// they meet stored rows, amounts up to `u64::MAX`.
fn wild<V: Model>(
    accounts: &[Account<V>],
) -> impl Strategy<Value = (Transfer<V>, u8, bool)> + use<V> {
    let ids: Vec<AccountId> = accounts
        .iter()
        .map(|a| a.id)
        .chain([AccountId::ZERO])
        .collect();
    let id16 = prop::sample::select(vec![[0u8; 16], [1; 16], [2; 16], [0xFF; 16]]);
    let entry = (
        prop::sample::select(ids),
        any::<bool>(),
        0..2u8,
        any::<u64>(),
        prop::sample::select(vec![USD, EUR, 0]),
        0..3u16,
    )
        .prop_map(|(account_id, debit, l, amount, ledger, code)| Entry {
            account_id,
            direction: if debit {
                Direction::Debit
            } else {
                Direction::Credit
            },
            layer: layer(l),
            amount: V::amount(amount),
            ledger,
            code,
        });
    (
        id16.clone(),
        prop::option::of(id16.clone()),
        prop::option::of(id16),
        any::<u16>(),
        prop::sample::select(vec![0u64, 1, u64::MAX]),
        prop::collection::vec(entry, 0..5),
        any::<u8>(),
        any::<bool>(),
    )
        .prop_map(
            |(id, void_of, pending_id, flags, timestamp, entries, mask, host)| {
                let t = Transfer {
                    id: TransferId(id),
                    journal_id: JOURNAL,
                    void_of: void_of.map(TransferId),
                    pending_id: pending_id.map(TransferId),
                    flags: TransferFlags(flags),
                    timestamp,
                    entries,
                    ..Transfer::default()
                };
                (t, mask, host)
            },
        )
}

fn wild_transfers_get_a_status_never_a_panic<V: Model>() {
    let (_, accounts) = universe::<V>(true);
    let strategy = prop::collection::vec(wild::<V>(&accounts), 1..8);
    check(256, strategy, |events| {
        let (mut book, _) = universe::<V>(true);
        let events: Vec<(Transfer<V>, Authority)> = events
            .into_iter()
            .map(|(t, mask, host)| {
                let authority = owners_in(mask);
                (
                    t,
                    if host {
                        authority.with_host()
                    } else {
                        authority
                    },
                )
            })
            .collect();
        for (t, _) in &events {
            prop_assert_eq!(codec::from_bytes(&codec::to_bytes(t)), Some(t.clone()));
        }
        for r in book.apply(events) {
            prop_assert_eq!(r.timestamp != 0, r.status == EventStatus::Created);
        }
        Ok(())
    });
}

spec!(
    zero_sum_holds_per_currency_and_layer,
    flagged_nets_never_fall_below_zero,
    the_two_phase_lifecycle_matches_its_reference,
    a_void_undoes_its_original_exactly_once,
    chains_commit_or_roll_back_whole,
    the_authority_rule_holds_for_any_shape_and_authority,
    the_two_f25_attacks_fail_without_the_victim,
    finalization_follows_the_payee_until_expiry,
    the_same_batch_on_the_same_state_gives_the_same_bytes,
    arbitrary_bytes_never_panic_the_kernel,
    wild_transfers_get_a_status_never_a_panic,
);

#[test]
fn empty_and_truncated_bytes_do_not_decode() {
    assert_eq!(codec::from_bytes::<Transfer<Value>>(&[]), None);
    let bytes = codec::to_bytes(&Transfer::<Value>::default());
    assert_eq!(
        codec::from_bytes::<Transfer<Value>>(&bytes[..bytes.len() - 1]),
        None
    );
    assert_eq!(
        codec::from_bytes::<Transfer<Value>>(&bytes),
        Some(Transfer::default())
    );
}
