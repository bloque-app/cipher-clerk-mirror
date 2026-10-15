//! Settlement between two spaces: window statements computed from each
//! space's pseudo-account rows at two anchors, and the bilateral check
//! that pairs them.

#![cfg(all(feature = "helpers", feature = "settlement"))]

use proptest::prelude::*;

use cipher_clerk::codec::{self, Record, Tagged};
use cipher_clerk::payment;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::{Reads, ReconcileError, WindowError, reconcile, window};

mod spaces;
use spaces::*;

/// Two spaces peered in USD, each with a funded user and an empty one.
struct Peers {
    a: Space,
    b: Space,
    alice: Account<Value>,
    bob: Account<Value>,
    sequences: [u64; 2],
}

fn peers() -> Peers {
    let mut p = unpeered();
    p.a.peer_with(SPACE_B, USD);
    p.b.peer_with(SPACE_A, USD);
    p
}

/// The same, with no pseudo-accounts yet.
fn unpeered() -> Peers {
    let mut a = Space::new(SPACE_A);
    let mut b = Space::new(SPACE_B);
    let alice = a.funded(ALICE, USD, 1_000_000);
    let bob = b.funded(BOB, USD, 1_000_000);
    Peers {
        a,
        b,
        alice,
        bob,
        sequences: [0, 0],
    }
}

fn anchor(window: u64) -> Anchor {
    Anchor {
        window,
        root: [window as u8; 32],
    }
}

impl Peers {
    /// Alice pays Bob `amount` when `a_to_b`, Bob pays Alice otherwise;
    /// the receiving half is applied only when `delivered`. Returns the
    /// message.
    fn pay(&mut self, a_to_b: bool, amount: u64, delivered: bool) -> Payment {
        let message = self.send(a_to_b, amount);
        if delivered {
            self.deliver(&message);
        }
        message
    }

    fn send(&mut self, a_to_b: bool, amount: u64) -> Payment {
        let (from, payer, peer, recipient, slot) = if a_to_b {
            (&mut self.a, &self.alice, SPACE_B, self.bob.id, 0)
        } else {
            (&mut self.b, &self.bob, SPACE_A, self.alice.id, 1)
        };
        self.sequences[slot] += 1;
        let outgoing = from.account(PseudoAccount::outgoing_to(from.journal, peer, USD).id());
        let id = from.fresh();
        let (sent, message) = payment::send(
            from.id,
            self.sequences[slot],
            payer,
            &outgoing,
            recipient,
            Value(amount),
            id,
        )
        .unwrap();
        assert_eq!(
            from.apply(sent, &[payer.owner, OPERATOR]),
            EventStatus::Created
        );
        message
    }

    fn deliver(&mut self, message: &Payment) {
        let (to, recipient) = if message.to_space == SPACE_B {
            (&mut self.b, &self.bob)
        } else {
            (&mut self.a, &self.alice)
        };
        let pseudo = PseudoAccount::incoming_from(to.journal, message.from_space, USD);
        let incoming = to.account(pseudo.id());
        let recipient = to.account(recipient.id);
        let id = to.fresh();
        let received = payment::receive(
            to.id,
            message.from_space,
            message,
            &incoming,
            &recipient,
            id,
        )
        .unwrap();
        assert_eq!(to.apply(received, &[OPERATOR]), EventStatus::Created);
    }

    /// Both spaces' rows, as each host reads them at an anchor.
    fn read(&self) -> [Vec<Account<Value>>; 2] {
        [
            self.a.rows_with(SPACE_B, USD),
            self.b.rows_with(SPACE_A, USD),
        ]
    }
}

/// What a host hands `window`: each row at `anchor_j` with its row at
/// `anchor_i`, `None` where it read the account as absent there.
fn reads(at_i: &[Account<Value>], at_j: &[Account<Value>]) -> Vec<Reads> {
    at_j.iter()
        .map(|row| Reads {
            at_i: at_i.iter().find(|r| r.id == row.id).cloned(),
            at_j: row.clone(),
        })
        .collect()
}

/// Both spaces' statements for the window from `i` to `j`.
fn statements(
    i: u64,
    at_i: &[Vec<Account<Value>>; 2],
    j: u64,
    at_j: &[Vec<Account<Value>>; 2],
) -> (NetFlow, NetFlow) {
    let a = window(SPACE_A, anchor(i), anchor(j), &reads(&at_i[0], &at_j[0])).unwrap();
    let b = window(SPACE_B, anchor(i), anchor(j), &reads(&at_i[1], &at_j[1])).unwrap();
    (a, b)
}

#[test]
fn a_window_nets_the_payments_between_its_anchors() {
    let mut p = peers();
    // Before the window opens: not counted.
    p.pay(true, 500, true);
    let at_1 = p.read();
    p.pay(true, 100, true);
    p.pay(false, 30, true);
    p.pay(true, 7, true);
    let at_2 = p.read();

    let (a, b) = statements(1, &at_1, 2, &at_2);

    assert_eq!(
        a,
        NetFlow {
            from_space: SPACE_A,
            to_space: SPACE_B,
            currency: USD,
            anchor_i: anchor(1),
            anchor_j: anchor(2),
            net: 77,
        }
    );
    assert_eq!((b.from_space, b.to_space, b.net), (SPACE_B, SPACE_A, -77));
    assert_eq!(reconcile(&a, &b), Ok(()));
    assert_eq!(reconcile(&b, &a), Ok(()));
    // The rows may come in either order.
    let mut reversed = reads(&at_1[0], &at_2[0]);
    reversed.reverse();
    assert_eq!(window(SPACE_A, anchor(1), anchor(2), &reversed), Ok(a));
}

#[test]
fn a_payment_in_flight_settles_in_the_wider_window() {
    let mut p = peers();
    let at_1 = p.read();
    p.pay(true, 40, true);
    let in_flight = p.pay(true, 60, false);
    let at_2 = p.read();
    p.deliver(&in_flight);
    let at_3 = p.read();

    // A's window counts the payment it sent; B's has not credited it.
    let (a, b) = statements(1, &at_1, 2, &at_2);
    assert_eq!((a.net, b.net), (100, -40));
    assert_eq!(reconcile(&a, &b), Err(ReconcileError::NetsDoNotCancel));
    // Once B credits it, the window from the same start reconciles.
    let (a, b) = statements(1, &at_1, 3, &at_3);
    assert_eq!((a.net, b.net), (100, -100));
    assert_eq!(reconcile(&a, &b), Ok(()));
}

#[test]
fn a_window_sums_every_journal_with_the_peer() {
    let mut p = peers();
    let second = p.a.add_journal();
    let dave = p.a.funded_in(second, ALICE, USD, 1_000);
    let (outgoing_2, _) = p.a.peer_in(second, SPACE_B, USD);
    let at_1 = p.read();
    p.pay(true, 100, true);
    // Dave pays Bob from A's second journal.
    let id = p.a.fresh();
    let (sent, message) =
        payment::send(SPACE_A, 50, &dave, &outgoing_2, p.bob.id, Value(30), id).unwrap();
    assert_eq!(p.a.apply(sent, &[ALICE, OPERATOR]), EventStatus::Created);
    p.deliver(&message);
    let at_2 = p.read();

    let (a, b) = statements(1, &at_1, 2, &at_2);
    assert_eq!((a.net, b.net), (130, -130));
    assert_eq!(reconcile(&a, &b), Ok(()));

    // A host that leaves a journal out understates, and B's statement
    // refuses to pair with it.
    let first_only = |rows: &[Account<Value>]| -> Vec<Account<Value>> {
        rows.iter()
            .filter(|r| r.journal_id == p.a.journal)
            .cloned()
            .collect()
    };
    let partial = window(
        SPACE_A,
        anchor(1),
        anchor(2),
        &reads(&first_only(&at_1[0]), &first_only(&at_2[0])),
    )
    .unwrap();
    assert_eq!(partial.net, 100);
    assert_eq!(
        reconcile(&partial, &b),
        Err(ReconcileError::NetsDoNotCancel)
    );
}

#[test]
fn a_pair_created_inside_the_window_counts_from_zero() {
    let mut p = peers();
    p.pay(true, 500, true);
    let at_1 = p.read();
    // A opens a second journal and its pair with B after anchor 1, and
    // Dave pays Bob through it.
    let second = p.a.add_journal();
    let dave = p.a.funded_in(second, ALICE, USD, 1_000);
    let (outgoing_2, _) = p.a.peer_in(second, SPACE_B, USD);
    p.pay(true, 100, true);
    let id = p.a.fresh();
    let (sent, message) =
        payment::send(SPACE_A, 50, &dave, &outgoing_2, p.bob.id, Value(30), id).unwrap();
    assert_eq!(p.a.apply(sent, &[ALICE, OPERATOR]), EventStatus::Created);
    p.deliver(&message);
    let at_2 = p.read();
    p.pay(true, 5, true);
    let at_3 = p.read();

    // The new pair is read as absent at anchor 1, and counts in full.
    let pair_absent: Vec<_> = reads(&at_1[0], &at_2[0])
        .into_iter()
        .filter(|r| r.at_j.journal_id == second)
        .collect();
    assert_eq!(pair_absent.len(), 2);
    assert!(pair_absent.iter().all(|r| r.at_i.is_none()));
    let (a, b) = statements(1, &at_1, 2, &at_2);
    assert_eq!((a.net, b.net), (130, -130));
    assert_eq!(reconcile(&a, &b), Ok(()));
    // The next window counts only what it moved after anchor 2.
    let (next_a, next_b) = statements(2, &at_2, 3, &at_3);
    assert_eq!((next_a.net, next_b.net), (5, -5));
    assert_eq!(reconcile(&next_a, &next_b), Ok(()));

    // Left out of the window it was created in, Dave's payment would
    // count in no window: from anchor 2 on it is in the pair's baseline.
    let without_it: Vec<_> = reads(&at_1[0], &at_2[0])
        .into_iter()
        .filter(|r| r.at_j.journal_id != second)
        .collect();
    let without_it = window(SPACE_A, anchor(1), anchor(2), &without_it).unwrap();
    assert_eq!(without_it.net, 100);
    assert_eq!(
        reconcile(&without_it, &b),
        Err(ReconcileError::NetsDoNotCancel)
    );
}

#[test]
fn a_lone_half_counts() {
    let mut p = unpeered();
    // A only ever pays B, so it holds `outgoing_to(B)` alone; B opens
    // `incoming_from(A)` alone, on its first receipt, inside the window.
    p.a.open_pseudo(PseudoAccount::outgoing_to(p.a.journal, SPACE_B, USD));
    let at_1 = p.read();
    assert_eq!((at_1[0].len(), at_1[1].len()), (1, 0));
    let first = p.send(true, 70);
    p.b.open_pseudo(PseudoAccount::incoming_from(p.b.journal, SPACE_A, USD));
    p.deliver(&first);
    p.pay(true, 5, true);
    let at_2 = p.read();
    p.pay(true, 10, true);
    let at_3 = p.read();

    // Each twin, absent at both anchors, contributes nothing.
    let (a, b) = statements(1, &at_1, 2, &at_2);
    assert_eq!((a.net, b.net), (75, -75));
    assert_eq!(reconcile(&a, &b), Ok(()));
    let (a, b) = statements(2, &at_2, 3, &at_3);
    assert_eq!((a.net, b.net), (10, -10));
    assert_eq!(reconcile(&a, &b), Ok(()));
    // An empty window states nothing.
    assert_eq!(
        window(SPACE_B, anchor(1), anchor(2), &reads(&at_1[1], &at_1[1])),
        Err(WindowError::NoRows)
    );
}

#[test]
fn an_absence_claimed_for_a_row_that_exists_is_the_hosts_to_witness() {
    let mut p = peers();
    p.pay(true, 500, true);
    let at_1 = p.read();
    p.pay(true, 100, true);
    let at_2 = p.read();
    let (_, b) = statements(1, &at_1, 2, &at_2);

    // A host that claims A's `outgoing_to(B)` absent at anchor 1, where
    // it held 500, counts the 500 again. The library cannot tell the
    // claim from a proof: the host proves every absence against the
    // anchor's root. B's statement refuses to pair with it.
    let mut lied = reads(&at_1[0], &at_2[0]);
    for read in &mut lied {
        if read.at_j.code == cipher_clerk::conventions::OUTGOING {
            read.at_i = None;
        }
    }
    let a = window(SPACE_A, anchor(1), anchor(2), &lied).unwrap();
    assert_eq!(a.net, 600);
    assert_eq!(reconcile(&a, &b), Err(ReconcileError::NetsDoNotCancel));
}

#[test]
fn a_window_refuses_rows_that_disagree() {
    let mut p = peers();
    let at_1 = p.read();
    p.pay(true, 10, true);
    let rows = p.a.rows_with(SPACE_B, USD);
    let (outgoing, incoming) = (rows[0].clone(), rows[1].clone());
    let (_, from_c) = p.a.peer_with(SPACE_C, USD);
    let (_, in_eur) = p.a.peer_with(SPACE_B, EUR);
    let decoy = Account {
        id: AccountId([9; 16]),
        ..incoming.clone()
    };
    let older = Account {
        timestamp: 0,
        ..outgoing.clone()
    };
    let reowned = Account {
        owner: ALICE,
        ..outgoing.clone()
    };
    let at_i = &at_1[0];
    let at = |rows: &[&Account<Value>]| rows.iter().map(|a| (*a).clone()).collect::<Vec<_>>();
    let refused = |rows_at_j: Vec<Account<Value>>| {
        window(SPACE_A, anchor(1), anchor(2), &reads(at_i, &rows_at_j)).map(|n| n.net)
    };

    assert_eq!(
        refused(at(&[&outgoing, &from_c])),
        Err(WindowError::RowsDisagree)
    );
    assert_eq!(
        refused(at(&[&outgoing, &in_eur])),
        Err(WindowError::RowsDisagree)
    );
    assert_eq!(
        refused(at(&[&outgoing, &outgoing, &incoming])),
        Err(WindowError::RowRepeated)
    );
    assert_eq!(
        refused(at(&[&outgoing, &decoy])),
        Err(WindowError::NotAPseudoAccount)
    );
    assert_eq!(
        refused(at(&[&outgoing, &p.alice])),
        Err(WindowError::NotAPseudoAccount)
    );
    assert_eq!(
        refused(at(&[&older, &incoming])),
        Err(WindowError::RowsOutOfOrder)
    );
    assert_eq!(
        refused(at(&[&reowned, &incoming])),
        Err(WindowError::RowsDisagree)
    );
    assert_eq!(refused(at(&[&outgoing, &incoming])), Ok(10));
    assert_eq!(refused(Vec::new()), Err(WindowError::NoRows));

    // A read at `anchor_i` must be of the same account, and a
    // pseudo-account.
    let crossed = [
        Reads {
            at_i: Some(at_i[1].clone()),
            at_j: outgoing.clone(),
        },
        Reads {
            at_i: Some(at_i[0].clone()),
            at_j: incoming.clone(),
        },
    ];
    assert_eq!(
        window(SPACE_A, anchor(1), anchor(2), &crossed),
        Err(WindowError::RowsDisagree)
    );
    let decoy_at_i = [Reads {
        at_i: Some(Account {
            id: AccountId([9; 16]),
            ..at_i[0].clone()
        }),
        at_j: outgoing.clone(),
    }];
    assert_eq!(
        window(SPACE_A, anchor(1), anchor(2), &decoy_at_i),
        Err(WindowError::NotAPseudoAccount)
    );

    // The anchors must close later windows, and the peer be another
    // space.
    let both = reads(at_i, &at(&[&outgoing, &incoming]));
    for (i, j) in [(2, 2), (2, 1)] {
        assert_eq!(
            window(SPACE_A, anchor(i), anchor(j), &both),
            Err(WindowError::AnchorsOutOfOrder)
        );
    }
    let mut own = Space::new(SPACE_A);
    own.peer_with(SPACE_A, USD);
    let rows = own.rows_with(SPACE_A, USD);
    assert_eq!(
        window(SPACE_A, anchor(1), anchor(2), &reads(&rows, &rows)),
        Err(WindowError::SameSpace)
    );
}

#[test]
fn reconcile_refuses_statements_that_do_not_pair() {
    let mut p = peers();
    let at_1 = p.read();
    p.pay(true, 25, true);
    let at_2 = p.read();
    let (a, b) = statements(1, &at_1, 2, &at_2);

    let cases = [
        (
            NetFlow {
                from_space: SPACE_C,
                ..b
            },
            ReconcileError::SpacesDoNotPair,
        ),
        (
            NetFlow {
                to_space: SPACE_C,
                ..b
            },
            ReconcileError::SpacesDoNotPair,
        ),
        (
            NetFlow { currency: EUR, ..b },
            ReconcileError::CurrencyMismatch,
        ),
        (
            NetFlow {
                anchor_i: anchor(0),
                ..b
            },
            ReconcileError::WindowsDisagree,
        ),
        (
            NetFlow {
                anchor_j: anchor(3),
                ..b
            },
            ReconcileError::WindowsDisagree,
        ),
        (NetFlow { net: -24, ..b }, ReconcileError::NetsDoNotCancel),
    ];
    for (other, error) in cases {
        assert_eq!(reconcile(&a, &other), Err(error));
    }
    // A statement naming one space twice, or anchors out of order,
    // pairs with nothing; a sum past i128 does not cancel.
    let looped = NetFlow {
        to_space: SPACE_A,
        ..a
    };
    assert_eq!(
        reconcile(&looped, &looped),
        Err(ReconcileError::SpacesDoNotPair)
    );
    let backwards = |n: NetFlow| NetFlow {
        anchor_i: n.anchor_j,
        anchor_j: n.anchor_i,
        ..n
    };
    assert_eq!(
        reconcile(&backwards(a), &backwards(b)),
        Err(ReconcileError::WindowsDisagree)
    );
    let huge = |n: NetFlow, net| NetFlow { net, ..n };
    assert_eq!(
        reconcile(&huge(a, i128::MAX), &huge(b, i128::MAX)),
        Err(ReconcileError::NetsDoNotCancel)
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_net_flow_is_pinned() {
    let flow = NetFlow {
        from_space: SPACE_A,
        to_space: SPACE_B,
        currency: USD,
        anchor_i: Anchor {
            window: 7,
            root: [0x77; 32],
        },
        anchor_j: Anchor {
            window: 8,
            root: [0x88; 32],
        },
        net: -2,
    };
    let expected = [
        "01".to_string(),                 // version
        "a0".repeat(32),                  // from space
        "b0".repeat(32),                  // to space
        "48030000".into(),                // currency 840
        "0700000000000000".into(),        // anchor i: window 7
        "77".repeat(32),                  //   its root
        "0800000000000000".into(),        // anchor j: window 8
        "88".repeat(32),                  //   its root
        format!("fe{}", "ff".repeat(15)), // net -2, two's complement
    ]
    .concat();
    assert_eq!(hex(&codec::to_bytes(&flow)), expected);
    assert_eq!(NetFlow::VERSION, 1);
    assert_eq!(<NetFlow as Tagged>::DOMAIN, b"cipher-clerk/net-flow");
    assert_eq!(
        codec::tagged(&flow),
        [b"cipher-clerk/net-flow".as_slice(), &codec::to_bytes(&flow)].concat()
    );
    assert_eq!(codec::from_bytes(&codec::to_bytes(&flow)), Some(flow));
    let mut other = codec::to_bytes(&flow);
    other[0] = 2;
    assert_eq!(codec::from_bytes::<NetFlow>(&other), None);
    let bytes = codec::to_bytes(&flow);
    assert_eq!(
        codec::from_bytes::<NetFlow>(&bytes[..bytes.len() - 1]),
        None
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Payments both ways, every one delivered before the next anchor:
    /// each window's statements reconcile, and A's net is what A's
    /// payers sent less what A's recipients received in it.
    #[test]
    fn every_delivered_window_reconciles(
        windows in prop::collection::vec(
            prop::collection::vec((any::<bool>(), 1..10_000u64), 0..6),
            1..5,
        ),
    ) {
        let mut p = peers();
        let mut reads = vec![p.read()];
        let mut sums = Vec::new();
        for payments in &windows {
            let mut net = 0i128;
            for &(a_to_b, amount) in payments {
                p.pay(a_to_b, amount, true);
                net += if a_to_b { 1 } else { -1 } * i128::from(amount);
            }
            reads.push(p.read());
            sums.push(net);
        }
        for i in 0..windows.len() {
            for j in i + 1..=windows.len() {
                let (a, b) = statements(i as u64, &reads[i], j as u64, &reads[j]);
                prop_assert_eq!(a.net, sums[i..j].iter().sum::<i128>());
                prop_assert_eq!(reconcile(&a, &b), Ok(()));
            }
        }
    }
}
