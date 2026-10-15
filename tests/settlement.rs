//! Settlement between two spaces: window statements computed from each
//! space's pseudo-account rows at two anchors, and the bilateral check
//! that pairs them.

#![cfg(all(feature = "helpers", feature = "settlement"))]

use proptest::prelude::*;

use cipher_clerk::codec::{self, Record, Tagged};
use cipher_clerk::payment;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::{ReconcileError, WindowError, reconcile, window};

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
    let mut a = Space::new(SPACE_A);
    let mut b = Space::new(SPACE_B);
    let alice = a.funded(ALICE, USD, 1_000_000);
    let bob = b.funded(BOB, USD, 1_000_000);
    a.peer_with(SPACE_B, USD);
    b.peer_with(SPACE_A, USD);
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

/// Both spaces' statements for the window from `i` to `j`.
fn statements(
    i: u64,
    at_i: &[Vec<Account<Value>>; 2],
    j: u64,
    at_j: &[Vec<Account<Value>>; 2],
) -> (NetFlow, NetFlow) {
    let a = window(SPACE_A, anchor(i), &at_i[0], anchor(j), &at_j[0]).unwrap();
    let b = window(SPACE_B, anchor(i), &at_i[1], anchor(j), &at_j[1]).unwrap();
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
    let reversed: Vec<_> = at_2[0].iter().rev().cloned().collect();
    assert_eq!(
        window(SPACE_A, anchor(1), &at_1[0], anchor(2), &reversed),
        Ok(a)
    );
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
    let (outgoing_2, incoming_2) = p.a.peer_in(second, SPACE_B, USD);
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
        &first_only(&at_1[0]),
        anchor(2),
        &first_only(&at_2[0]),
    )
    .unwrap();
    assert_eq!(partial.net, 100);
    assert_eq!(
        reconcile(&partial, &b),
        Err(ReconcileError::NetsDoNotCancel)
    );
    // Each journal's pair is whole, and the same at both anchors.
    let without = |rows: &[Account<Value>], id: AccountId| -> Vec<Account<Value>> {
        rows.iter().filter(|r| r.id != id).cloned().collect()
    };
    let half_pair = without(&at_2[0], incoming_2.id);
    assert_eq!(
        window(SPACE_A, anchor(1), &at_1[0], anchor(2), &half_pair),
        Err(WindowError::RowsIncomplete)
    );
    let one_journal_later = first_only(&at_2[0]);
    assert_eq!(
        window(SPACE_A, anchor(1), &at_1[0], anchor(2), &one_journal_later),
        Err(WindowError::RowsIncomplete)
    );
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
        window(SPACE_A, anchor(1), at_i, anchor(2), &rows_at_j).map(|n| n.net)
    };

    assert_eq!(
        refused(at(&[&outgoing, &from_c])),
        Err(WindowError::RowsDisagree)
    );
    assert_eq!(
        refused(at(&[&outgoing, &in_eur])),
        Err(WindowError::RowsDisagree)
    );
    assert_eq!(refused(at(&[&outgoing])), Err(WindowError::RowsIncomplete));
    assert_eq!(
        refused(at(&[&outgoing, &outgoing, &incoming])),
        Err(WindowError::RowsIncomplete)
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
    // Rows that disagree with each other at the first anchor too.
    let mixed = at(&[&outgoing, &from_c]);
    assert_eq!(
        window(SPACE_A, anchor(1), &mixed, anchor(2), &mixed),
        Err(WindowError::RowsDisagree)
    );

    // The anchors must close later windows, and the peer be another
    // space.
    let at_j = at(&[&outgoing, &incoming]);
    for (i, j) in [(2, 2), (2, 1)] {
        assert_eq!(
            window(SPACE_A, anchor(i), at_i, anchor(j), &at_j),
            Err(WindowError::AnchorsOutOfOrder)
        );
    }
    let mut own = Space::new(SPACE_A);
    own.peer_with(SPACE_A, USD);
    let rows = own.rows_with(SPACE_A, USD);
    assert_eq!(
        window(SPACE_A, anchor(1), &rows, anchor(2), &rows),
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
