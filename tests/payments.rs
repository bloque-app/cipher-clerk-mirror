//! Payments between two spaces, each a ledger of its own: the
//! pseudo-accounts that carry them, both halves' transfers, the
//! message's encoding, and deduplication through the external-id set.

#![cfg(feature = "helpers")]

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use proptest::prelude::*;

use cipher_clerk::codec::{self, Record, Tagged};
use cipher_clerk::conventions::{INCOMING, OUTGOING, client_external_id};
use cipher_clerk::payment::{self, PaymentError};
use cipher_clerk::prelude::*;

mod spaces;
use spaces::*;

/// Space A with Alice holding 1000, space B with Bob's empty wallet,
/// each peered with the other in USD.
struct Pair {
    a: Space,
    b: Space,
    alice: Account<Value>,
    bob: Account<Value>,
    a_outgoing: Account<Value>,
    b_incoming: Account<Value>,
}

fn pair() -> Pair {
    let mut a = Space::new(SPACE_A);
    let mut b = Space::new(SPACE_B);
    let alice = a.funded(ALICE, USD, 1_000);
    let bob = b.open(BOB, Direction::Credit, USD);
    let (a_outgoing, _) = a.peer_with(SPACE_B, USD);
    let (_, b_incoming) = b.peer_with(SPACE_A, USD);
    Pair {
        a,
        b,
        alice,
        bob,
        a_outgoing,
        b_incoming,
    }
}

impl Pair {
    /// A's half of a payment of `amount` from Alice to Bob, under
    /// `sequence`.
    fn send(&mut self, sequence: u64, amount: u64) -> (Transfer<Value>, Payment) {
        let id = self.a.fresh();
        payment::send(
            SPACE_A,
            sequence,
            &self.alice,
            &self.a_outgoing,
            self.bob.id,
            Value(amount),
            id,
        )
        .unwrap()
    }

    /// B's half of `message`.
    fn receive(&mut self, message: &Payment) -> Transfer<Value> {
        let id = self.b.fresh();
        payment::receive(SPACE_B, SPACE_A, message, &self.b_incoming, &self.bob, id).unwrap()
    }
}

#[test]
fn a_payment_moves_its_amount_from_one_space_to_another() {
    let mut p = pair();
    let (sent, message) = p.send(1, 250);
    assert_eq!(
        p.a.apply(sent.clone(), &[ALICE, OPERATOR]),
        EventStatus::Created
    );

    // The message crosses as bytes.
    let delivered: Payment = codec::from_bytes(&codec::to_bytes(&message)).unwrap();
    let received = p.receive(&delivered);
    assert_eq!(
        p.b.apply(received.clone(), &[OPERATOR]),
        EventStatus::Created
    );

    assert_eq!(
        message,
        Payment {
            from_space: SPACE_A,
            to_space: SPACE_B,
            sequence: 1,
            currency: USD,
            amount: Value(250),
            recipient: p.bob.id,
        }
    );
    assert_eq!(p.a.account(p.alice.id).net(Layer::Settled), 750);
    assert_eq!(p.a.account(p.a_outgoing.id).net(Layer::Settled), 250);
    assert_eq!(p.b.account(p.b_incoming.id).net(Layer::Settled), 250);
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 250);
    // Both halves carry the payment's external id.
    assert_eq!(sent.external_id, Some(message.external_id()));
    assert_eq!(received.external_id, Some(message.external_id()));
}

#[test]
fn a_payment_is_credited_once_per_sequence() {
    let mut p = pair();
    let (sent, message) = p.send(7, 100);
    assert_eq!(p.a.apply(sent, &[ALICE, OPERATOR]), EventStatus::Created);
    let first = p.receive(&message);
    let again = p.receive(&message);
    // The same sequence with another amount is the same payment.
    let altered = p.receive(&Payment {
        amount: Value(900),
        ..message
    });
    let next = p.receive(&Payment {
        sequence: 8,
        ..message
    });

    let statuses = [first, again, altered, next].map(|t| p.b.apply(t, &[OPERATOR]));

    assert_eq!(
        statuses,
        [
            EventStatus::Created,
            EventStatus::ExternalIdAlreadyUsed,
            EventStatus::ExternalIdAlreadyUsed,
            EventStatus::Created,
        ]
    );
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 200);
}

#[test]
fn a_replayed_transfer_and_a_reused_sequence_are_refused() {
    let mut p = pair();
    let (sent, message) = p.send(1, 100);
    assert_eq!(
        p.a.apply(sent.clone(), &[ALICE, OPERATOR]),
        EventStatus::Created
    );
    let received = p.receive(&message);
    assert_eq!(
        p.b.apply(received.clone(), &[OPERATOR]),
        EventStatus::Created
    );

    // The same transfers again, byte for byte.
    assert_eq!(
        p.a.apply(sent, &[ALICE, OPERATOR]),
        EventStatus::TransferIdAlreadyExists
    );
    assert_eq!(
        p.b.apply(received, &[OPERATOR]),
        EventStatus::TransferIdAlreadyExists
    );
    // A cannot send a second payment under a sequence it used.
    let (reused, _) = p.send(1, 50);
    assert_eq!(
        p.a.apply(reused, &[ALICE, OPERATOR]),
        EventStatus::ExternalIdAlreadyUsed
    );
    assert_eq!(p.a.account(p.alice.id).net(Layer::Settled), 900);
    assert_eq!(p.b.account(p.bob.id).net(Layer::Settled), 100);
}

#[test]
fn a_payment_from_a_space_other_than_its_sender_is_refused() {
    let mut p = pair();
    // Space C delivers a message claiming to come from A: B would debit
    // what A owes it and credit Bob on A's account.
    let forged = Payment {
        from_space: SPACE_A,
        to_space: SPACE_B,
        sequence: 1,
        currency: USD,
        amount: Value(100),
        recipient: p.bob.id,
    };
    let id = p.b.fresh();

    assert_eq!(
        payment::receive(SPACE_B, SPACE_C, &forged, &p.b_incoming, &p.bob, id),
        Err(PaymentError::NotFromSender)
    );
    let received = payment::receive(SPACE_B, SPACE_A, &forged, &p.b_incoming, &p.bob, id);
    assert!(received.is_ok());
    assert_eq!(p.b.account(p.b_incoming.id).net(Layer::Settled), 0);
}

#[test]
fn only_a_payment_credits_what_a_space_owes_its_peer() {
    let mut p = pair();
    // Alice credits `outgoing_to(B)` with a plain transfer, outside any
    // payment: A's window would exceed B's with nothing to match it.
    let stray = TransferBuilder::new(p.a.fresh(), p.a.journal)
        .debit(&p.alice, Layer::Settled, Value(10))
        .credit(&p.a_outgoing, Layer::Settled, Value(10))
        .build();
    let (sent, _) = p.send(1, 10);

    assert_eq!(p.a.apply(stray, &[ALICE]), EventStatus::Unauthorized);
    // The payment's own transfer needs the operator too, which the agent
    // gives beside the message.
    assert_eq!(p.a.apply(sent.clone(), &[ALICE]), EventStatus::Unauthorized);
    assert_eq!(p.a.apply(sent, &[ALICE, OPERATOR]), EventStatus::Created);
    assert_eq!(p.a.account(p.a_outgoing.id).net(Layer::Settled), 10);
}

#[test]
fn a_payment_for_another_space_is_refused() {
    let mut p = pair();
    let (_, message) = p.send(1, 100);
    let mut c = Space::new(SPACE_C);
    let carol = c.open(BOB, Direction::Credit, USD);
    let (_, c_incoming) = c.peer_with(SPACE_A, USD);
    let id = c.fresh();

    assert_eq!(
        payment::receive(SPACE_C, SPACE_A, &message, &c_incoming, &carol, id),
        Err(PaymentError::ForAnotherSpace)
    );
    let to_itself = Payment {
        from_space: SPACE_B,
        ..message
    };
    assert_eq!(
        payment::receive(SPACE_B, SPACE_B, &to_itself, &p.b_incoming, &p.bob, id),
        Err(PaymentError::SameSpace)
    );
}

#[test]
fn each_half_names_the_pseudo_accounts_and_currency_it_moves_through() {
    let mut p = pair();
    let (_, message) = p.send(1, 100);
    let b_outgoing =
        p.b.account(PseudoAccount::outgoing_to(p.b.journal, SPACE_A, USD).id());
    let (_, b_incoming_eur) = p.b.peer_with(SPACE_A, EUR);
    let (_, b_incoming_from_c) = p.b.peer_with(SPACE_C, USD);
    let bob_eur = p.b.open(BOB, Direction::Credit, EUR);
    let id = p.b.fresh();
    let receive = |incoming: &Account<Value>, recipient: &Account<Value>, message: &Payment| {
        payment::receive(SPACE_B, SPACE_A, message, incoming, recipient, id)
    };

    for incoming in [&b_outgoing, &b_incoming_eur, &b_incoming_from_c, &p.bob] {
        assert_eq!(
            receive(incoming, &p.bob, &message),
            Err(PaymentError::WrongPseudoAccount)
        );
    }
    assert_eq!(
        receive(&p.b_incoming, &bob_eur, &message),
        Err(PaymentError::WrongRecipient)
    );
    let to_bob_eur = Payment {
        recipient: bob_eur.id,
        ..message
    };
    assert_eq!(
        receive(&p.b_incoming, &bob_eur, &to_bob_eur),
        Err(PaymentError::CurrencyMismatch)
    );
    let nothing = Payment {
        amount: Value(0),
        ..message
    };
    assert_eq!(
        receive(&p.b_incoming, &p.bob, &nothing),
        Err(PaymentError::ZeroAmount)
    );

    // The sending half reads its destination and currency from the
    // outgoing row.
    let a_incoming =
        p.a.account(PseudoAccount::incoming_from(p.a.journal, SPACE_B, USD).id());
    let alice_eur = p.a.funded(ALICE, EUR, 10);
    let send = |payer: &Account<Value>, outgoing: &Account<Value>, amount| {
        payment::send(SPACE_A, 2, payer, outgoing, p.bob.id, Value(amount), id)
    };
    assert_eq!(
        send(&p.alice, &a_incoming, 10).map(|(_, m)| m),
        Err(PaymentError::WrongPseudoAccount)
    );
    assert_eq!(
        send(&alice_eur, &p.a_outgoing, 10).map(|(_, m)| m),
        Err(PaymentError::CurrencyMismatch)
    );
    assert_eq!(
        send(&p.alice, &p.a_outgoing, 0).map(|(_, m)| m),
        Err(PaymentError::ZeroAmount)
    );
}

#[test]
fn pseudo_accounts_are_neither_payer_nor_recipient() {
    let mut p = pair();
    let id = p.a.fresh();
    // A payer that is a pseudo-account would pay out of nothing: the
    // operator's authority the agent adds covers it.
    let a_incoming =
        p.a.account(PseudoAccount::incoming_from(p.a.journal, SPACE_B, USD).id());
    for payer in [&a_incoming, &p.a_outgoing] {
        assert_eq!(
            payment::send(SPACE_A, 1, payer, &p.a_outgoing, p.bob.id, Value(7), id).map(|(_, m)| m),
            Err(PaymentError::PseudoAccountAsParty)
        );
    }

    // A recipient that is one of B's pseudo-accounts would move B's side
    // of the pair while A's moves too, and the windows would never
    // reconcile again.
    let b_outgoing =
        p.b.account(PseudoAccount::outgoing_to(p.b.journal, SPACE_A, USD).id());
    for recipient in [&b_outgoing, &p.b_incoming] {
        let (_, message) = payment::send(
            SPACE_A,
            2,
            &p.alice,
            &p.a_outgoing,
            recipient.id,
            Value(50),
            id,
        )
        .unwrap();
        assert_eq!(
            payment::receive(SPACE_B, SPACE_A, &message, &p.b_incoming, recipient, id),
            Err(PaymentError::PseudoAccountAsParty)
        );
    }
}

#[test]
fn the_recipient_takes_a_push() {
    let mut p = pair();
    let refusing = Account::new(p.b.fresh(), p.b.journal, BOB, USD, 1u16, Direction::Credit)
        .with_flags(AccountFlags::CREDITS_NEED_OWNER);
    let refusing = p.b.create(refusing);
    // A debit-normal account: crediting it lowers an asset, which only
    // its owner may agree to.
    let asset = p.b.open(OPERATOR, Direction::Debit, USD);
    let id = p.b.fresh();
    for recipient in [&refusing, &asset] {
        let (_, message) = payment::send(
            SPACE_A,
            1,
            &p.alice,
            &p.a_outgoing,
            recipient.id,
            Value(5),
            id,
        )
        .unwrap();
        assert_eq!(
            payment::receive(SPACE_B, SPACE_A, &message, &p.b_incoming, recipient, id),
            Err(PaymentError::RecipientRefusesPushes)
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever the amount, currency and sequence, the message and both
    /// halves carry them exactly, and both ledgers move by the amount.
    #[test]
    fn amounts_and_currency_are_carried_exactly(
        amount in 1..=u64::MAX,
        currency in 1..=u32::MAX,
        sequence in any::<u64>(),
    ) {
        let mut a = Space::new(SPACE_A);
        let mut b = Space::new(SPACE_B);
        let alice = a.funded(ALICE, currency, amount);
        let bob = b.open(BOB, Direction::Credit, currency);
        let (outgoing, _) = a.peer_with(SPACE_B, currency);
        let (_, incoming) = b.peer_with(SPACE_A, currency);
        let id = a.fresh();
        let (sent, message) =
            payment::send(SPACE_A, sequence, &alice, &outgoing, bob.id, Value(amount), id).unwrap();
        let delivered: Payment = codec::from_bytes(&codec::to_bytes(&message)).unwrap();
        prop_assert_eq!(delivered, message);
        let id = b.fresh();
        let received =
            payment::receive(SPACE_B, SPACE_A, &delivered, &incoming, &bob, id).unwrap();

        for e in sent.entries.iter().chain(&received.entries) {
            prop_assert_eq!(e.amount, Value(amount));
            prop_assert_eq!(e.ledger, currency);
        }
        prop_assert_eq!((message.sequence, message.currency), (sequence, currency));
        prop_assert_eq!(a.apply(sent, &[ALICE, OPERATOR]), EventStatus::Created);
        prop_assert_eq!(b.apply(received, &[OPERATOR]), EventStatus::Created);
        prop_assert_eq!(a.account(alice.id).net(Layer::Settled), 0);
        prop_assert_eq!(a.account(outgoing.id).net(Layer::Settled), i128::from(amount));
        prop_assert_eq!(b.account(incoming.id).net(Layer::Settled), i128::from(amount));
        prop_assert_eq!(b.account(bob.id).net(Layer::Settled), i128::from(amount));
    }
}

#[test]
fn each_journal_holds_its_own_pair_with_a_peer() {
    let mut p = pair();
    let second = p.a.add_journal();
    let dave = p.a.funded_in(second, BOB, USD, 50);
    // The same peer and currency in another journal: another id.
    let (outgoing_2, incoming_2) = p.a.peer_in(second, SPACE_B, USD);
    assert_ne!(outgoing_2.id, p.a_outgoing.id);
    assert_ne!(
        incoming_2.id,
        PseudoAccount::incoming_from(p.a.journal, SPACE_B, USD).id()
    );
    let id = p.a.fresh();
    let send = |outgoing: &Account<Value>| {
        payment::send(SPACE_A, 9, &dave, outgoing, p.bob.id, Value(5), id)
    };

    // A payer pays through its own journal's pair.
    assert_eq!(
        send(&p.a_outgoing).map(|(_, m)| m),
        Err(PaymentError::WrongPseudoAccount)
    );
    let (sent, _) = send(&outgoing_2).unwrap();
    assert_eq!(p.a.apply(sent, &[BOB, OPERATOR]), EventStatus::Created);
    assert_eq!(p.a.account(outgoing_2.id).net(Layer::Settled), 5);
}

#[test]
fn a_pseudo_account_is_read_back_and_a_decoy_is_not() {
    let outgoing = PseudoAccount::outgoing_to(JournalId([1; 16]), SPACE_B, USD);
    let row: Account<Value> = outgoing.open(OPERATOR);
    assert_eq!(
        (row.code, row.normal_balance, row.user_data, row.ledger),
        (OUTGOING, Direction::Credit, SPACE_B, USD)
    );
    assert_eq!(row.flags, AccountFlags::CREDITS_NEED_OWNER);
    assert_eq!(PseudoAccount::of(&row), Some(outgoing));
    let incoming: Account<Value> =
        PseudoAccount::incoming_from(JournalId([1; 16]), SPACE_B, USD).open(OPERATOR);
    assert_eq!(
        (incoming.code, incoming.normal_balance),
        (INCOMING, Direction::Debit)
    );

    // Its id, its normal side, its code and its flag must all agree with
    // what it claims, and its id with its journal.
    let decoys = [
        Account {
            journal_id: JournalId([2; 16]),
            ..row.clone()
        },
        Account {
            flags: AccountFlags::NONE,
            ..row.clone()
        },
        Account {
            id: AccountId([9; 16]),
            ..row.clone()
        },
        Account {
            normal_balance: Direction::Debit,
            ..row.clone()
        },
        Account {
            code: INCOMING,
            ..row.clone()
        },
        Account {
            user_data: SPACE_C,
            ..row.clone()
        },
        Account {
            ledger: EUR,
            ..row.clone()
        },
        Account { code: 1, ..row },
    ];
    for decoy in &decoys {
        assert_eq!(PseudoAccount::of(decoy), None);
    }
}

fn blake2b_256(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_payment_and_its_ids_are_pinned() {
    let message = Payment {
        from_space: SPACE_A,
        to_space: SPACE_B,
        sequence: 0x0102_0304,
        currency: USD,
        amount: Value(250),
        recipient: AccountId([0x11; 16]),
    };
    let expected = [
        "01".to_string(),          // version
        "a0".repeat(32),           // from space
        "b0".repeat(32),           // to space
        "0403020100000000".into(), // sequence
        "48030000".into(),         // currency 840
        "fa00000000000000".into(), // amount 250
        "11".repeat(16),           // recipient
    ]
    .concat();
    assert_eq!(hex(&codec::to_bytes(&message)), expected);
    assert_eq!(Payment::VERSION, 1);
    assert_eq!(
        codec::tagged(&message),
        [
            b"cipher-clerk/payment".as_slice(),
            &codec::to_bytes(&message)
        ]
        .concat()
    );
    assert_eq!(<Payment as Tagged>::DOMAIN, b"cipher-clerk/payment");
    let mut other = codec::to_bytes(&message);
    other[0] = 2;
    assert_eq!(codec::from_bytes::<Payment>(&other), None);

    // The external id: the spaces and the sequence, hashed under the
    // payments' domain.
    let id = blake2b_256(
        b"cipher-clerk/external-id/payment",
        &[&SPACE_A, &SPACE_B, &0x0102_0304u64.to_le_bytes()],
    );
    assert_eq!(message.external_id(), ExternalId(id));
    assert_eq!(
        hex(&id),
        "1278342abd43cc51e8627b96432b24dc575605885ef6583fbf9f8eb42c00be20"
    );

    // A pseudo-account's id: the first 16 bytes of its flow's code, its
    // journal, its peer and its currency, hashed.
    let journal = JournalId([0x22; 16]);
    let pseudo = blake2b_256(
        b"cipher-clerk/pseudo-account-id",
        &[
            &OUTGOING.to_le_bytes(),
            &journal.0,
            &SPACE_B,
            &USD.to_le_bytes(),
        ],
    );
    let id = PseudoAccount::outgoing_to(journal, SPACE_B, USD).id();
    assert_eq!(id.0, pseudo[..16]);
    assert_eq!(hex(&id.0), "d30d7f4dae8f8776f35a0cd49dd1e7c0");

    // A client's key, under a domain of its own.
    let key = [0x42; 32];
    let client = blake2b_256(b"cipher-clerk/external-id/client", &[&ALICE, &key]);
    assert_eq!(client_external_id(&ALICE, &key), ExternalId(client));
    assert_eq!(
        hex(&client),
        "5217ba760abd8b9d1dc0550f3c6f038e737346e0c21b4846b62ecd9d46451ff0"
    );
}

#[test]
fn a_client_key_never_meets_a_payment_or_another_client() {
    let message = Payment {
        from_space: SPACE_A,
        to_space: SPACE_B,
        sequence: 1,
        currency: USD,
        amount: Value(1),
        recipient: AccountId([1; 16]),
    };
    let key = message.external_id().0;
    assert_ne!(client_external_id(&ALICE, &key), message.external_id());
    assert_ne!(
        client_external_id(&ALICE, &key),
        client_external_id(&BOB, &key)
    );
}
