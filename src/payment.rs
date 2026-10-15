//! Payments between spaces.
//!
//! Space A's payer pays a recipient in space B:
//! 1. A applies [`send`]'s transfer, which debits the payer and credits
//!    A's `outgoing_to(B)` pseudo-account, and hands B the [`Payment`]
//!    message beside it, on the agent-pair transport that
//!    authenticates A.
//! 2. B applies [`receive`]'s transfer on receipt, which debits B's
//!    `incoming_from(A)` and credits the recipient, under the
//!    operator's authority.
//! 3. B trusts A until the window settles (`settlement`): the two
//!    spaces' windows over their pseudo-accounts net the sum.
//!
//! **Deduplication.** Both transfers carry the payment's external id,
//! derived from `(from_space, to_space, sequence)`. B's external-id set
//! therefore refuses a second delivery of a payment
//! (`ExternalIdAlreadyUsed`), and A's refuses a second payment under a
//! sequence it already sent. The host keeps clients out of that
//! namespace by deriving their own keys through
//! `conventions::client_external_id`.
//!
//! **What B checks:** the payment comes from the space the transport
//! authenticated as its sender, is addressed to B, and credits the
//! account it names in its currency, from the sender's pseudo-account.
//! A message whose `from_space` is not its sender is refused, so a third
//! space cannot make B debit `incoming_from(A)`.
//!
//! **Pseudo-accounts are the space's side only.** Both halves run under
//! the operator's authority, which owns every pseudo-account, so the
//! payer and the recipient must be accounts a payment can move without
//! it: a payer that is a pseudo-account would pay out of nothing, and a
//! recipient that is one would move the pair's window on one side only.
//! B credits only an account that takes a push (credit-normal, not
//! refusing pushes), as the recipient's owner gives no authority.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec::{self, Codec, Record, Tagged};
use crate::conventions::{Flow, PseudoAccount};
use crate::crypto::blake2b_256;
use crate::ids::{AccountId, ExternalId, SpaceId, TransferId};
use crate::kernel::{Value, needs_owner};
use crate::types::{Account, Direction, Entry, Layer, Transfer};

/// Domain tag of a payment's external id.
pub const PAYMENT_EXTERNAL_ID_DOMAIN: &[u8] = b"cipher-clerk/external-id/payment";

/// A payment message from one space to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payment {
    pub from_space: SpaceId,
    pub to_space: SpaceId,
    /// The sender's sequence for payments to `to_space`: never reused.
    pub sequence: u64,
    /// The `ledger` id of the currency moved.
    pub currency: u32,
    pub amount: Value,
    /// The account credited in `to_space`.
    pub recipient: AccountId,
}

/// A message between spaces.
impl Record for Payment {
    const VERSION: u8 = 1;
}

/// Hashed or signed by a transport that authenticates it.
impl Tagged for Payment {
    const DOMAIN: &'static [u8] = b"cipher-clerk/payment";
}

/// The version, then the fields in declaration order.
impl Codec for Payment {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.from_space.encode(out);
        self.to_space.encode(out);
        self.sequence.encode(out);
        self.currency.encode(out);
        self.amount.encode(out);
        self.recipient.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(Payment {
            from_space: Codec::decode(input)?,
            to_space: Codec::decode(input)?,
            sequence: Codec::decode(input)?,
            currency: Codec::decode(input)?,
            amount: Codec::decode(input)?,
            recipient: Codec::decode(input)?,
        })
    }
}

impl Payment {
    /// The external id both halves carry: a hash of the spaces and the
    /// sequence, so it repeats exactly when `(from_space, to_space,
    /// sequence)` does, whatever else the message says.
    pub fn external_id(&self) -> ExternalId {
        ExternalId(blake2b_256(
            PAYMENT_EXTERNAL_ID_DOMAIN,
            &[
                &self.from_space,
                &self.to_space,
                &self.sequence.to_le_bytes(),
            ],
        ))
    }
}

/// Why a half of a payment could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentError {
    /// The payment names a source other than the space the transport
    /// authenticated as its sender.
    NotFromSender,
    /// The payment is addressed to another space.
    ForAnotherSpace,
    /// The payment's source and destination are the same space.
    SameSpace,
    /// The pseudo-account row is not the one the payment moves through:
    /// not a pseudo-account, the other flow, another peer, or another
    /// journal than its payer's or recipient's.
    WrongPseudoAccount,
    /// An account's currency differs from the payment's.
    CurrencyMismatch,
    /// The payer or the recipient is a pseudo-account, which only the
    /// space's side of a payment moves.
    PseudoAccountAsParty,
    /// The recipient takes no push: it is debit-normal, or its credits
    /// need its owner, whose authority B's half does not carry.
    RecipientRefusesPushes,
    /// The recipient row is not the account the payment names.
    WrongRecipient,
    /// A payment of nothing.
    ZeroAmount,
}

/// Space `here`'s half of a payment: the transfer that debits `payer`
/// and credits `outgoing`, this space's `outgoing_to` pseudo-account
/// for the destination, and the message to send beside it.
///
/// The destination and the currency come from the `outgoing` row. The
/// transfer needs the payer's authority and the operator's, since
/// `outgoing_to` refuses pushes: the agent gives the operator's when it
/// sends the message. That authority covers every account the operator
/// owns, so `payer` must be the client's own account: a pseudo-account
/// is refused here, and any other operator account is the agent's to
/// refuse.
pub fn send(
    here: SpaceId,
    sequence: u64,
    payer: &Account<Value>,
    outgoing: &Account<Value>,
    recipient: AccountId,
    amount: Value,
    transfer_id: TransferId,
) -> Result<(Transfer<Value>, Payment), PaymentError> {
    let pseudo = PseudoAccount::of(outgoing)
        .filter(|p| p.flow == Flow::Outgoing && p.journal == payer.journal_id)
        .ok_or(PaymentError::WrongPseudoAccount)?;
    if PseudoAccount::of(payer).is_some() {
        return Err(PaymentError::PseudoAccountAsParty);
    }
    let payment = Payment {
        from_space: here,
        to_space: pseudo.peer,
        sequence,
        currency: pseudo.currency,
        amount,
        recipient,
    };
    check(&payment)?;
    if payer.ledger != payment.currency {
        return Err(PaymentError::CurrencyMismatch);
    }
    let transfer = moving(&payment, transfer_id, payer, outgoing);
    Ok((transfer, payment))
}

/// Space `here`'s half of a payment it received from `sender`, the
/// space the transport authenticated: the transfer that debits
/// `incoming`, its `incoming_from(sender)` pseudo-account in the
/// recipient's journal, and credits `recipient`, which must take a
/// push. Applied under the operator's authority, it is refused as
/// `ExternalIdAlreadyUsed` if the payment was credited before.
pub fn receive(
    here: SpaceId,
    sender: SpaceId,
    payment: &Payment,
    incoming: &Account<Value>,
    recipient: &Account<Value>,
    transfer_id: TransferId,
) -> Result<Transfer<Value>, PaymentError> {
    if payment.from_space != sender {
        return Err(PaymentError::NotFromSender);
    }
    if payment.to_space != here {
        return Err(PaymentError::ForAnotherSpace);
    }
    check(payment)?;
    let expected =
        PseudoAccount::incoming_from(recipient.journal_id, payment.from_space, payment.currency);
    if PseudoAccount::of(incoming) != Some(expected) {
        return Err(PaymentError::WrongPseudoAccount);
    }
    if recipient.id != payment.recipient {
        return Err(PaymentError::WrongRecipient);
    }
    if PseudoAccount::of(recipient).is_some() {
        return Err(PaymentError::PseudoAccountAsParty);
    }
    if needs_owner(Direction::Credit, recipient, false) {
        return Err(PaymentError::RecipientRefusesPushes);
    }
    if recipient.ledger != payment.currency {
        return Err(PaymentError::CurrencyMismatch);
    }
    Ok(moving(payment, transfer_id, incoming, recipient))
}

/// What either half requires of the message itself.
fn check(payment: &Payment) -> Result<(), PaymentError> {
    if payment.from_space == payment.to_space {
        return Err(PaymentError::SameSpace);
    }
    if payment.amount == Value(0) {
        return Err(PaymentError::ZeroAmount);
    }
    Ok(())
}

/// The transfer moving the payment's amount from `debited` to
/// `credited` on the Settled layer, under the payment's external id.
fn moving(
    payment: &Payment,
    id: TransferId,
    debited: &Account<Value>,
    credited: &Account<Value>,
) -> Transfer<Value> {
    let entries = vec![
        Entry::on(debited, Direction::Debit, Layer::Settled, payment.amount),
        Entry::on(credited, Direction::Credit, Layer::Settled, payment.amount),
    ];
    Transfer::draft(id, debited.journal_id, entries).with_external_id(payment.external_id())
}
