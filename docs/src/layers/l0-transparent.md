# L0 — Transparent ledger

The base layer. No features required. This is the kernel and the
data types every higher layer is built on.

## What L0 hides

Nothing. Account identifiers, transfer entries, and balances are
all plain: anyone who reads the `LedgerState` (under VOS, the space's
operators) can reconstruct who paid whom, when, and how much.

What L0 protects is **integrity**: every state transition is
authorized by the owners it touches, every double-entry sums to zero
per `(ledger, layer)`, the registrar gates account creation, and the
kernel reports a typed `EventResult` for every transfer.

## The data model

Three primary record types in `cipher_clerk::types`, generic over the
value model (`Value` for plain amounts):

**`Journal`** — the unit of accounting scope. One journal holds one
set of accounts and one registrar. Journals do not transact with
each other directly.

**`Account`** — identity (`AccountId`), its `owner`, accounting
metadata (`ledger`, `code`, `normal_balance`), kernel-honored flags
(`AccountFlags`), and a running `BalancePair` per balance `Layer`.

**`Transfer`** — the kernel's unit of work. Carries two or more
`Entry`s, each pointing at one account on one `(direction, layer)`,
plus `external_id` for idempotency, an optional `correlation_id` for
chaining, and `TransferFlags` controlling kernel behavior. Its
authority travels beside it, as `Authorized<Transfer<V>>`.

## Who must agree

Every entry needs its account owner's authority, except a credit to
a credit-normal account, a push payment its owner need not accept.
So issuance needs the bank, a payment between wallets needs only the
payer, and a withdrawal needs the user and the bank. The host builds
an `Authority` per event; the kernel never checks a signature.

## The two balance layers

Every account holds two independent `BalancePair`s, one per `Layer`:

- **Settled** — finalized balance. The default.
- **Pending** — reservations of two-phase transfers, until posted or
  voided. Only a `PENDING` transfer writes it.

The kernel enforces zero-sum per `(ledger, layer)` independently. On
an account flagged `BALANCE_MUST_NOT_BE_NEGATIVE`, a reservation on
its reducing side **holds** its amount: what the account can spend is
its Settled net less those holds, and that never falls below zero.
Collateral is an account of its own, or a reservation; a parallel
book is another `ledger`.

## A two-phase example

```rust,ignore
// Alice reserves $100 for a merchant: a debit of her wallet and a
// credit of the merchant's, both on Pending, under Alice's authority.
// The host chooses each transfer's id.
let reserve = Transfer::builder(reserve_id, journal)
    .debit(&alice_wallet, Layer::Pending, Value(100))
    .credit(&merchant, Layer::Pending, Value(100))
    .flags(TransferFlags::PENDING)
    .timeout(ONE_DAY) // in the units of the host's timestamps
    .build();
cipher_clerk::apply_batch(&mut ledger, &[Authorized::new(reserve, Authority::of([alice]))], ts);

// ... time passes ...

// The merchant captures it: the reservation moves to Settled. Posting
// or voiding needs the payee, so the payer cannot claw it back.
let post = Transfer::builder(post_id, journal)
    .finalizing(reserve_id)
    .flags(TransferFlags::POST_PENDING_TRANSFER)
    .build(); // no entries: the kernel derives them
cipher_clerk::apply_batch(&mut ledger, &[Authorized::new(post, Authority::of([merchant_owner]))], ts2);

// OR the merchant releases it without settling:
// .flags(TransferFlags::VOID_PENDING_TRANSFER)
```

A reservation expires at its timestamp plus its timeout. After that it
can no longer be posted, and Alice, the merchant or the host may void
it, so a payee who never finalizes cannot hold the payer's funds for
ever.

Two-phase is built into the kernel; no need to compose it from
primitives.

## Linked chains

A transfer can carry `TransferFlags::LINKED`. A run of linked
transfers in one batch is atomic: if any one fails, the kernel
rolls back the whole chain and reports each event with
`EventStatus::LinkedEventFailed`.

## Between spaces

A space pays another through its pseudo-accounts: the payer's
transfer credits `outgoing_to(B)` beside a `Payment` message, and B
credits the recipient from `incoming_from(A)` on receipt, once per
sequence. Each space's window statement (`settlement::window`) nets
what it owes the peer between two anchors, and the JAM agent's
`settlement::reconcile` pairs the two statements. The CLI's
[payments between spaces](../cli/spaces.md) runs it end to end, and
[Running inside VOS](../integration/vos.md) says what the host does
around it.

## What's next

L0 is a complete double-entry ledger with integrity guarantees, but
everyone sees everything. Hiding amounts from the operator needs a
confidential value model behind the same seam; it is written up and
postponed.

→ [L1: Hidden amounts](l1-amounts.md)
