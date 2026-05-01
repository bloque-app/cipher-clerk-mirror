# L0 — Transparent ledger

The base layer. No features required. This is the kernel and the
data types every higher layer is built on.

## What L0 hides

Nothing. Account identifiers, transfer entries, and balances are
all public — anyone reading the `LedgerState` can reconstruct who
paid whom, when, and how much.

What L0 protects is **integrity**: every state transition is signed
and verified, every double-entry sums to zero per `(ledger, layer)`,
the registrar gates account creation, and the kernel reports a
typed `EventResult` for every transfer.

## The data model

Three primary record types in `cipher_clerk::types`:

**`Journal`** — the unit of accounting scope. One journal holds one
set of accounts and one registrar. Journals do not transact with
each other directly; cross-journal flows go through cross-clerk
vouchers (covered later).

**`Account`** — identity (`AccountId`), authority (`AuthKey`),
accounting metadata (`ledger`, `code`, `normal_balance`),
kernel-honored flags (`AccountFlags`), and a running `BalancePair`
per balance `Layer`.

**`Transfer`** — the kernel's unit of work. Carries two or more
`Entry`s, each pointing at one account on one `(direction, layer)`.
Plus signatures, `external_id` for idempotency, an optional
`correlation_id` for chaining, and `TransferFlags` controlling
kernel behavior.

## The three balance layers

Every account holds three independent `BalancePair`s, one per
`Layer`:

- **Settled** — finalized, spendable balance. The default.
- **Pending** — reserved for a two-phase transfer; not spendable
  until `POST_PENDING_TRANSFER` lands.
- **Encumbrance** — collateral or hold; reserved by application
  logic, never auto-released.

The kernel enforces zero-sum per `(ledger, layer)` independently.
A two-phase transfer on `Pending` does not have to balance against
the `Settled` layer.

## A two-phase example

```rust,ignore
// Reserve $100 of alice's settled balance under Pending.
let reserve = Transfer::builder(journal)
    .debit(&alice, Layer::Settled, amt)
    .credit(&alice, Layer::Pending, amt)
    .with_flags(TransferFlags::PENDING)
    .signed_with(&[(&alice, &alice_secret)]);

// ... time passes ...

// Promote: cancel the reservation, apply the originally-intended
// debit/credit on Settled.
let promote = Transfer::builder(journal)
    .pending_id(reserve.id)
    .with_flags(TransferFlags::POST_PENDING_TRANSFER)
    .signed_with(&[]); // entries auto-derived

// OR void: cancel without applying.
let void = Transfer::builder(journal)
    .pending_id(reserve.id)
    .with_flags(TransferFlags::VOID_PENDING_TRANSFER)
    .signed_with(&[]);
```

Two-phase is built into the kernel; no need to compose it from
primitives.

## Linked chains

A transfer can carry `TransferFlags::LINKED`. A run of linked
transfers in one batch is atomic: if any one fails, the kernel
rolls back the whole chain and reports each event with
`EventStatus::LinkedEventFailed`.

## What's next

L0 is a complete double-entry ledger with integrity guarantees, but
everyone sees everything. The next layer hides amount values
without changing this data model — balances are still a
`BalancePair`, but the inner `Amount` is a Pedersen commitment
instead of a plaintext integer.

→ [L1: Hidden amounts](l1-amounts.md)
