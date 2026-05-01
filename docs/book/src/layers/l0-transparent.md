# L0 — Transparent ledger

Default builds. No features required. This is the kernel and the
data types — every higher layer is built on top.

## What L0 hides

Nothing. Account identifiers are public. Transfer entries are
public. Balances are public. Anyone reading the `LedgerState` can
reconstruct who paid whom, when, and how much.

What L0 *does* protect is **integrity**: every state transition is
signed and verified, every double-entry sums to zero per
`(ledger, layer)`, the registrar gates account creation, and the
kernel emits a closed `EventResult` taxonomy that classifies any
rejection.

## The data model

Three primary record types. All `rkyv`-archived for stable wire
bytes; all defined in [`cipher_clerk::types`].

**[`Journal`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.Journal.html)** — the unit of accounting scope. One
journal, one set of accounts, one registrar. Journals never
transact with each other directly; cross-journal flows happen
through cross-clerk vouchers (covered later).

**[`Account`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.Account.html)** — identity (`AccountId`), authority
(`AuthKey`), accounting metadata (`ledger`, `code`,
`normal_balance`), kernel-honored flags (`AccountFlags`), and the
running [`BalancePair`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.BalancePair.html) per balance [`Layer`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/enum.Layer.html).

**[`Transfer`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.Transfer.html)** — the kernel's unit of work. Carries 2..N
[`Entry`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.Entry.html)s, each pointing at one account on one
`(direction, layer)`. Plus signatures, `external_id` for
idempotency, optional `correlation_id` for chaining, and
`TransferFlags` controlling kernel behavior.

## The three balance layers

Every account holds three independent `BalancePair`s, one per
[`Layer`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/enum.Layer.html):

- **`Settled`** — finalized, spendable balance. The default.
- **`Pending`** — reserved for a two-phase transfer; not spendable
  until `POST_PENDING_TRANSFER` lands.
- **`Encumbrance`** — collateral / hold; reserved by off-kernel
  logic, never auto-released.

The kernel enforces zero-sum **per `(ledger, layer)` independently**.
A two-phase transfer (Pending) doesn't have to balance against a
Settled-layer transfer; they're separate accounting universes.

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

Two-phase is built into the kernel; you don't compose it from
primitives.

## Linked chains

A transfer can carry [`TransferFlags::LINKED`](https://docs.rs/cipher-clerk/latest/cipher_clerk/types/struct.TransferFlags.html). A run of linked
transfers in one batch is atomic: if any one fails, the kernel
rolls back the whole chain and reports each failed event with
`EventStatus::LinkedEventFailed`.

## What you'd want next

L0 is fully usable as-is — it's a real double-entry ledger with
integrity proofs. But "everyone sees everything" rules out a lot of
real applications. The next layer hides amount values without
changing this data model: balances are still a `BalancePair`, but
the inner [`Amount`](https://docs.rs/cipher-clerk/latest/cipher_clerk/crypto/struct.Amount.html) is a Pedersen commitment instead of a
plaintext integer.

→ [L1: Hidden amounts](l1-amounts.md)
