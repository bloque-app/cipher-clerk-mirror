# Embedding cipher-clerk

The library is `no_std + alloc` with no I/O, no clock, and no
global state. Embedding it means providing three things:

1. A **storage layer** that implements `LedgerState`.
2. An **authority** per event: the owners the caller proved it holds,
   and whether the event is a system input.
3. A **driver** that calls `apply_batch` with batches of events and a
   timestamp.

The driver can be a single-process binary or an agent inside a
larger system, such as a VOS agent.

## Storage: `LedgerState`

```rust,ignore
pub trait LedgerState {
    type Value: ValueModel;
    fn get_account(&self, id: &AccountId) -> Option<Account<Self::Value>>;
    fn put_account(&mut self, account: Account<Self::Value>);
    fn get_transfer(&self, id: &TransferId) -> Option<Transfer<Self::Value>>;
    fn put_transfer(&mut self, transfer: Transfer<Self::Value>);
    fn get_journal(&self, id: &JournalId) -> Option<Journal>;
    // ... the bookkeeping sets: external ids, voided transfers,
    // pending statuses ...
}
```

The `helpers` feature provides `MemLedger`, the in-memory reference
store. Real deployments implement `LedgerState` against their own
maps, storing each record as its canonical `Codec` row, which leads
with its version byte, and a `Marker` row for a member of a set.
Every access is a point read or write on one key, so a host can
witness what a batch touched; roots and proofs over the state are the host's. A read
the host cannot serve must abort the step, never answer `None`.

## Authority

```rust,ignore
let authority = Authority::of([caller_identity, role_id]);   // the ids the caller holds
let system = Authority::of([operator]).with_host();          // a host-only input, such as IMPORTED
let app = Authority::of([owner]).limited_to([wallet.id]);    // a grant naming one account
let event = Authorized::new(transfer, authority);
```

Under VOS the host builds it from the logged origin and its roles or
grants. A standalone host can build it from Schnorr signatures with
the `signatures` feature: `Signed::sign_with(transfer, &[&key], &mut rng).authorize()`.
The kernel checks it against the rule: every entry needs its
account's owner, except a credit to a credit-normal account.

## Driver

The two entry points are:

```rust,ignore
pub fn apply_batch<S: LedgerState>(
    state: &mut S,
    events: &[TransferEvent<S::Value>],
    batch_timestamp: u64,
) -> Vec<EventResult>;

pub fn apply_account_creations<S: LedgerState>(
    state: &mut S,
    events: &[Authorized<Account<S::Value>>],
    batch_timestamp: u64,
) -> Vec<EventResult>;
```

Both are pure: no I/O, no clock, no randomness, no signature checks,
no curve arithmetic. Same inputs produce the same outputs byte for
byte, so every replica that applies a batch reaches the same state.

## Feature flags recap

| Feature | What it adds | Use when |
|---|---|---|
| `helpers` | `MemLedger` | Tests, showcase, CLI |
| `signatures` | `Signed` → `Authority` | Standalone hosts with keys |
| `signing` | `Keypair`, `SecretKey`, `sign()` | Off-kernel signers |
| `viewing-keys` | Key hierarchy, ECDH envelopes | Note delivery |
| `notes` | Shielded pool, nullifiers | L2 graph privacy (prototype) |
| `fmd-experimental` | Fuzzy Message Detection | L3 metadata |
| `stealth-experimental` | Diversifier-based addresses | L3 payee |
| `settlement` | `window`, `reconcile` | Settlement statements between spaces |
| `transport` | rkyv derives on the records | Transports that speak rkyv |

## Constraints

- **No clock reads.** The kernel takes a `batch_timestamp` from the
  driver and derives strictly-monotonic per-event timestamps. Source
  it from a trusted clock (block timestamp, host-attested system
  time).
- **No randomness inside the kernel.** Ids and keys are drawn
  outside it.
- **No async inside `apply_batch`.** The kernel is synchronous and
  pure. If storage is async, load and decode outside the call.
