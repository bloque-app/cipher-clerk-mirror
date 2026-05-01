# Privacy flows — when to use zkpvm

The unifying principle: **zkpvm runs when a state transition needs to
convince a party who doesn't trust the executor.** Within trust
boundaries, regular VOS services run cipher-clerk natively — fast,
cheap, no proofs. Across boundaries, you wrap the relevant operation
in a zkpvm-proven actor that produces a publicly-verifiable claim.

This document is the architectural framing for a multi-clerk,
multi-bank deployment where each clerk has a sovereign vault on a
public chain and many private internal accounts.

## The zkpvm matrix

| Operation | Trust boundary | Runtime |
|---|---|---|
| Internal transfer (X→Y at the same clerk) | clerk-internal | **Native** VOS service |
| Funds-availability query, internal asker | clerk-internal | **Native** — clerk answers yes/no |
| Funds-availability query, external asker | clerk → external | **zkpvm** — disclosure proof |
| Cross-clerk voucher production (debit side) | C1 → C2 | **zkpvm** |
| Cross-clerk voucher consumption (credit side) | local to C2 | **Native** |
| Periodic on-chain settlement | clerks → chain | **zkpvm** — aggregated proof |
| Audit by regulator with viewing key | clerk → regulator | **Native** if regulator trusts the clerk; **zkpvm** if not |

A blunt rule of thumb:

- Same actor, same clerk, same trust domain → never zkpvm. Always native.
- Sender wants to prove something to a receiver who doesn't trust them → zkpvm.
- State transitions that affect public on-chain accounts → zkpvm.
- Anything inside a single VOS service handler → native; the handler is a Rust function.

## Architecture: per-clerk actor topology

```
                  ┌─────────────────────┐
                  │  Wallet / Agent     │
                  └──────────┬──────────┘
                             │ VOS messages (native)
                  ┌──────────▼──────────┐
                  │  ClerkActor         │  ← native; runs cipher-clerk
                  │  (cipher-clerk core)  │    apply_batch on internal
                  │                     │    state.
                  └──┬───────────────┬──┘
                     │               │
                     │               │
          ┌──────────▼──┐     ┌──────▼──────────┐
          │ Disclosure  │     │ Bridge           │
          │ Actor       │     │ Actor            │
          │ (zkpvm)     │     │ (VOS messaging   │
          │             │     │  + zkpvm voucher │
          │ "balance≥V" │     │  production)     │
          │ proofs      │     │                  │
          └─────────────┘     │ talks to peer    │
                              │ clerks' bridges  │
                              └──────┬───────────┘
                                     │
                            ┌────────▼────────────┐
                            │ Settlement Actor    │
                            │ (zkpvm)             │
                            │ aggregates vouchers │
                            │ → chain proof       │
                            └─────────────────────┘
```

- **ClerkActor**: holds the cipher-clerk ledger; runs `apply_batch` on
  internal transfers. 99% of operations terminate here.
- **DisclosureActor**: VOS service whose `#[msg]` handlers wrap small
  apply_batch-shape programs intended for zkpvm proving. Produces
  per-claim proofs on demand.
- **BridgeActor**: routes cross-clerk traffic. Talks to the local
  ClerkActor (for state changes) and to the local DisclosureActor
  (for voucher proofs); communicates with peer clerks' bridges.
- **SettlementActor**: aggregates a window of vouchers and produces a
  chain-bound proof.

## Use case 1 — funds availability

**Internal asker** (same clerk, same VOS node):

```rust
// In an agent or another local actor:
let answer: bool = ctx.ask(clerk_id, &Msg::new("can_pay")
    .with("account", X)
    .with("amount", V)).await.unwrap().as_bool().unwrap();
```

The clerk's handler reads X's balance commitment, opens it via its
own oracle (it knows the value), returns the comparison. ~µs.
**No zkpvm.**

**External asker** (different trust domain):

```rust
// On clerk C, in DisclosureActor:
#[msg]
async fn prove_balance_at_least(
    &self,
    ctx: &mut Context<Self>,
    account: AccountId,
    threshold: u64,
) -> ZkpvmProof {
    // Compose a tiny PVM program that:
    //   1. Reads C_X = current balance commitment (public input)
    //   2. Reads opening (value, blinding) from oracle (private input)
    //   3. Asserts opening_value >= threshold
    //   4. Returns "yes" as public output
    //
    // Trace + prove via zkpvm.
    let prog = build_threshold_program(C_X, threshold);
    let oracle_data = lookup_opening(account);
    zkpvm::prove_program(prog, oracle_data)
}
```

The asker calls `zkpvm::verify(proof, expected_public_inputs)`,
learns one bit. Doesn't learn the balance.

The kernel for this proof is essentially a single
`reveal_and_check + comparison` operation on top of cipher-clerk's
existing crypto primitives.

## Use case 2 — cross-clerk payment (X at C1 → Y at C2, amount A)

### Step 1: local debit at C1 (native)

C1's ClerkActor receives `pay(from=X, to_clerk=C2, to_account=Y, amount=A)`:

```rust
// All inside the VOS service, native:
let amount_commit = oracle.commit(A);  // Com(A, r_internal)

let transfer = Transfer::builder(C1.journal)
    .debit(&X, Layer::Settled, amount_commit)
    .credit(&C1.outgoing_to(C2), Layer::Settled, amount_commit)
    .signed_with(&[(&X, &X_secret)]);

apply_batch(&mut clerk_state, &[transfer], &mut oracle, ts);
```

`outgoing_to(C2)` is a pseudo-account internal to C1 representing
"funds I owe to C2." Standard cipher-clerk; no new primitives needed.

### Step 2: voucher production (zkpvm)

C1's BridgeActor asks DisclosureActor to wrap the debit into a
voucher:

```
Voucher {
  amount_commit:        Amount,           // Com(A, r_v)
  encrypted_blinding:   [u8; ?],          // r_v encrypted to C2's viewing pubkey
  state_root_before:    [u8; 32],         // C1's Merkle root before
  state_root_after:     [u8; 32],         // C1's Merkle root after
  proof:                ZkpvmProof,       // proves the debit
  signature:            Signature,        // C1's clerk-key over the voucher body
}
```

The zkpvm proof's claim:

> *"There exists a sequence of cipher-clerk events and oracle data
> such that running `apply_batch` against the ledger committed by
> `state_root_before` produces a state committed by `state_root_after`
> in which my outgoing-to-C2 pseudo-account's net commitment increased
> by exactly `amount_commit`."*

The voucher then carries the encrypted blinding so C2 can open the
commitment internally — without revealing the value to anyone else.

### Step 3: voucher consumption at C2 (native)

C2's BridgeActor receives the voucher, verifies:
- C1's signature over the voucher body
- `zkpvm::verify(voucher.proof, voucher.state_root_before, voucher.state_root_after, voucher.amount_commit)`
- decrypts `encrypted_blinding` using C2's viewing secret → recovers `r_v`

C2 now has `(amount_commit, r_v)` and knows it equals A. C2 calls its
ClerkActor:

```rust
// Native at C2:
let transfer = Transfer::builder(C2.journal)
    .debit(&C2.incoming_from(C1), Layer::Settled, voucher.amount_commit)
    .credit(&Y, Layer::Settled, voucher.amount_commit)
    .signed_with(&[(&C2.incoming_from(C1), &C2_internal_secret)]);

apply_batch(&mut C2_state, &[transfer], &mut oracle, ts);
```

`incoming_from(C1)` is a pseudo-account at C2. C2 records the voucher
so it shows up in the next settlement window.

### Step 4: settlement on chain (zkpvm)

At the end of a settlement window, each clerk runs SettlementActor:

```
For each peer clerk Cp:
    outgoing_total = sum of all my outgoing_to(Cp) deltas this window
    incoming_total = sum of all my incoming_from(Cp) deltas this window
    net_flow_to_Cp = outgoing_total - incoming_total  // homomorphic, still a commitment
```

SettlementActor produces a single zkpvm proof:

> *"My vault balance went from V_old to V_new. The delta equals
> `Σ_p (outgoing_total_to_p - incoming_total_from_p)`, where each
> summand is consistent with a voucher pair held by both me and the
> peer clerk."*

That proof + the new vault commitment go to the chain. The chain:

1. Verifies each clerk's settlement proof.
2. Runs the standard cipher-clerk per-`(ledger, layer)` zero-sum check
   on the implied inter-vault transfer (every outgoing from Ci must
   match an incoming at Cj, summed over all pairs).
3. Updates vault commitments.

The chain learns: which clerk pairs had net flow this window, and
the net commitments. It does *not* learn individual payment amounts,
who paid whom internally, or any account balances.

This step is itself a cipher-clerk transfer at the chain layer —
the chain has its own LedgerState backing the vault accounts, the
SettlementActor's proof acts as the signature/authorization, and the
inter-vault double-entry zero-sum holds because every peer's outgoing
matches another peer's incoming.

## What cipher-clerk would need to grow

v0.1 gives you the local clerk machinery. Cross-clerk + settlement
needs more, in rough priority order:

### 1. Viewing keys (highest priority)

Already on the open-tracks list; the cross-clerk flow makes it
load-bearing. Specifically:

- Each clerk publishes a per-clerk viewing pubkey on chain (an
  ECDH-compatible Ristretto point).
- Vouchers ECIES-encrypt their blinding to the recipient's viewing
  pubkey.
- Recipient's viewing secret decrypts.

This wants a per-account viewing-key hierarchy too (for selective
disclosure to auditors), but a single per-clerk key is enough for the
inter-clerk flow.

### 2. `Voucher` type and module

A new `mini_clerk::voucher` sub-module (probably feature-gated)
holding the type sketched above plus helpers to build, sign, verify,
and (with viewing key) open vouchers.

### 3. Pseudo-account convention

Each clerk has special accounts: `outgoing_to(C_i)` and
`incoming_from(C_i)` for each peer clerk `C_i`. These are normal
cipher-clerk accounts with a distinguishing flag or code. The
ClerkActor's payment routing pulls/pushes through these as a matter
of policy, not kernel rule.

This doesn't require kernel changes; it's a convention the
ClerkActor/BridgeActor implement on top.

### 4. Disclosure-proof helpers

Small library of common claim shapes that compile to PVM blobs:

- `prove_balance_at_least(account, threshold)`
- `prove_transfer_existed(transfer_id)` (Merkle membership)
- `prove_aggregate_in_window(filter, t1, t2, claim)`

Each of these is a thin wrapper around cipher-clerk's existing kernel
primitives — they're already the right shape; the helper just packages
them as a runnable PVM-target program.

### 5. Settlement aggregation primitives

A function `aggregate_vouchers(window_vouchers) -> SettlementClaim` that
computes per-peer net commitments and produces an apply_batch-shape
program over the inter-vault transfer.

### 6. Real Merkle-rooted `LedgerState::root()`

Currently a stub returning `[0; 32]`. The actor's storage-backed
LedgerState impl needs to compute a Merkle root over accounts +
transfers + side-indexes so vouchers can reference it as a state
commitment. blake2b-precompile-friendly.

## Cost picture for a realistic deployment

Numbers below assume the Ristretto scalar-mul precompile lands; otherwise multiply zkpvm costs by ~1000×.

Per-clerk per-day, rough estimates:

| Volume | Native ops | zkpvm proofs | Notes |
|---|---|---|---|
| 10K internal transfers | 10K × ~100 µs = 1 s | 0 | trivially fast |
| 1K cross-clerk payments | 1K × ~100 µs = 0.1 s for local debits | 1K voucher proofs | proof cost dominates |
| 100 disclosure queries from external askers | 100 × ~100 µs reads | 100 disclosure proofs | bursty |
| 1 settlement per day | sum of voucher commitments | 1 settlement proof | aggregate-of-aggregates |

Per-clerk zkpvm budget per day: ~1100 proofs. With the precompile,
each is ~100-200K cycles → seconds-scale on commodity hardware.
Without the precompile, hours-scale → not deployable until the
precompile lands.

## What does NOT need zkpvm

To be explicit, because it's the most impactful cost decision:

- Any handler running entirely inside one ClerkActor.
- Any inter-actor message within the same VOS node where all parties
  share the same trust domain.
- Local read queries from agents to clerks.
- Local writes (transfers, account creations) by trusted local agents.
- Audits where the regulator already has a viewing key.

The zkpvm cost (and proof complexity) only enters at trust-boundary
crossings. The bulk of the system runs at full native speed.

## Summary

cipher-clerk is the kernel of state transitions. VOS hosts it natively
in clerk actors. zkpvm wraps it for trust-boundary crossings:
disclosure to external askers, voucher production for cross-clerk
payments, settlement to the chain. The same kernel runs in all three
contexts; only the surrounding actor and the proof-or-no-proof
decision changes.

The roadmap is: viewing keys → voucher type → disclosure helpers →
settlement aggregation → real Merkle root. Each is incremental on top
of the v0.1 surface. None requires kernel-level rework.
