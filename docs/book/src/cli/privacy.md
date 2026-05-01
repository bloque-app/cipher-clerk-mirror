# Privacy commands

Privacy-preserving flows. Each maps to a layer chapter in the book:

- **L1 amount privacy** → `cross-send` / `cross-receive`
- **L2 graph privacy** → `shielded-send` / `shielded-receive`,
  `seal` / `open`, `notes-list`
- **L3 metadata** → `account fmd-clue-key` / `fmd-detection-key`,
  `fmd-flag`, `fmd-prefilter`
- **L3 payee** → `account stealth-address`, `shielded-send
  --to-address`
- **Audit** → `account audit-export`, `audit-scan`
- **Disclosure** → `prove ...`, `verify`
- **Settlement** → `settle`, `settle-verify`, `settle-reconcile`

> Each privacy CLI prints "EXPERIMENTAL — scheme unaudited" when the
> underlying scheme is gated behind an `*-experimental` feature.

## Cross-clerk transparent (L0+)

Two clerks running independent state. Alice sends to Bob's clerk:

```sh
# In clerkA:
cipherclerk -p clerkA cross-send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-account bob \
    --out voucher.bin

# In clerkB:
cipherclerk -p clerkB cross-receive --from-clerk \
    $(cipherclerk -p clerkA clerk-pubkey) voucher.bin
```

This is L0 cross-clerk: transparent value transfer between clerks
via a signed voucher.

## Shielded send (L1 + L2)

```sh
# Bob publishes his ivk_pk:
BOB_IVK=$(cipherclerk -p clerkB account ivk-pk bob)

# Alice seals to it:
cipherclerk -p clerkA shielded-send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-ivk-pk "$BOB_IVK" \
    --out voucher.bin

# Bob receives — clerk auto-tries every local IVK to decrypt:
cipherclerk -p clerkB shielded-receive --from-clerk \
    $(cipherclerk -p clerkA clerk-pubkey) voucher.bin
```

The note lands in Bob's `pool-USD` account. Later he can `open` it
into a transparent account:

```sh
# List pool notes:
cipherclerk -p clerkB notes-list

# Open a note into a transparent account:
cipherclerk -p clerkB open <commit-prefix> bob
```

## Stealth send (L1 + L2 + L3 payee)

Same flow, but Bob hands out an unlinkable Bech32m address instead
of his stable `ivk_pk`:

```sh
# Bob publishes a fresh address per channel:
ADDR=$(cipherclerk -p clerkB account stealth-address bob --index 7)
# → cclerk1pkr2052tw...

# Alice sends to it:
cipherclerk -p clerkA shielded-send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --out voucher.bin
```

The `pk_d` cancels at decrypt time, so Bob's `shielded-receive`
works unchanged.

## L3 metadata (FMD) flagging

Add `--fmd-precision <γ>` to a stealth `shielded-send` to attach an
FMD flag against the bundled `ck_d`:

```sh
cipherclerk -p clerkA shielded-send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --fmd-precision 8 \
    --out voucher.bin
```

Output is a `FlaggedShieldedVoucher`; `shielded-receive`
auto-detects the form via wire domain prefix.

### Per-address detection-key handout

Bob hands out a precision-limited detection key for **one** address:

```sh
cipherclerk -p clerkB account fmd-detection-key bob \
    --address "$ADDR" \
    --precision 8 \
    --out dk_for_addr.bin
```

A scanner runs `fmd-prefilter` against incoming flagged vouchers:

```sh
cipherclerk -p clerkB fmd-prefilter \
    --detection-key dk_for_addr.bin \
    voucher1.bin voucher2.bin ...
```

The scanner can prefilter for that address only. Detection key
form (standard wallet-level vs compact per-address) is auto-
detected from the file.

### Wallet-level FMD (without stealth)

For a single wallet-level FMD identity, omit `--address`:

```sh
cipherclerk -p clerkB account fmd-clue-key bob --out ck.bin
cipherclerk -p clerkB account fmd-detection-key bob \
    --precision 8 --out dk.bin
```

This uses the standard S-FMD2 form (γ_max-independent secrets,
capability-separable per precision). Use `fmd-flag` to attach a
flag to a voucher with this form.

## Disclosure proofs

Selective disclosure: prove a specific claim about a transfer or
balance without revealing the rest of the ledger.

```sh
# "alice's balance is at least 1000 in USD":
cipherclerk -p clerkA prove balance-at-least alice 1000 USD --out proof.bin

# "transfer X transferred exactly Y":
cipherclerk -p clerkA prove transfer-amount-equals <id> 250 --out proof.bin

# "the aggregate of transfers matching a filter is in this window":
cipherclerk -p clerkA prove aggregate-in-window ... --out proof.bin

# Verifier:
cipherclerk verify proof.bin
```

## Audit

Audit-grade key handoff (full viewing key, decrypts everything):

```sh
# Export bob's fvk to share with a regulator:
cipherclerk -p clerkB account audit-export bob

# A regulator (with the fvk) scans vouchers:
cipherclerk audit-scan --fvk <fvk-hex> \
    --issuer $(cipherclerk -p clerkA clerk-pubkey) \
    voucher1.bin voucher2.bin ...
```

## Settlement

Bilateral net-flow reconciliation between two clerks:

```sh
cipherclerk -p clerkA settle --peer <clerkB-pubkey> \
    --window-start 1700000000 --window-end 1800000000 \
    --out claim_a.bin

cipherclerk -p clerkB settle --peer <clerkA-pubkey> \
    --window-start 1700000000 --window-end 1800000000 \
    --out claim_b.bin

# Verify two claims pair correctly:
cipherclerk settle-verify --peers claim_a.bin claim_b.bin

# Multi-peer aggregate:
cipherclerk settle-reconcile claim_a_to_b.bin claim_a_to_c.bin ...
```

## Putting it all together

The full L3 ladder in one shielded-send:

```sh
cipherclerk -p clerkA shielded-send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --fmd-precision 8 \
    --out voucher.bin
```

Amount-private (envelope), graph-private (note pool), metadata-
private (FMD flag), payee-private (stealth address). One CLI call.
