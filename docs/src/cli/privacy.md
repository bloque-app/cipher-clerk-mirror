# Privacy commands

Privacy-preserving flows mapped to the layer chapters:

| Layer | Subcommand group |
|---|---|
| L1 amount privacy | `cross send` / `cross receive` |
| L2 graph privacy | `shielded send` / `shielded receive`, `shielded seal` / `shielded open` / `shielded list` |
| L3 metadata | `fmd clue-key` / `fmd detection-key`, `fmd flag` / `fmd prefilter` |
| L3 payee | `stealth address`, `shielded send --to-address` |
| Audit | `audit export`, `audit scan` |
| Disclosure | `prove ...`, `verify` |
| Settlement | `settle file` / `settle verify` / `settle reconcile` |

## Cross-clerk transparent

Two clerks running independent state. Alice sends transparently to
Bob's clerk:

```sh
# In clerkA:
cipherclerk -p clerkA cross send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-account bob \
    --out voucher.bin

# In clerkB:
cipherclerk -p clerkB cross receive --from-clerk \
    $(cipherclerk -p clerkA clerk-pubkey) voucher.bin
```

## Shielded send (L1 + L2)

```sh
# Bob shares his ivk_pk:
BOB_IVK=$(cipherclerk -p clerkB account ivk-pk bob)

# Alice seals to it:
cipherclerk -p clerkA shielded send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-ivk-pk "$BOB_IVK" \
    --out voucher.bin

# Bob receives — clerk auto-tries every local IVK to decrypt:
cipherclerk -p clerkB shielded receive --from-clerk \
    $(cipherclerk -p clerkA clerk-pubkey) voucher.bin
```

The note lands in Bob's `pool-USD` account. Later he can open it
into a transparent account:

```sh
cipherclerk -p clerkB shielded list
cipherclerk -p clerkB shielded open <commit-prefix> bob
```

## Stealth send (L1 + L2 + L3 payee)

Same flow, with an unlinkable Bech32m address instead of `ivk_pk`:

```sh
# Bob publishes a fresh address per channel:
ADDR=$(cipherclerk -p clerkB stealth address bob --index 7)
# → cclerk1pkr2052tw...

# Alice sends to it:
cipherclerk -p clerkA shielded send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --out voucher.bin
```

The `pk_d` cancels at decrypt time, so Bob's `shielded receive`
flow is unchanged.

## L3 metadata (FMD) flagging

Add `--fmd-precision <γ>` to a stealth `shielded send` to attach an
FMD flag against the address's bundled `ck_d`:

```sh
cipherclerk -p clerkA shielded send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --fmd-precision 8 \
    --out voucher.bin
```

Output is a flagged voucher; `shielded receive` auto-detects the
form via wire domain prefix.

### Per-address detection-key handout

Bob hands out a detection key scoped to one address:

```sh
cipherclerk -p clerkB fmd detection-key bob \
    --address "$ADDR" \
    --precision 8 \
    --out dk_for_addr.bin
```

A scanner runs `fmd prefilter` against incoming flagged vouchers:

```sh
cipherclerk -p clerkB fmd prefilter \
    --detection-key dk_for_addr.bin \
    voucher1.bin voucher2.bin ...
```

The scanner can prefilter for that address only. Detection-key
form (wallet-level vs compact per-address) is auto-detected.

### Wallet-level FMD (without stealth)

For a single wallet-level FMD identity, omit `--address`:

```sh
cipherclerk -p clerkB fmd clue-key bob --out ck.bin
cipherclerk -p clerkB fmd detection-key bob --precision 8 --out dk.bin
```

This uses the standard form (capability-separable per precision).
`fmd flag` attaches a flag to a voucher under this form.

## Disclosure proofs

Selective disclosure: prove a specific claim about a transfer or
balance without revealing the rest of the ledger.

```sh
# alice's USD balance is at least 1000:
cipherclerk -p clerkA prove balance-at-least alice 1000 USD --out proof.bin

# transfer X transferred exactly Y:
cipherclerk -p clerkA prove transfer-amount-equals <id> 250 --out proof.bin

# the aggregate of transfers matching a filter is in this window:
cipherclerk -p clerkA prove aggregate-in-window ... --out proof.bin

# Verifier:
cipherclerk verify proof.bin
```

## Audit

Full-viewing-key handoff for a regulator (decrypts everything;
cannot sign):

```sh
# Export bob's fvk:
cipherclerk -p clerkB audit export bob

# A regulator scans vouchers with the fvk:
cipherclerk audit scan --fvk <fvk-hex> \
    --issuer $(cipherclerk -p clerkA clerk-pubkey) \
    voucher1.bin voucher2.bin ...
```

## Settlement

Bilateral net-flow reconciliation between two clerks:

```sh
cipherclerk -p clerkA settle file --peer <clerkB-pubkey> \
    --window-start 1700000000 --window-end 1800000000 \
    --out claim_a.bin

cipherclerk -p clerkB settle file --peer <clerkA-pubkey> \
    --window-start 1700000000 --window-end 1800000000 \
    --out claim_b.bin

# Verify two claims pair correctly:
cipherclerk settle reconcile claim_a.bin claim_b.bin
```

## Full L3 stack in one call

```sh
cipherclerk -p clerkA shielded send alice 250 \
    --to-clerk $(cipherclerk -p clerkB clerk-pubkey) \
    --to-address "$ADDR" \
    --fmd-precision 8 \
    --out voucher.bin
```

Amount-private (envelope), graph-private (note pool), metadata-
private (FMD flag), payee-private (stealth address). One command.
