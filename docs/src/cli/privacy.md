# Privacy commands

Privacy-preserving flows mapped to the layer chapters:

| Layer | Subcommand group |
|---|---|
| L2 graph privacy | `shielded seal` / `shielded open` / `shielded list` |
| L3 metadata | `fmd clue-key` / `fmd detection-key` |
| L3 payee | `stealth address` |
| Audit | `audit export` |
| Disclosure | `prove ...`, `verify` |
| Settlement | `settle file` / `settle verify` / `settle reconcile` |

## Local note pool (L2)

Alice moves value from a transparent account into the clerk's note
pool, minting a note for Bob; Bob later opens it into a transparent
account:

```sh
cipherclerk -p clerkA shielded seal alice bob 250
cipherclerk -p clerkA shielded list
cipherclerk -p clerkA shielded open <commit-prefix> bob
```

## Stealth addresses (L3 payee)

Bob publishes an unlinkable Bech32m address per channel:

```sh
cipherclerk -p clerkB stealth address bob --index 7
# → cclerk1pkr2052tw...
```

## FMD keys (L3 metadata)

Bob hands out a detection key scoped to one address:

```sh
cipherclerk -p clerkB fmd detection-key bob \
    --address "$ADDR" \
    --precision 8 \
    --out dk_for_addr.bin
```

For a single wallet-level FMD identity, omit `--address`:

```sh
cipherclerk -p clerkB fmd clue-key bob --out ck.bin
cipherclerk -p clerkB fmd detection-key bob --precision 8 --out dk.bin
```

This uses the standard form (capability-separable per precision).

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
cipherclerk -p clerkB audit export bob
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
