#!/usr/bin/env bash
#
# End-to-end demo of the cipherclerk CLI surface.
#
# Walks two clerks through every feature today:
#   - init / account create / deposit / transfer / list / history / balance
#   - solvency: BALANCE_MUST_NOT_BE_NEGATIVE rejection on overdraft
#   - pending / post / void (two-phase transfers)
#   - exchange (4-entry cross-currency, per-(ledger, layer) zero-sum)
#   - cross send / receive (sealed voucher between clerks)
#   - settle file / settle reconcile (bilateral net flow)
#   - prove balance-at-least + verify (signed disclosure proof)
#   - shielded seal / shielded open / shielded list (L2 note pool)
#
# Run from the repo root; uses /tmp/cipherclerk-demo as scratch.

set -euo pipefail

CC="${CC:-cargo run -q -p cipherclerk-cli --}"
DEMO_DIR="${DEMO_DIR:-/tmp/cipherclerk-demo}"

C1="$DEMO_DIR/clerk1"
C2="$DEMO_DIR/clerk2"

bold() { printf "\n\033[1;34m=== %s ===\033[0m\n" "$*"; }
note() { printf "\033[2m  %s\033[0m\n" "$*"; }

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

bold "0. Build cipherclerk if needed"
cargo build -q -p cipherclerk-cli

bold "1. init two clerks (each gets a journal + USD vault)"
$CC -p "$C1" init
$CC -p "$C2" init

bold "2. Open accounts on each clerk"
$CC -p "$C1" account create alice
$CC -p "$C1" account create alice-eur --currency 978
$CC -p "$C1" account create chuck --allow-negative
$CC -p "$C2" account create bob

bold "3. Deposit funds via the standing vault (debit vault, credit alice)"
$CC -p "$C1" deposit alice 1000

bold "4. Same-currency transfer alice → chuck"
$CC -p "$C1" transfer alice chuck 50

bold "5. Solvency check — alice has only 950 left, transferring 5000 should reject"
note "(default accounts carry BALANCE_MUST_NOT_BE_NEGATIVE)"
$CC -p "$C1" transfer alice chuck 5000 || note "rejected as expected"

bold "6. List all accounts on clerk1"
$CC -p "$C1" inspect accounts

bold "7. Two-phase transfer: pending → post"
note "(chuck is --allow-negative so the pending hold is allowed)"
PENDING_OUT=$($CC -p "$C1" pending chuck alice 20)
echo "$PENDING_OUT"
PID=$(echo "$PENDING_OUT" | grep -oE 'id [0-9a-f]{32}' | head -1 | awk '{print $2}')
$CC -p "$C1" post "$PID"

bold "8. Multi-currency exchange (4-entry, per-(ledger, layer) balanced)"
$CC -p "$C1" exchange alice alice-eur 100 90
$CC -p "$C1" inspect accounts

bold "9. Cross-clerk: alice@clerk1 → bob@clerk2 via sealed voucher"
CLERK1_PK=$($CC -p "$C1" clerk-pubkey)
CLERK2_PK=$($CC -p "$C2" clerk-pubkey)
BOB_IVK=$($CC -p "$C2" account ivk-pk bob)
note "clerk1 pubkey: $CLERK1_PK"
note "clerk2 pubkey: $CLERK2_PK"
note "bob ivk_pk:    $BOB_IVK"
$CC -p "$C1" cross send alice 200 \
    --to-clerk "$CLERK2_PK" --to-ivk-pk "$BOB_IVK" -o "$DEMO_DIR/voucher.bin"
$CC -p "$C2" cross receive bob \
    --voucher "$DEMO_DIR/voucher.bin" --from-clerk "$CLERK1_PK"
note "voucher size: $(wc -c < "$DEMO_DIR/voucher.bin") bytes"

bold "10. Bilateral settlement claims & reconcile"
$CC -p "$C1" settle file --peer "$CLERK2_PK" -o "$DEMO_DIR/c1-claim.bin"
$CC -p "$C2" settle file --peer "$CLERK1_PK" -o "$DEMO_DIR/c2-claim.bin"
$CC -p "$C1" settle reconcile "$DEMO_DIR/c1-claim.bin" "$DEMO_DIR/c2-claim.bin"
note "sum-of-commits is identity → claims cancel as expected"

bold "11. Disclosure proof: alice's USD balance ≥ 100"
$CC -p "$C1" prove balance-at-least alice 100 -o "$DEMO_DIR/bal-proof.bin"
$CC -p "$C2" verify "$DEMO_DIR/bal-proof.bin" --clerk "$CLERK1_PK"
note "verifier (clerk2) only learns the threshold check passes; not the actual balance"

bold "12. Refuse to over-attest"
$CC -p "$C1" prove balance-at-least alice 999999 -o "$DEMO_DIR/bad-proof.bin" \
    || note "proof refused — local balance is below threshold"

bold "13. L2 notes: seal alice's USD into a note for bob"
note "(both alice and bob are on clerk1 here for simplicity; cross-clerk note flows are a v0.2 piece)"
$CC -p "$C1" account create internal-bob
$CC -p "$C1" deposit internal-bob 0 >/dev/null   # ensure account exists
$CC -p "$C1" shielded seal alice internal-bob 75
$CC -p "$C1" shielded list

bold "14. Open the note → internal-bob"
COMMIT_PREFIX=$($CC -p "$C1" shielded list | awk 'NR==2 {print $1}')
note "opening note prefix: $COMMIT_PREFIX"
$CC -p "$C1" shielded open "$COMMIT_PREFIX" internal-bob

bold "15. Final state"
echo "--- clerk1 ---"
$CC -p "$C1" inspect accounts
echo "--- clerk2 ---"
$CC -p "$C2" inspect accounts

bold "Done. All artifacts under $DEMO_DIR"
