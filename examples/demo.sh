#!/usr/bin/env bash
#
# The cipherclerk CLI end to end: one space's ledger, then payments
# between two spaces and the windows that settle them. Every refusal
# shown is checked: the script fails if one is accepted, or refused
# for another reason than the one it names.
#
# Run from the repository root. Scratch goes to $DEMO_DIR
# (/tmp/cipherclerk-demo by default). Set CC to a built cipherclerk
# binary to skip cargo.

set -euo pipefail

if [[ -z "${CC:-}" ]]; then
  cargo build -q -p cipherclerk-cli
  CC="cargo run -q -p cipherclerk-cli --"
fi
DEMO_DIR="${DEMO_DIR:-/tmp/cipherclerk-demo}"
A="$DEMO_DIR/space-a"
B="$DEMO_DIR/space-b"

bold() { printf "\n\033[1;34m=== %s ===\033[0m\n" "$*"; }
note() { printf "\033[2m  %s\033[0m\n" "$*"; }
# `refused STATUS command...`: the command must fail, saying STATUS.
refused() {
  local expected="$1" err
  shift
  if err=$("$@" 2>&1 >/dev/null); then
    echo "expected a refusal: $*" >&2
    exit 1
  fi
  echo "$err"
  if [[ "$err" != *"$expected"* ]]; then
    echo "expected $expected: $*" >&2
    exit 1
  fi
  note "refused, as expected"
}
id_in() { grep -oE "$1 [0-9a-f]{32}" | head -1 | awk '{print $2}'; }

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

bold "1. Two spaces, each with a journal, a registrar and an operator"
$CC -p "$A" init
$CC -p "$B" init
SA=$($CC -p "$A" space)
SB=$($CC -p "$B" space)

bold "2. Accounts through Account::open: users hold credit-normal accounts"
$CC -p "$A" account open alice
$CC -p "$A" account open chuck --allow-negative
$CC -p "$A" account open alice-eur --currency EUR --owner-of alice
$CC -p "$B" account open bob
note "a user may not hold an asset: its owner would vouch for assets arriving"
refused "may not hold a debit-normal account" $CC -p "$A" account open hoard --kind asset

bold "3. Deposits from the vault, on the operator's authority"
$CC -p "$A" deposit alice 1000
$CC -p "$B" deposit bob 500

bold "4. Transfers: the payer's authority, never a stranger's"
$CC -p "$A" transfer alice chuck 50
note "alice's balance may not go below zero"
refused BalanceMustNotBeNegative $CC -p "$A" transfer alice chuck 5000
note "chuck cannot move alice's funds"
refused Unauthorized $CC -p "$A" transfer alice chuck 5 --by chuck

bold "5. Two-phase payments: the reservation holds alice's funds"
OUT=$($CC -p "$A" pending alice chuck 20) && echo "$OUT"
P1=$(id_in id <<<"$OUT")
$CC -p "$A" balance alice
note "the payer cannot capture it; the payee does"
refused Unauthorized $CC -p "$A" post "$P1" --by alice
$CC -p "$A" post "$P1"

bold "6. A reservation that expires: never posted, and the payer may void it"
OUT=$($CC -p "$A" pending alice chuck 30 --timeout-ms 1) && echo "$OUT"
P2=$(id_in id <<<"$OUT")
refused PendingTransferExpired $CC -p "$A" post "$P2"
$CC -p "$A" void "$P2" --by alice

bold "7. Voiding a settled transfer with its mirror: the payee gives it back"
OUT=$($CC -p "$A" transfer alice chuck 7) && echo "$OUT"
T1=$(id_in transfer <<<"$OUT")
refused Unauthorized $CC -p "$A" reverse "$T1" --by alice
$CC -p "$A" reverse "$T1"

bold "8. Predicates over an account's available balance"
$CC -p "$A" check alice at-least 900
$CC -p "$A" check alice within 900 1000

bold "9. An exchange, each currency balanced on its own, and a close"
$CC -p "$A" exchange alice alice-eur 100 90 --fee 2
$CC -p "$A" account open dave
$CC -p "$A" deposit dave 10
$CC -p "$A" close dave alice 10
refused CreditAccountAlreadyClosed $CC -p "$A" deposit dave 1

bold "10. Payments between the spaces, from the shared anchor 1"
$CC -p "$A" anchor 1
$CC -p "$B" anchor 1
BOB=$($CC -p "$B" account id bob)
ALICE=$($CC -p "$A" account id alice)
$CC -p "$A" pay alice --to "$SB" --recipient "$BOB" 100 -o "$DEMO_DIR/pay-1.hex"
$CC -p "$B" receive "$DEMO_DIR/pay-1.hex" --from "$SA"
note "a second delivery of the same sequence"
refused ExternalIdAlreadyUsed $CC -p "$B" receive "$DEMO_DIR/pay-1.hex" --from "$SA"
note "a message whose source is not the authenticated sender"
refused NotFromSender $CC -p "$B" receive "$DEMO_DIR/pay-1.hex" --from "$SB"
$CC -p "$B" pay bob --to "$SA" --recipient "$ALICE" 30 -o "$DEMO_DIR/pay-2.hex"
$CC -p "$A" receive "$DEMO_DIR/pay-2.hex" --from "$SB"

bold "11. Window 1..2: each space states its net, and the two settle"
$CC -p "$A" anchor 2
$CC -p "$B" anchor 2
$CC -p "$A" window "$SB" 1 2 -o "$DEMO_DIR/a-1-2.hex"
$CC -p "$B" window "$SA" 1 2 -o "$DEMO_DIR/b-1-2.hex"
$CC reconcile "$DEMO_DIR/a-1-2.hex" "$DEMO_DIR/b-1-2.hex"

bold "12. A payment in flight at anchor 3 settles in the wider window"
$CC -p "$A" pay alice --to "$SB" --recipient "$BOB" 5 -o "$DEMO_DIR/pay-3.hex"
$CC -p "$A" anchor 3
$CC -p "$B" anchor 3
$CC -p "$A" window "$SB" 2 3 -o "$DEMO_DIR/a-2-3.hex"
$CC -p "$B" window "$SA" 2 3 -o "$DEMO_DIR/b-2-3.hex"
refused NetsDoNotCancel $CC reconcile "$DEMO_DIR/a-2-3.hex" "$DEMO_DIR/b-2-3.hex"
$CC -p "$B" receive "$DEMO_DIR/pay-3.hex" --from "$SA"
$CC -p "$A" anchor 4
$CC -p "$B" anchor 4
$CC -p "$A" window "$SB" 2 4 -o "$DEMO_DIR/a-2-4.hex"
$CC -p "$B" window "$SA" 2 4 -o "$DEMO_DIR/b-2-4.hex"
$CC reconcile "$DEMO_DIR/a-2-4.hex" "$DEMO_DIR/b-2-4.hex"

bold "13. Both spaces' books"
echo "--- space a ---"
$CC -p "$A" accounts
echo "--- space b ---"
$CC -p "$B" accounts

bold "Done. Everything is under $DEMO_DIR"
