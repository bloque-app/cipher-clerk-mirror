//! The CLI's showcase, run as a user runs it: one invocation per
//! command, each space in a ledger directory of its own.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use cipher_clerk::codec;
use cipher_clerk::prelude::*;

/// A scratch directory of the test's own, emptied first.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cipherclerk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cipherclerk"))
        .args(args)
        .output()
        .unwrap()
}

/// One space's ledger directory.
struct Space(PathBuf);

impl Space {
    fn new(dir: PathBuf) -> Self {
        let space = Space(dir);
        space.ok(&["init"]);
        space
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = self.0.to_str().unwrap();
        cipherclerk(&[&["-p", path], args].concat())
    }

    /// Runs a command that must succeed, and returns its output.
    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "`{}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Runs a command that must fail, and returns its error.
    fn refused(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "`{}` succeeded", args.join(" "));
        String::from_utf8(out.stderr).unwrap()
    }

    fn line(&self, args: &[&str]) -> String {
        self.ok(args).trim().to_string()
    }
}

/// The 32-hex id after `label` in `text`.
fn id_after(text: &str, label: &str) -> String {
    let start = text.find(&format!("{label} ")).expect(label) + label.len() + 1;
    text[start..start + 32].to_string()
}

#[test]
fn one_space_ledger() {
    let a = Space::new(scratch("one_space"));
    assert!(a.refused(&["init"]).contains("already initialized"));

    // Accounts through `Account::open`: a user holds credit-normal ones.
    a.ok(&["account", "open", "alice"]);
    a.ok(&["account", "open", "chuck", "--allow-negative"]);
    a.ok(&[
        "account",
        "open",
        "alice-eur",
        "--currency",
        "EUR",
        "--owner-of",
        "alice",
    ]);
    let refusal = a.refused(&["account", "open", "hoard", "--kind", "asset"]);
    assert!(refusal.contains("may not hold a debit-normal account"));
    a.ok(&["account", "open", "hoard", "--kind", "asset", "--operator"]);
    assert!(
        a.refused(&["account", "open", "vault-x"])
            .contains("operator's standing")
    );
    assert!(
        a.refused(&["account", "open", "operator"])
            .contains("`--by`")
    );
    // The operator holds only what the operator owns: a user's key does
    // not become the operator's by a flag.
    let both = [
        "account",
        "open",
        "hoard2",
        "--kind",
        "asset",
        "--operator",
        "--owner-of",
        "alice",
    ];
    assert!(a.refused(&both).contains("cannot be used with"));
    let users = [
        "account",
        "open",
        "hoard2",
        "--kind",
        "asset",
        "--owner-of",
        "alice",
    ];
    assert!(
        a.refused(&users)
            .contains("may not hold a debit-normal account")
    );
    a.ok(&[
        "account",
        "open",
        "hoard2",
        "--kind",
        "asset",
        "--owner-of",
        "hoard",
    ]);

    // Deposits, transfers, and the rule's refusals.
    a.ok(&["deposit", "alice", "1000"]);
    a.ok(&["transfer", "alice", "chuck", "50"]);
    let overdraft = a.refused(&["transfer", "alice", "chuck", "5000"]);
    assert!(overdraft.contains("BalanceMustNotBeNegative"));
    let stranger = a.refused(&["transfer", "alice", "chuck", "5", "--by", "chuck"]);
    assert!(stranger.contains("Unauthorized"));
    // A push into chuck's credit-normal account needs only the payer.
    a.ok(&["transfer", "alice", "chuck", "5", "--by", "alice"]);

    // A reservation holds the payer's funds; the payee captures it.
    let reserved = a.ok(&["pending", "alice", "chuck", "20"]);
    let p1 = id_after(&reserved, "id");
    assert!(
        a.ok(&["balance", "alice"])
            .contains("925 available, 945 settled, 20 held")
    );
    assert!(a.ok(&["check", "alice", "at-least", "925"]).contains("yes"));
    assert!(a.ok(&["check", "alice", "at-least", "926"]).contains("no"));
    assert!(
        a.refused(&["post", &p1, "--by", "alice"])
            .contains("Unauthorized")
    );
    a.ok(&["post", &p1[..8]]);
    assert!(
        a.refused(&["void", &p1])
            .contains("PendingTransferAlreadyPosted")
    );

    // An expired reservation is never posted; its payer may void it.
    let reserved = a.ok(&["pending", "alice", "chuck", "30", "--timeout-ms", "1"]);
    let p2 = id_after(&reserved, "id");
    assert!(a.refused(&["post", &p2]).contains("PendingTransferExpired"));
    a.ok(&["void", &p2, "--by", "alice"]);
    assert!(
        a.ok(&["balance", "alice"])
            .contains("925 available, 925 settled, 0 held")
    );

    // A settled transfer is voided by its mirror, which the payee gives.
    let sent = a.ok(&["transfer", "alice", "chuck", "7"]);
    let t1 = id_after(&sent, "transfer");
    assert!(
        a.refused(&["reverse", &t1, "--by", "alice"])
            .contains("Unauthorized")
    );
    a.ok(&["reverse", &t1]);
    assert!(
        a.refused(&["reverse", &t1])
            .contains("TransferAlreadyVoided")
    );
    assert!(a.ok(&["balance", "alice"]).contains("925 available"));

    // Predicates over the available balance.
    assert!(a.ok(&["check", "alice", "at-most", "925"]).contains("yes"));
    assert!(
        a.ok(&["check", "alice", "within", "900", "1000"])
            .contains("yes")
    );
    assert!(
        a.ok(&["check", "alice", "within", "926", "1000"])
            .contains("no")
    );

    // An exchange through the operator's positions, and a close.
    a.ok(&["exchange", "alice", "alice-eur", "100", "90", "--fee", "2"]);
    assert!(a.ok(&["balance", "alice"]).contains("823 available"));
    assert!(a.ok(&["balance", "alice-eur"]).contains("90 available"));
    a.ok(&["account", "open", "dave"]);
    a.ok(&["deposit", "dave", "10"]);
    a.ok(&["close", "dave", "alice", "10"]);
    let closed = a.refused(&["deposit", "dave", "1"]);
    assert!(closed.contains("CreditAccountAlreadyClosed"));

    let accounts = a.ok(&["accounts"]);
    for name in [
        "fx_position-EUR",
        "fx_position-USD",
        "fx_revenue-USD",
        "vault-USD",
    ] {
        assert!(accounts.contains(name), "{name} missing from\n{accounts}");
    }
    assert!(accounts.contains("(closed)"));
    let history = a.ok(&["history", "alice", "--limit", "3"]);
    assert!(history.contains("dave") && history.contains("more"));

    // A deposit is a push on the operator's authority alone, so an
    // account that refuses pushes refuses it.
    a.ok(&["account", "open", "shop", "--refuse-pushes"]);
    assert!(
        a.refused(&["deposit", "shop", "1"])
            .contains("Unauthorized")
    );

    // Every file of the space was placed whole.
    let staged = std::fs::read_dir(&a.0)
        .unwrap()
        .filter(|f| {
            f.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|e| e == "tmp")
        })
        .count();
    assert_eq!(staged, 0);
}

#[test]
fn two_spaces_pay_and_settle_their_windows() {
    let dir = scratch("two_spaces");
    let (a, b) = (Space::new(dir.join("a")), Space::new(dir.join("b")));
    let (space_a, space_b) = (a.line(&["space"]), b.line(&["space"]));
    a.ok(&["account", "open", "alice"]);
    b.ok(&["account", "open", "bob"]);
    a.ok(&["deposit", "alice", "1000"]);
    b.ok(&["deposit", "bob", "1000"]);
    let alice = a.line(&["account", "id", "alice"]);
    let bob = b.line(&["account", "id", "bob"]);
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let pay = |from: &Space, payer: &str, peer: &str, to: &str, amount: &str, out: &str| {
        from.ok(&[
            "pay",
            payer,
            "--to",
            peer,
            "--recipient",
            to,
            amount,
            "-o",
            out,
        ]);
    };
    let anchor = |window: &str| {
        a.ok(&["anchor", window]);
        b.ok(&["anchor", window]);
    };
    // Both statements for a window, written beside each other.
    let windows = |i: &str, j: &str| -> (NetFlow, NetFlow, String, String) {
        let (fa, fb) = (file(&format!("a-{i}-{j}")), file(&format!("b-{i}-{j}")));
        a.ok(&["window", &space_b, i, j, "-o", &fa]);
        b.ok(&["window", &space_a, i, j, "-o", &fb]);
        let read = |path: &str| -> NetFlow {
            let text = std::fs::read_to_string(path).unwrap();
            codec::from_bytes(&hex::decode(text.trim()).unwrap()).unwrap()
        };
        (read(&fa), read(&fb), fa, fb)
    };

    anchor("1");
    pay(&a, "alice", &space_b, &bob, "100", &file("pay-1"));
    b.ok(&["receive", &file("pay-1"), "--from", &space_a]);
    let again = b.refused(&["receive", &file("pay-1"), "--from", &space_a]);
    assert!(again.contains("ExternalIdAlreadyUsed"));
    let forged = b.refused(&["receive", &file("pay-1"), "--from", &space_b]);
    assert!(forged.contains("NotFromSender"));
    // A message for this space's own id is not B's to take from A.
    let misrouted = a.refused(&["receive", &file("pay-1"), "--from", &space_a]);
    assert!(misrouted.contains("no account") || misrouted.contains("ForAnotherSpace"));
    pay(&b, "bob", &space_a, &alice, "30", &file("pay-2"));
    a.ok(&["receive", &file("pay-2"), "--from", &space_b]);
    assert!(b.ok(&["balance", "bob"]).contains("1070 available"));
    assert!(a.ok(&["balance", "alice"]).contains("930 available"));

    // The pairs were opened inside the window: absent at anchor 1, they
    // count from zero.
    anchor("2");
    assert!(a.refused(&["anchor", "2"]).contains("does not follow"));
    let (na, nb, fa, fb) = windows("1", "2");
    assert_eq!((na.net, nb.net), (70, -70));
    assert_eq!((na.from_space, na.to_space), (nb.to_space, nb.from_space));
    let settled = String::from_utf8(cipherclerk(&["reconcile", &fa, &fb]).stdout).unwrap();
    assert!(settled.contains("pays space") && settled.contains(" 70 USD"));

    // A payment in flight at anchor 3 leaves the window apart; the
    // window from the same start to anchor 4, once it is credited,
    // settles.
    pay(&a, "alice", &space_b, &bob, "5", &file("pay-3"));
    anchor("3");
    let (na, nb, fa, fb) = windows("2", "3");
    assert_eq!((na.net, nb.net), (5, 0));
    let apart = cipherclerk(&["reconcile", &fa, &fb]);
    assert!(!apart.status.success());
    assert!(String::from_utf8_lossy(&apart.stderr).contains("NetsDoNotCancel"));
    b.ok(&["receive", &file("pay-3"), "--from", &space_a]);
    anchor("4");
    let (na, nb, fa, fb) = windows("2", "4");
    assert_eq!((na.net, nb.net), (5, -5));
    assert!(cipherclerk(&["reconcile", &fa, &fb]).status.success());
    // Statements over different windows do not pair.
    let (_, _, fa_1_2, _) = windows("1", "2");
    let mismatched = cipherclerk(&["reconcile", &fa_1_2, &fb]);
    assert!(String::from_utf8_lossy(&mismatched.stderr).contains("WindowsDisagree"));

    // A payment between spaces is never voided; it is paid back.
    let transfers = std::fs::read_to_string(dir.join("a").join("transfers.csv")).unwrap();
    let payment = transfers
        .lines()
        .find(|l| l.contains("outgoing_to-"))
        .and_then(|l| l.split(',').next())
        .unwrap()
        .to_string();
    let refusal = a.refused(&["reverse", &payment]);
    assert!(refusal.contains("paid back the other way"));

    // Only payments move pseudo-accounts: no other command takes one.
    let outgoing = format!("outgoing_to-{}-USD", &space_b[..16]);
    let incoming = format!("incoming_from-{}-USD", &space_b[..16]);
    for command in [
        vec!["transfer", &incoming, "alice", "500"],
        vec!["transfer", "alice", &outgoing, "5"],
        vec!["transfer", "alice", "alice", "1", "--by", &incoming],
        vec!["pending", "alice", &outgoing, "5"],
        vec!["deposit", &outgoing, "5"],
        vec!["close", &outgoing, "alice", "0"],
        vec!["pay", &incoming, "--to", &space_b, "--recipient", &bob, "7"],
    ] {
        assert!(
            a.refused(&command).contains("pseudo-account"),
            "{command:?}"
        );
    }

    // A pays only from a client's account: the operator's authority the
    // payment carries would cover the vault.
    let vault = [
        "pay",
        "vault-USD",
        "--to",
        &space_b,
        "--recipient",
        &bob,
        "7",
    ];
    assert!(a.refused(&vault).contains("operator's"));

    // B credits neither its own pseudo-accounts nor an account that
    // refuses pushes.
    let own = b.line(&[
        "account",
        "id",
        &format!("outgoing_to-{}-USD", &space_a[..16]),
    ]);
    pay(&a, "alice", &space_b, &own, "50", &file("pay-own"));
    let refusal = b.refused(&["receive", &file("pay-own"), "--from", &space_a]);
    assert!(refusal.contains("PseudoAccountAsParty"));
    b.ok(&["account", "open", "shop", "--refuse-pushes"]);
    let shop = b.line(&["account", "id", "shop"]);
    pay(&a, "alice", &space_b, &shop, "5", &file("pay-shop"));
    let refusal = b.refused(&["receive", &file("pay-shop"), "--from", &space_a]);
    assert!(refusal.contains("RecipientRefusesPushes"));
}

#[test]
fn the_shell_saves_on_quit() {
    let dir = scratch("shell");
    let path = dir.to_str().unwrap();
    let mut shell = Command::new(env!("CARGO_BIN_EXE_cipherclerk"))
        .args(["-p", path, "repl"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    shell
        .stdin
        .take()
        .unwrap()
        .write_all(b"init\naccount open alice\naccount open bob\ndeposit alice 5\ntransfer alice bob 9\n:quit\n")
        .unwrap();
    let out = shell.wait_with_output().unwrap();
    assert!(out.status.success());
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.contains("error: the kernel refused the transfer"));
    let space = Space(dir);
    assert!(space.ok(&["balance", "alice"]).contains("5 available"));
}

/// `examples/demo.sh` runs end to end against the built binary; it
/// fails if any refusal it shows is accepted.
#[cfg(unix)]
#[test]
fn the_demo_runs() {
    let dir = scratch("demo");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/demo.sh");
    let out = Command::new("bash")
        .arg(script)
        .env("CC", env!("CARGO_BIN_EXE_cipherclerk"))
        .env("DEMO_DIR", &dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "demo failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.contains("settled windows 1..2"));
    assert!(printed.contains("settled windows 2..4"));
}
