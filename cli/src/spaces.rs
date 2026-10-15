//! Between spaces: payments, anchors, window statements and their
//! reconciliation.
//!
//! The CLI stands in for what VOS provides. A payment message travels
//! as a file of hex, and `receive --from` names the space the
//! agent-pair transport would have authenticated. An anchor is a window
//! number on the schedule the spaces share and a stand-in root, a hash
//! of the space's account rows, recorded with every pseudo-account row
//! as read at it. `reconcile` is the JAM agent's check.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};

use cipher_clerk::codec;
use cipher_clerk::crypto::blake2b_256;
use cipher_clerk::payment;
use cipher_clerk::prelude::*;
use cipher_clerk::settlement::{self, Reads};

use crate::currency::currency_display;
use crate::ops::pseudo_account;
use crate::state::{AnchorRecord, State, decode, decode_row};

/// Domain of the stand-in root the CLI records at an anchor.
const ANCHOR_ROOT_DOMAIN: &[u8] = b"cipherclerk/anchor-root";

/// Space A's half: debit the payer into `outgoing_to(peer)`, signed
/// by the payer and the operator and acting only for those two
/// accounts. The payer is a client's account, never one the operator
/// owns. Returns the message's hex, which the caller writes once
/// the space is saved, so a message never leaves before its debit is on
/// disk.
pub fn pay(
    state: &mut State,
    payer: &str,
    peer: SpaceId,
    recipient: AccountId,
    amount: u64,
) -> Result<String> {
    let space = state.space()?;
    let payer_row = state.user_account(payer)?;
    // The payment carries the operator's authority, which would cover
    // any account the operator owns.
    if payer_row.owner == space.operator {
        bail!("`{payer}` is the operator's: a payment is paid from a client's own account");
    }
    let pseudo = PseudoAccount::outgoing_to(space.journal, peer, payer_row.ledger);
    let sequence = state.sequences.get(&peer).copied().unwrap_or(0) + 1;
    let send = |outgoing: &Account<Value>| {
        payment::send(
            space.id,
            sequence,
            &payer_row,
            outgoing,
            recipient,
            Value(amount),
            TransferId::from_os_rng(),
        )
        .map_err(|e| anyhow!("no payment: {e:?}"))
    };
    // The checks first, against the row the pseudo-account would have,
    // so a refused payment opens nothing.
    let would_be =
        (state.ledger.get_account(&pseudo.id())).unwrap_or_else(|| pseudo.open(space.operator));
    send(&would_be)?;
    let outgoing = pseudo_account(state, pseudo)?;
    let (t, message) = send(&outgoing)?;
    let signers = [payer_row.owner, space.operator];
    let result = state.apply_as(t, &signers, &[payer_row.id, outgoing.id])?;
    if result.status != EventStatus::Created {
        bail!("the kernel refused the payment: {:?}", result.status);
    }
    state.sequences.insert(peer, sequence);
    println!(
        "paid {amount} {} from `{payer}` to {} in space {}, sequence {sequence}",
        currency_display(message.currency),
        hex::encode(&recipient.0[..6]),
        hex::encode(&peer[..8]),
    );
    Ok(hex::encode(codec::to_bytes(&message)))
}

/// Space B's half: credit the recipient from `incoming_from(sender)`,
/// signed by the operator alone and acting only for that
/// pseudo-account. `sender` is what the transport authenticated, never
/// a field of the message.
pub fn receive(state: &mut State, message: &Path, sender: SpaceId) -> Result<()> {
    let space = state.space()?;
    let text =
        std::fs::read_to_string(message).with_context(|| format!("read {}", message.display()))?;
    let message: Payment = decode_row(&text, "payment message")?;
    let recipient = state
        .ledger
        .get_account(&message.recipient)
        .ok_or_else(|| {
            anyhow!(
                "no account {} here: an agent would receive it into suspense and pay it back",
                hex::encode(message.recipient.0)
            )
        })?;
    let pseudo = PseudoAccount::incoming_from(space.journal, message.from_space, message.currency);
    // The checks first, against the row the pseudo-account would have,
    // so a refused message opens nothing.
    let would_be = state
        .ledger
        .get_account(&pseudo.id())
        .unwrap_or_else(|| pseudo.open(space.operator));
    payment::receive(
        space.id,
        sender,
        &message,
        &would_be,
        &recipient,
        TransferId::from_os_rng(),
    )
    .map_err(|e| anyhow!("payment refused: {e:?}"))?;
    let incoming = pseudo_account(state, pseudo)?;
    let t = payment::receive(
        space.id,
        sender,
        &message,
        &incoming,
        &recipient,
        TransferId::from_os_rng(),
    )
    .map_err(|e| anyhow!("payment refused: {e:?}"))?;
    let result = state.apply_as(t, &[space.operator], &[incoming.id])?;
    if result.status != EventStatus::Created {
        bail!("the kernel refused the payment: {:?}", result.status);
    }
    println!(
        "received {} {} for `{}` from space {}, sequence {}",
        message.amount.0,
        currency_display(message.currency),
        state.name_of(&recipient.id),
        hex::encode(&sender[..8]),
        message.sequence,
    );
    Ok(())
}

/// Records an anchor closing `window`: a stand-in root over every
/// account row, and every pseudo-account row as read now.
pub fn anchor(state: &mut State, window: u64) -> Result<()> {
    state.space()?;
    let last = state.anchors.last().map(|a| a.anchor.window);
    if let Some(last) = last.filter(|last| window <= *last) {
        bail!("anchor {window} does not follow anchor {last}");
    }
    let rows: Vec<Vec<u8>> = (state.ledger.accounts.values())
        .map(codec::to_bytes)
        .collect();
    let parts: Vec<&[u8]> = rows.iter().map(Vec::as_slice).collect();
    let root = blake2b_256(ANCHOR_ROOT_DOMAIN, &parts);
    let pseudo: Vec<Account<Value>> = (state.ledger.accounts.values())
        .filter(|a| PseudoAccount::of(a).is_some())
        .cloned()
        .collect();
    println!(
        "anchor {window}: root {}, {} pseudo-account rows",
        hex::encode(root),
        pseudo.len()
    );
    state.anchors.push(AnchorRecord {
        anchor: Anchor { window, root },
        rows: pseudo,
    });
    Ok(())
}

/// The window statement with `peer` in `currency` from anchor `i` to
/// anchor `j`: each pseudo-account present at `j`, with its row at `i`
/// or its absence there.
pub fn window(
    state: &State,
    peer: SpaceId,
    (i, j): (u64, u64),
    currency: u32,
    out: Option<&Path>,
) -> Result<()> {
    let space = state.space()?;
    let at = |window: u64| {
        (state.anchors.iter())
            .find(|a| a.anchor.window == window)
            .ok_or_else(|| anyhow!("no anchor {window}"))
    };
    let (at_i, at_j) = (at(i)?, at(j)?);
    let row =
        |record: &AnchorRecord, id: AccountId| record.rows.iter().find(|r| r.id == id).cloned();
    let reads: Vec<Reads> = [
        PseudoAccount::outgoing_to(space.journal, peer, currency),
        PseudoAccount::incoming_from(space.journal, peer, currency),
    ]
    .iter()
    .filter_map(|pseudo| {
        Some(Reads {
            at_i: row(at_i, pseudo.id()),
            at_j: row(at_j, pseudo.id())?,
        })
    })
    .collect();
    let flow = settlement::window(space.id, at_i.anchor, at_j.anchor, &reads)
        .map_err(|e| anyhow!("no window statement: {e:?}"))?;
    println!(
        "window {i}..{j}: net {} {} from space {} to space {}",
        flow.net,
        currency_display(flow.currency),
        hex::encode(&flow.from_space[..8]),
        hex::encode(&flow.to_space[..8]),
    );
    let bytes = hex::encode(codec::to_bytes(&flow));
    match out {
        Some(path) => {
            std::fs::write(path, &bytes).with_context(|| format!("write {}", path.display()))?;
            println!("  statement → {}", path.display());
        }
        None => println!("  statement {bytes}"),
    }
    Ok(())
}

/// The JAM agent's check of two spaces' statements.
pub fn reconcile(a: &Path, b: &Path) -> Result<()> {
    let read = |path: &Path| -> Result<NetFlow> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        decode_row(&text, "window statement")
    };
    let (a, b) = (read(a)?, read(b)?);
    settlement::reconcile(&a, &b).map_err(|e| anyhow!("the statements do not settle: {e:?}"))?;
    let (debtor, creditor, net) = if a.net >= 0 {
        (a.from_space, a.to_space, a.net)
    } else {
        (a.to_space, a.from_space, -a.net)
    };
    println!(
        "settled windows {}..{}: space {} pays space {} {net} {}",
        a.anchor_i.window,
        a.anchor_j.window,
        hex::encode(&debtor[..8]),
        hex::encode(&creditor[..8]),
        currency_display(a.currency),
    );
    Ok(())
}

/// A space id from hex.
pub fn space_id(s: &str) -> Result<SpaceId> {
    decode(s, "space id")
}

/// An account id from hex.
pub fn account_id(s: &str) -> Result<AccountId> {
    decode(s, "account id").map(AccountId)
}
