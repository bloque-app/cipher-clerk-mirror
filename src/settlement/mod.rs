//! Settlement between spaces: the window statement and the bilateral
//! check.
//!
//! A space's payments to a peer accumulate in its pseudo-accounts with
//! that peer (`conventions::PseudoAccount`). Over a window of its root
//! chain, from one anchor to a later one, what it owes the peer net is
//! how much more `outgoing_to(peer)` grew than `incoming_from(peer)`.
//!
//! - [`window`] computes that statement from the two rows as read at
//!   each anchor. Everything in its output but the space and the
//!   anchors, which the host binds, is derived from the rows: an
//!   attestable method runs it over witnessed reads, and its public
//!   output is the [`NetFlow`].
//! - [`reconcile`] is the JAM agent's bilateral check of two spaces'
//!   statements: the spaces pair, the currencies and windows agree, and
//!   the nets cancel. The agent then moves the net between the spaces'
//!   aggregates, and refuses one that would take an aggregate below
//!   zero.
//!
//! **The nets cancel only at a consistent cut:** B must have credited
//! before its anchor every payment A debited before its own, and none
//! after. A payment in flight at a boundary leaves A's window above B's
//! by its amount; the window from the same start to a later anchor,
//! once B has credited it, reconciles. Which cuts the spaces settle at
//! is the protocol's.

use alloc::vec::Vec;

use crate::codec::{self, Codec, Record, Tagged};
use crate::conventions::{Flow, PseudoAccount};
use crate::ids::SpaceId;
use crate::kernel::Value;
use crate::types::{Account, Layer};

/// A point of a space's root chain: the window it closes, and the
/// space-level root at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub window: u64,
    pub root: [u8; 32],
}

/// The window number, then the root.
impl Codec for Anchor {
    fn encode(&self, out: &mut Vec<u8>) {
        self.window.encode(out);
        self.root.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        Some(Anchor {
            window: Codec::decode(input)?,
            root: Codec::decode(input)?,
        })
    }
}

/// The public output of a window statement: what `from_space` owes
/// `to_space` in `currency` for the payments between `anchor_i` and
/// `anchor_j`, net.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFlow {
    pub from_space: SpaceId,
    pub to_space: SpaceId,
    pub currency: u32,
    pub anchor_i: Anchor,
    pub anchor_j: Anchor,
    /// Positive when `from_space` owes `to_space`, negative when it is
    /// owed.
    pub net: i128,
}

/// A statement that leaves a space.
impl Record for NetFlow {
    const VERSION: u8 = 1;
}

/// Hashed into the proof that carries it.
impl Tagged for NetFlow {
    const DOMAIN: &'static [u8] = b"cipher-clerk/net-flow";
}

/// The version, then the fields in declaration order, the net as 16
/// bytes of two's complement.
impl Codec for NetFlow {
    fn encode(&self, out: &mut Vec<u8>) {
        codec::put_version::<Self>(out);
        self.from_space.encode(out);
        self.to_space.encode(out);
        self.currency.encode(out);
        self.anchor_i.encode(out);
        self.anchor_j.encode(out);
        self.net.encode(out);
    }

    fn decode(input: &mut &[u8]) -> Option<Self> {
        codec::version::<Self>(input)?;
        Some(NetFlow {
            from_space: Codec::decode(input)?,
            to_space: Codec::decode(input)?,
            currency: Codec::decode(input)?,
            anchor_i: Codec::decode(input)?,
            anchor_j: Codec::decode(input)?,
            net: Codec::decode(input)?,
        })
    }
}

/// Why rows yield no window statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// `anchor_j` does not close a later window than `anchor_i`.
    AnchorsOutOfOrder,
    /// A row is not a pseudo-account, or is a decoy of one.
    NotAPseudoAccount,
    /// Not exactly one `outgoing_to` and one `incoming_from` row at an
    /// anchor.
    RowsIncomplete,
    /// Rows name different peers or currencies, or an account's row at
    /// `anchor_j` has another journal or owner than at `anchor_i`.
    RowsDisagree,
    /// An account's row at `anchor_j` is older than at `anchor_i`.
    RowsOutOfOrder,
    /// The rows' peer is the space itself.
    SameSpace,
}

/// The window statement: what `space` owes the peer its pseudo-account
/// rows name, in their currency, for the payments between two anchors.
///
/// `space`, `anchor_i` and `anchor_j` are what the host binds: the
/// space whose state it read, and the anchors whose roots it read
/// `rows_at_i` and `rows_at_j` against. Each set of rows is that
/// space's `outgoing_to(peer)` and `incoming_from(peer)` rows, in
/// either order; the peer and the currency come from them, and rows
/// that disagree are refused.
pub fn window(
    space: SpaceId,
    anchor_i: Anchor,
    rows_at_i: &[Account<Value>],
    anchor_j: Anchor,
    rows_at_j: &[Account<Value>],
) -> Result<NetFlow, WindowError> {
    if anchor_j.window <= anchor_i.window {
        return Err(WindowError::AnchorsOutOfOrder);
    }
    let [(outgoing, out_i), (incoming, in_i)] = pair(rows_at_i)?;
    let [(_, out_j), (_, in_j)] = pair(rows_at_j)?;
    if incoming.peer != outgoing.peer || incoming.currency != outgoing.currency {
        return Err(WindowError::RowsDisagree);
    }
    if outgoing.peer == space {
        return Err(WindowError::SameSpace);
    }
    for (at_i, at_j) in [(out_i, out_j), (in_i, in_j)] {
        // The same pseudo-account at both anchors: its id, so its flow,
        // peer and currency, and the fields no transfer changes.
        if at_j.id != at_i.id || at_j.journal_id != at_i.journal_id || at_j.owner != at_i.owner {
            return Err(WindowError::RowsDisagree);
        }
        if at_j.timestamp < at_i.timestamp {
            return Err(WindowError::RowsOutOfOrder);
        }
    }
    let grew = |at_i: &Account<Value>, at_j: &Account<Value>| {
        at_j.net(Layer::Settled) - at_i.net(Layer::Settled)
    };
    Ok(NetFlow {
        from_space: space,
        to_space: outgoing.peer,
        currency: outgoing.currency,
        anchor_i,
        anchor_j,
        // Each net is within ±2^64, so neither difference overflows.
        net: grew(out_i, out_j) - grew(in_i, in_j),
    })
}

/// The `outgoing_to` and `incoming_from` rows among `rows`, exactly one
/// of each, with what each says.
fn pair(rows: &[Account<Value>]) -> Result<[(PseudoAccount, &Account<Value>); 2], WindowError> {
    let mut found = [None, None];
    for row in rows {
        let pseudo = PseudoAccount::of(row).ok_or(WindowError::NotAPseudoAccount)?;
        let slot = match pseudo.flow {
            Flow::Outgoing => 0,
            Flow::Incoming => 1,
        };
        if found[slot].replace((pseudo, row)).is_some() {
            return Err(WindowError::RowsIncomplete);
        }
    }
    match found {
        [Some(outgoing), Some(incoming)] => Ok([outgoing, incoming]),
        _ => Err(WindowError::RowsIncomplete),
    }
}

/// Why two statements do not settle each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileError {
    /// Each statement's destination is not the other's source, or a
    /// statement names one space twice.
    SpacesDoNotPair,
    CurrencyMismatch,
    /// The statements cover different windows, or a statement's
    /// anchors are out of order.
    WindowsDisagree,
    /// The nets do not sum to zero.
    NetsDoNotCancel,
}

/// The JAM agent's bilateral check of two spaces' window statements:
/// the spaces pair, the currency agrees, both cover the same windows,
/// and the nets cancel. Each statement's anchors are in its own space's
/// root chain, which the agent checks against its record of anchors.
pub fn reconcile(a: &NetFlow, b: &NetFlow) -> Result<(), ReconcileError> {
    if a.from_space == a.to_space || a.from_space != b.to_space || a.to_space != b.from_space {
        return Err(ReconcileError::SpacesDoNotPair);
    }
    if a.currency != b.currency {
        return Err(ReconcileError::CurrencyMismatch);
    }
    if a.anchor_i.window != b.anchor_i.window
        || a.anchor_j.window != b.anchor_j.window
        || a.anchor_j.window <= a.anchor_i.window
    {
        return Err(ReconcileError::WindowsDisagree);
    }
    if a.net.checked_add(b.net) != Some(0) {
        return Err(ReconcileError::NetsDoNotCancel);
    }
    Ok(())
}
