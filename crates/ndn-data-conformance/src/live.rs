//! The neutral surface the live cases (`ch1`…`ch26`, `ndf_1`, `ndf_3`, `ndf_4`) drive: one device
//! that emits into a collection and reads one stream of what is kept there and what others emit,
//! beside [`Policy`](crate::policy::Policy), [`Access`](crate::access::Access) and
//! [`Notices`](crate::notices::Notices), which decide who may and bring what is kept.
//!
//! Nothing here asks a sender or starts a session: a device that reads finds the senders itself.
//! The last group of verbs is what a **member who holds a channel's key** can make beside them.
//!
//! One implementation runs them: `ndn-channel` over the device's `ndn-policy`, `ndn-access` and
//! `ndn-notice` (`new_live`).

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;

/// How a message is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// The newest of each path.
    Latest,
    /// Every one, in order.
    Reliable,
    /// Every one, and a listener who joins is given the last ones.
    Window,
}

/// One thing a stream told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Told {
    /// A message a device emitted.
    Live {
        path: Name,
        bytes: Bytes,
        device: Name,
        channel: u64,
        seq: u64,
    },
    /// What stands at a path now: its value (empty: somebody removed it), or nothing.
    Kept {
        path: Name,
        value: Option<Bytes>,
        device: Name,
        heads: Vec<Name>,
    },
    /// So many messages were not given.
    Lagged(u64),
    /// Messages said to be of `device` are not proven to be.
    Retracted {
        device: Name,
        channel: u64,
        from: u64,
        to: u64,
    },
    /// Nothing more comes of a channel of `device`: the refusal's next step, its number and its
    /// words.
    Ended(Name, &'static str, u8, String),
    /// This person may no longer read here.
    KeptEnded(&'static str, u8, String),
}

/// A stream, read when the case asks.
pub trait LiveItems: Send {
    /// Everything it has now, in order, without waiting.
    fn drain(&mut self) -> Vec<Told>;
}

/// One device's live data. A collection is named by any version of its policy.
#[async_trait::async_trait]
pub trait Live: Send + Sync {
    /// The device's Name.
    fn device(&self) -> Name;

    /// Send `bytes` as the message of `path` to whoever listens now.
    async fn emit(&self, policy: &Name, path: &Name, bytes: Bytes, how: How)
    -> Result<(), Failure>;

    /// What stands under `prefix`, then every change of it and everything emitted there.
    async fn get(&self, policy: &Name, prefix: &Name) -> Result<Box<dyn LiveItems>, Failure>;

    /// The value of `version`, one that [`Told::Kept`] named.
    async fn value(&self, policy: &Name, version: &Name) -> Result<Bytes, Failure>;

    /// Keep `value` at `path` as a host does: a new object, or a continuation of `parents`. Sealed
    /// where the collection has a list of readers.
    async fn put(
        &self,
        policy: &Name,
        path: &Name,
        parents: &[Name],
        value: &[u8],
    ) -> Result<Name, Failure>;

    /// End every channel in order: its listeners are told.
    async fn close(&self);

    /// Whether this device holds a session of `sender`'s channel, and then what it can forge of it.
    fn holder(&self, policy: &Name, sender: &Name, how: How) -> Option<Box<dyn Forger>>;

    /// Another program of the same device, with channels of its own.
    async fn program(&self) -> Result<std::sync::Arc<dyn Live>, Failure>;
}

/// What a member who holds a channel's key makes of it. Sending it, and where, is the caller's.
pub trait Forger: Send + Sync {
    fn channel(&self) -> u64;

    /// `/<device>/32=chan/<inst>`.
    fn sender(&self) -> Name;

    /// The message `bytes` at `path`, as the frame at `seq`.
    fn message(&self, seq: u64, path: &Name, bytes: &[u8]) -> Bytes;

    /// A checkpoint at `seq` for `lo` to `hi`, not included, which lists `frames`.
    fn checkpoint(&self, seq: u64, lo: u64, hi: u64, frames: &[Bytes]) -> Bytes;

    /// The content of an answer to `ask` in the sender's name.
    fn session(&self, ask: &Bytes) -> Result<Bytes, Failure>;
}

/// The channel and the first sequence of the channel frame `frame`.
pub fn frame_at(frame: &Bytes) -> Option<(u64, u64)> {
    ndn_channel::test_kit::read_header(frame)
}

/// A message nobody proves is taken back at most this long after it was given, when its sender's
/// checkpoints come.
pub const PROVEN_WITHIN: Duration = Duration::from_millis(42);
