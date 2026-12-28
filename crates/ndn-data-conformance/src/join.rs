//! The neutral surface the join cases (`jn1`…`jn12`, `ndf_5`, `ndf_8`) drive: one device making
//! codes that let another person into a collection, and joining by a code another person gave.
//!
//! A refusal is a [`Failure`] that says `refused <next step> <number>: <why>`. What anybody may
//! then read or write is asked of [`Policy`](crate::policy::Policy) and
//! [`Access`](crate::access::Access), and what crossed the network is read off the relay
//! ([`Net::tap`](crate::world::Net::tap)).
//!
//! One implementation runs them: `ndn-join` (`new_join`).

use std::time::Duration;

use ndn_heap::Name;

use crate::case::Failure;

/// What a code is to offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeOffer {
    /// Whether its holder writes; else they read only.
    pub write: bool,
    /// How long the code is good for.
    pub valid_for: Duration,
    /// The one person, let go before, whom the code brings back.
    pub readmit: Option<Name>,
}

/// To write, for a day.
impl Default for CodeOffer {
    fn default() -> Self {
        CodeOffer {
            write: true,
            valid_for: Duration::from_secs(24 * 3600),
            readmit: None,
        }
    }
}

/// A code just made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeMade {
    /// What the inviter gives the other person.
    pub text: String,
    /// What the inviting device knows the code by.
    pub id: [u8; 16],
}

/// What became of a code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeIs {
    /// It lets somebody in.
    Open,
    /// It let this person in.
    Used(Name),
    /// Its time is over.
    Expired,
    /// The inviter ended it.
    Closed,
}

/// A code as the device that made it lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeHeld {
    /// What the device knows it by.
    pub id: [u8; 16],
    /// What became of it.
    pub is: CodeIs,
    /// The next step, the number and the words of why the last ask got no yes.
    pub waiting: Option<(&'static str, u8, String)>,
}

/// A collection this device was let into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinedRead {
    /// A version of its policy that is in force here.
    pub policy: Name,
    /// Whether this person writes in it.
    pub write: bool,
    /// Who made the code.
    pub inviter: Name,
}

/// One device's codes and joins, as the cases drive them. A collection is named by any version of
/// its policy.
#[async_trait::async_trait]
pub trait Joining: Send + Sync {
    /// The device's Name.
    fn device(&self) -> Name;

    /// A code that lets one person into the collection.
    async fn invite(&self, policy: &Name, offer: CodeOffer) -> Result<CodeMade, Failure>;

    /// End the code `id`.
    async fn close_code(&self, id: &[u8; 16]) -> Result<(), Failure>;

    /// The codes of this device.
    fn codes(&self) -> Vec<CodeHeld>;

    /// Join by the code `text`; returns once the collection can be used.
    async fn join(&self, text: &str) -> Result<JoinedRead, Failure>;

    /// How many collections this device was let into, and how many of them lack something.
    fn joined(&self) -> (usize, usize);

    /// Whether the device has an address to be reached at.
    fn has_address(&self, has: bool);
}
