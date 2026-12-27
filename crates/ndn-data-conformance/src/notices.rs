//! The neutral surface the notice cases (`nt1`…`nt19`, `ndf_10`) drive: one device announcing its
//! versions in each collection's sync group and following the others (SHAPES-DATA-CORE §13.5),
//! beside [`Policy`](crate::policy::Policy), whose verdicts decide what counts.
//!
//! Everything here is by Name and number. What a device asks and sends is read off the network
//! ([`Net::tap`](crate::world::Net::tap)), as another member would see it.
//!
//! One implementation runs them: `ndn-notice` over the device's `ndn-policy` and `ndn-object`
//! (`new_notices`).

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;

/// How a followed collection stands on a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing {
    /// Devices with an accepted notice.
    pub devices: usize,
    /// What is still to be fetched.
    pub owed: usize,
    /// Held versions not judged yet.
    pub unproven: usize,
    pub on_hold: bool,
}

/// One device's notices, as the cases drive them. A collection is named by any version of its
/// policy.
#[async_trait::async_trait]
pub trait Notices: Send + Sync {
    /// The device's Name.
    fn device(&self) -> Name;

    /// Follow the collection and announce this device's versions of it.
    async fn join(&self, policy: &Name) -> Result<(), Failure>;

    /// Wait until everything written so far is announced.
    async fn announced(&self, policy: &Name) -> Result<(), Failure>;

    /// While `on`, nothing is announced.
    fn hold(&self, on: bool);

    /// Ask for these Names too.
    fn want(&self, policy: &Name, names: &[Name]) -> Result<(), Failure>;

    fn standing(&self, policy: &Name) -> Result<Standing, Failure>;

    /// How many devices were caught numbering twice since the last call.
    fn forks(&self) -> usize;

    /// The objects of which a version became valid or stopped being valid since the last call
    /// (their policy object identifiers, each once); `None`: anything may have.
    fn take_changed(&self) -> Option<Vec<Name>>;

    /// Fetch the value of the held version `version`, from the members' held copies too.
    async fn fetch_value(&self, policy: &Name, version: &Name) -> Result<(), Failure>;

    /// What this device gives of the certificates of `key` is what its node holds of them now:
    /// [`World::expire`](crate::world::World::expire) rewrites a certificate in place, where a
    /// real one ends by itself.
    fn hold_certificates_of(&self, key: &Name) -> Result<(), Failure>;

    /// The notices of `device` held here in the collection, by number.
    fn log(&self, policy: &Name, device: &Name) -> Result<Vec<(u64, Bytes)>, Failure>;
}
