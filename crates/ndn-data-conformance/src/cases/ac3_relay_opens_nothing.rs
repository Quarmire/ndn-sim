//! Access, ac3 (§2.3 a3; retold from heap's `c28`) — a relay holds and serves, and opens nothing.
//!
//! Alice's document lists Bob. Alice seals a value. Ray's relay takes the sealed version, the
//! list version and every key packet, and serves Alice's name. Alice goes offline; Bob takes
//! all of it from the relay alone and opens the value.
//!
//! The guard: a holder that is no reader carries sealed values, list versions and key packets
//! to readers, and opens none of them.
//!
//! Devices: alice's laptop (the owner), bob's phone, ray's relay.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, opens_nothing, reads, sealed};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac3",
    title: "A relay carries sealed values and opens none",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A relay holding and serving a sealed value, its list version and its key packets \
             opens nothing; a reader takes them from the relay alone and opens the value.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const RELAY: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("ray", "relay");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB).await?, w.access(BOB).await?);
        let (relay, relay_a) = (w.policy(RELAY).await?, w.access(RELAY).await?);
        let owner = person("alice");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[],
            &[(person("bob"), Reading::Now)],
        )
        .await?;
        let v = sealed(w, &*alice_a, &*alice, &pv, &[], "carried").await?;
        opens_nothing(w, &*relay_a, &*relay, &*alice_a, &v).await?;
        relay.serve(&owner).await?;

        w.net().offline(ALICE);
        w.net().forget_cached(&owner).await;
        hand_over(w, &*relay_a, &*bob, &owner).await?;
        reads(w, &*bob_a, &*bob, &v, "carried").await?;
        Ok(())
    })
}
