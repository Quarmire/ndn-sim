//! Objects and policy, fng5 — file-ng §4 clause 5: a relay serves unjudged, a reader judges.
//!
//! Alice keeps a file-ng-shaped collection (one item, a 12-character id) under her policy, with
//! Bob its one writer; Bob writes the item. Mallory, no writer, writes a version of the item
//! under Alice's policy; she also makes a policy of her own and under it writes the item again,
//! naming Bob's version. A relay running `ndn-object` alone (M1a, no writer authority) takes
//! Mallory's first version and serves Mallory's name while she is offline. Carol, running
//! `ndn-policy` (M4), fetches through the relay.
//!
//! The guard: a holder without writer authority stores and serves any well-formed version
//! unjudged (D7(b)); the reader judges: Mallory's version under Alice's policy is refused (not a
//! writer, `AskOwner` 37), and her self-made-policy version is not a head of the item under
//! Alice's policy — Bob's is the one head.
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone, erin's relay, carol's
//! phone.

use std::time::Duration;

use super::po_kit::{ask_owner, fetched, person, settled, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::Took;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "fng5",
    title: "A relay serves unjudged; the reader judges",
    slice: 9,
    needs: &[Feature::Objects, Feature::Policy],
    model: &["M4"],
    guards: "An ndn-object relay serves a non-writer's version unjudged; a reader with writer \
             authority refuses it, and an attacker's self-made-policy version is not a head.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const MALLORY: Dev = Dev(2);
const RELAY: Dev = Dev(3);
const CAROL: Dev = Dev(4);
/// The item's id, file-ng-shaped.
const ITEM: &str = "k3v9q2m7x4tz";

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("mallory", "phone");
    p.member("erin", "relay");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let mallory = w.policy(MALLORY).await?;
        let relay = w.objects(RELAY).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = alice.create("collection", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        take(w, &*mallory, &pv).await?;
        let b = bob
            .put(write(&owner, ITEM, &pv, &[], 0, "bob's note"))
            .await?;
        let m = mallory
            .put(write(
                &owner,
                ITEM,
                &pv,
                std::slice::from_ref(&b),
                0,
                "mallory's note",
            ))
            .await?;
        let pm = mallory.create("mine", &[]).await?;
        let m2 = mallory
            .put(write(
                &owner,
                ITEM,
                &pm,
                std::slice::from_ref(&b),
                0,
                "mallory, own policy",
            ))
            .await?;

        let wire = mallory
            .wire(&m)?
            .ok_or_else(|| Failure::new("Mallory does not hold her own version"))?;
        ensure!(
            matches!(relay.admit(wire)?, Took::New(_)),
            "the relay does not store Mallory's version unjudged"
        );
        relay.serve(&person("mallory")).await?;
        // Mallory's other versions reach Carol before she goes offline.
        take(w, &*carol, &b).await?;
        fetched(w, &*carol, &pm).await?;
        fetched(w, &*carol, &m2).await?;
        w.net().offline(MALLORY);
        w.net().forget_cached(&person("mallory")).await;

        fetched(w, &*carol, &m).await?;
        let j = settled(w, &*carol, &m).await?;
        ensure!(
            ask_owner(&j, 37),
            "Carol judges Mallory's version fetched through the relay {j:?}"
        );
        let heads = carol.heads(&pv, &b).await?;
        ensure!(
            heads.all == vec![b.clone()] && heads.winner == Some(b.clone()),
            "Carol's heads of the item under Alice's policy are {heads:?}"
        );
        Ok(())
    })
}
