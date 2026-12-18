//! Policy, po12 — an invalid version naming the head as parent does not hide it (§2.4 p12).
//!
//! Bob writes a version of Alice's note: the object's one head. Mallory, listed nowhere in the
//! policy, writes a version of the same object under the same policy, naming Bob's as its
//! parent. Carol takes both.
//!
//! The guard: only valid versions' parent edges count (H1): Mallory's version is refused (not a
//! writer, `AskOwner` 37) and Bob's stays the head and the winner.
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{ask_owner, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po12",
    title: "An invalid child does not hide the head",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A non-writer's version naming the head as its parent is refused and leaves the \
             head and the winner as they were.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const MALLORY: Dev = Dev(2);
const CAROL: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("mallory", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let mallory = w.policy(MALLORY).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        take(w, &*mallory, &pv).await?;
        let h = bob.put(write(&owner, "note", &pv, &[], 0, "bob")).await?;
        let m = mallory
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&h),
                0,
                "mallory",
            ))
            .await?;

        ensure!(
            take(w, &*carol, &h).await?.valid(),
            "Carol refuses Bob's version"
        );
        let j = take(w, &*carol, &m).await?;
        ensure!(ask_owner(&j, 37), "Carol judges Mallory's version {j:?}");
        let heads = carol.heads(&pv, &h).await?;
        ensure!(
            heads.all == vec![h.clone()] && heads.winner == Some(h.clone()),
            "Carol's heads are {heads:?}, not Bob's version alone"
        );
        Ok(())
    })
}
