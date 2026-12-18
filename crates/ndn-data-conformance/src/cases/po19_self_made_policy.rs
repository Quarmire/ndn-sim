//! Policy, po19 — a self-made policy writes the owner's object (new, D3.3/D3.8).
//!
//! Bob writes a version of Alice's note: its head under Alice's policy. Mallory makes a policy
//! of her own, in which she is the owner, and under it writes a version of the very same
//! object, naming Bob's version as its parent. Carol takes everything.
//!
//! The guard: an object belongs to one policy (D3.8): Mallory's version, valid under her own
//! policy, never enters the heads of Alice's — Bob's version stays the one head and the winner.
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po19",
    title: "A self-made policy does not change the heads",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A version of the owner's object under an attacker's own policy, naming the head, \
             leaves the heads under the owner's policy unchanged.",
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
        let h = bob.put(write(&owner, "note", &pv, &[], 0, "bob")).await?;
        let pm = mallory.create("mine", &[]).await?;
        let m = mallory
            .put(write(
                &owner,
                "note",
                &pm,
                std::slice::from_ref(&h),
                0,
                "mallory",
            ))
            .await?;

        ensure!(
            take(w, &*carol, &h).await?.valid(),
            "Carol refuses Bob's version"
        );
        let before = carol.heads(&pv, &h).await?;
        let j = take(w, &*carol, &m).await?;
        ensure!(
            j.valid(),
            "under her own policy Mallory's version is {j:?} on Carol's phone"
        );
        let after = carol.heads(&pv, &h).await?;
        ensure!(
            after == before && after.all == vec![h.clone()] && after.winner == Some(h.clone()),
            "Mallory's self-made policy changed the heads from {before:?} to {after:?}"
        );
        Ok(())
    })
}
