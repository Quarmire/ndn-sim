//! Policy, po14 — a forged hint naming an unheld policy version (§2.4 p14).
//!
//! Bob writes a version of Alice's note; Carol takes it. Mallory then writes a version of the
//! same object naming, as its policy version, a Name under Alice's policy that no version has —
//! a forged hint that a newer policy exists — and Carol is delivered it.
//!
//! The guard: `Unproven` arises only from authenticated references (S4): Mallory's own version
//! waits for the Name it names, and nothing else changes — Bob's version stays valid and the
//! object's heads are what they were.
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::{object_prefix, version_name};
use super::po_kit::{fetched, person, settled, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Judged;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po14",
    title: "A forged hint changes no verdict",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A version naming an unheld, nonexistent policy version leaves every other verdict \
             and the object's heads unchanged.",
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
        ensure!(
            take(w, &*carol, &h).await?.valid(),
            "Carol refuses Bob's version"
        );
        let before = carol.heads(&pv, &h).await?;

        let forged = version_name(&object_prefix(&pv), b"a newer policy, says mallory");
        let m = mallory
            .put(write(
                &owner,
                "note",
                &forged,
                std::slice::from_ref(&h),
                0,
                "mallory",
            ))
            .await?;
        fetched(w, &*carol, &m).await?;
        let j = carol.judge(&m).await;
        ensure!(
            matches!(&j, Judged::Unproven { want } if *want == vec![forged.clone()]),
            "Carol judges Mallory's version {j:?}, not waiting for the Name it names"
        );
        let j = settled(w, &*carol, &h).await?;
        ensure!(
            j.valid(),
            "after the forged hint Carol judges Bob's version {j:?}"
        );
        let after = carol.heads(&pv, &h).await?;
        ensure!(
            after == before,
            "the forged hint changed Carol's heads from {before:?} to {after:?}"
        );
        Ok(())
    })
}
