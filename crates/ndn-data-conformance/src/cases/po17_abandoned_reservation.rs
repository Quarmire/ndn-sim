//! Policy, po17 — an abandoned reservation skips positions (§2.4 p17).
//!
//! Bob writes a version, then reserves three positions of his stream and signs none of them (a
//! writer that crashed, or gave up). His next version takes the position after them and names
//! the first as its previous one. Alice removes him, keeping both.
//!
//! The guard: positions are never reused and skipped ones are no gap (L3, B6.4): the second
//! version's `O_WPREV` names the first across the skipped positions, so the removal's proof
//! walks from its tip down to the first version: both stand; Bob's later version is refused.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::{wprev, wseq};
use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po17",
    title: "An abandoned reservation skips positions",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A version after an abandoned reservation sits past the skipped positions, names \
             the previous version, and the removal's proof passes through it.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
/// Positions reserved and never signed.
const SKIPPED: u8 = 3;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        bob.abandon(&pv, 0, SKIPPED).await?;
        let b2 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;
        let wire = |n: &ndn_heap::Name| {
            bob.wire(n)?
                .ok_or_else(|| Failure::new(format!("Bob does not hold {n}")))
        };
        let (_, s1) = wseq(&wire(&b1)?)?;
        let (_, s2) = wseq(&wire(&b2)?)?;
        ensure!(
            s2 == s1 + 1 + u64::from(SKIPPED),
            "Bob's second version is at {s2}, his first at {s1}: the reservation was not skipped"
        );
        ensure!(
            wprev(&wire(&b2)?)? == Some(b1.clone()),
            "Bob's second version does not name his first across the skipped positions"
        );

        take(w, &*alice, &b1).await?;
        take(w, &*alice, &b2).await?;
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b2.clone()],
            }],
        )
        .await?;
        let b3 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b2),
                0,
                "bob 3",
            ))
            .await?;
        for v in [&pv2, &b1, &b2, &b3] {
            take(w, &*carol, v).await?;
        }
        let all = [&carol];
        everywhere(w, &all, &b1, "Bob's first version", Judged::valid).await?;
        everywhere(w, &all, &b2, "Bob's version past the skip", Judged::valid).await?;
        everywhere(w, &all, &b3, "Bob's version after his removal", removed).await?;
        Ok(())
    })
}
