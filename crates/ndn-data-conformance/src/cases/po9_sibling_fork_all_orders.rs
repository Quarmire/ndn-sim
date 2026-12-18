//! Policy, po9 — REVIEW-1 B3's sibling fork, in every order (§2.4 p9).
//!
//! Alice's laptop removes Bob from her note's policy; her tablet, concurrently and unaware,
//! makes a sibling version that still lists Bob (it adds Carol). Bob writes under the tablet's
//! sibling, P2′. Six readers take the removal, the sibling and Bob's version, each in one of the
//! six orders.
//!
//! The guard: a removal is sticky across every head (A3, S2), whatever version the data names:
//! every reader ends refusing Bob's version under P2′ as removed, and his version from before
//! the removal stands. Only the final state is asserted.
//!
//! Devices: alice's laptop and tablet (the owner), bob's phone, and erin's six readers.

use std::time::Duration;

use super::po_kit::{changed, fetched, permutations, person, removed, settled, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po9",
    title: "A sibling fork in all six orders",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Bob's version under a sibling head that still lists him is refused as removed by \
             every reader, in every arrival order of the removal, the sibling and the version.",
    budget: Duration::from_secs(1800),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const TABLET: Dev = Dev(1);
const BOB: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "tablet");
    p.member("bob", "phone");
    for i in 0..6 {
        p.member("erin", &format!("r{i}"));
    }
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let laptop = w.policy(LAPTOP).await?;
        let tablet = w.policy(TABLET).await?;
        let bob = w.policy(BOB).await?;
        let owner = person("alice");

        let pv = laptop.create("note", &[person("bob")]).await?;
        take(w, &*tablet, &pv).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        take(w, &*laptop, &b1).await?;
        let p2 = changed(
            &*laptop,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        let sibling = changed(&*tablet, &pv, vec![Edit::Add(person("carol"))]).await?;
        take(w, &*bob, &sibling).await?;
        let b2 = bob
            .put(write(
                &owner,
                "note",
                &sibling,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;

        let items = [p2, sibling, b2.clone()];
        for (i, order) in permutations(3).into_iter().enumerate() {
            let reader = w.policy(Dev(3 + i)).await?;
            for k in order {
                fetched(w, &*reader, &items[k]).await?;
            }
            let j = settled(w, &*reader, &b2).await?;
            ensure!(
                removed(&j),
                "reader {i} judges Bob's version under P2′ {j:?}"
            );
            let j = settled(w, &*reader, &b1).await?;
            ensure!(j.valid(), "reader {i} judges Bob's first version {j:?}");
        }
        Ok(())
    })
}
