//! Policy, po15 — re-admission is not retroactive (§2.4 p15).
//!
//! Alice removes Bob, keeping his first version. Bob, offline and unaware, writes a second
//! version, then a third. Alice re-admits him from just after the second. Bob writes a fourth.
//!
//! The guard: a re-admission lifts the removal only from its `FROM` on (S3, R3o): the second
//! version — written while he was removed, below `FROM` — stays refused, on Alice's device as on
//! Carol's; the third and fourth, at or above `FROM`, are valid; the first stands.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture};
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po15",
    title: "Re-admission is not retroactive",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Versions a removed writer made before his re-admission's FROM stay refused after \
             it; those from FROM on are valid.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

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
        take(w, &*alice, &b1).await?;
        w.net().offline(BOB);
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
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
        w.net().online(BOB);
        take(w, &*alice, &b2).await?;
        let pv3 = changed(
            &*alice,
            &pv2,
            vec![Edit::Readmit {
                person: person("bob"),
                after: vec![b2.clone()],
            }],
        )
        .await?;
        take(w, &*bob, &pv3).await?;
        let b4 = bob
            .put(write(
                &owner,
                "note",
                &pv3,
                std::slice::from_ref(&b3),
                0,
                "bob 4",
            ))
            .await?;

        for v in [&pv2, &pv3, &b1, &b2, &b3, &b4] {
            take(w, &*carol, v).await?;
        }
        take(w, &*alice, &b3).await?;
        take(w, &*alice, &b4).await?;
        let all = [&alice, &carol];
        everywhere(w, &all, &b1, "Bob's version inside the cut", Judged::valid).await?;
        everywhere(w, &all, &b2, "Bob's version while removed", removed).await?;
        everywhere(w, &all, &b3, "Bob's version at FROM", Judged::valid).await?;
        everywhere(w, &all, &b4, "Bob's version after FROM", Judged::valid).await?;
        Ok(())
    })
}
