//! Policy, po16 — a removed writer claims a fresh lane (§2.4 p16).
//!
//! Alice removes Bob, keeping his first version (written on lane 0). Bob claims lane 1, which
//! the removal's cut never named, and writes there under the version that still lists him.
//!
//! The guard: a removal refuses every stream of the person that no cut of it passes (S2): the
//! version on the fresh lane is refused as removed on every device; the first version stands.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture};
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po16",
    title: "A removed writer on a fresh lane",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A removed writer's version on a lane his removal's cut never named is refused.",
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
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        let fresh = bob
            .put(write(&owner, "note", &pv, &[], 1, "bob, lane 1"))
            .await?;

        for v in [&pv2, &b1, &fresh] {
            take(w, &*carol, v).await?;
        }
        take(w, &*alice, &fresh).await?;
        let all = [&alice, &carol];
        everywhere(w, &all, &fresh, "Bob's version on a fresh lane", removed).await?;
        everywhere(w, &all, &b1, "Bob's version inside the cut", Judged::valid).await?;
        Ok(())
    })
}
