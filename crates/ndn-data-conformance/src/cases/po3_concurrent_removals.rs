//! Policy, po3 — two of the owner's devices remove two writers concurrently (§2.4 p3; heap's
//! q5).
//!
//! Alice's laptop and tablet both hold her note's policy, which lists Bob and Carol. Each has
//! taken one version of each. Without hearing from each other, the laptop removes Bob and the
//! tablet removes Carol, each keeping what it holds. Bob and Carol, unaware, write again under
//! the first version. Dan, a reader, and both of Alice's devices take everything.
//!
//! The guard: the policy forks into two heads, and both removals stick across the fork (A3):
//! each removed writer's later version is refused on every device, and what each wrote before
//! stands.
//!
//! Devices: alice's laptop and tablet (the owner), bob's phone, carol's phone, dan's phone.

use std::time::Duration;

use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po3",
    title: "Two removals on two of the owner's devices",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Concurrent removals of Bob and Carol on two of Alice's devices both stick: the \
             policy has two heads, each removed writer's later version is refused everywhere, \
             and their earlier versions stand.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const TABLET: Dev = Dev(1);
const BOB: Dev = Dev(2);
const CAROL: Dev = Dev(3);
const DAN: Dev = Dev(4);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "tablet");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dan", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let laptop = w.policy(LAPTOP).await?;
        let tablet = w.policy(TABLET).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let dan = w.policy(DAN).await?;
        let owner = person("alice");

        let pv = laptop
            .create("note", &[person("bob"), person("carol")])
            .await?;
        for p in [&tablet, &bob, &carol] {
            take(w, &**p, &pv).await?;
        }
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        let c1 = carol
            .put(write(&owner, "note", &pv, &[], 0, "carol 1"))
            .await?;
        for p in [&laptop, &tablet] {
            take(w, &**p, &b1).await?;
            take(w, &**p, &c1).await?;
        }

        let la = changed(
            &*laptop,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        let ta = changed(
            &*tablet,
            &pv,
            vec![Edit::Remove {
                person: person("carol"),
                keep: vec![c1.clone()],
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
        let c2 = carol
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&c1),
                0,
                "carol 2",
            ))
            .await?;

        for p in [&laptop, &tablet, &dan] {
            for v in [&la, &ta, &b1, &c1, &b2, &c2] {
                take(w, &**p, v).await?;
            }
        }
        let mut heads = dan.policy_heads(&pv).await?;
        heads.sort();
        let mut want = vec![la.clone(), ta.clone()];
        want.sort();
        ensure!(
            heads == want,
            "Dan's policy heads are {heads:?}, not both removals"
        );
        let all = [&laptop, &tablet, &dan];
        everywhere(w, &all, &b2, "Bob's later version", removed).await?;
        everywhere(w, &all, &c2, "Carol's later version", removed).await?;
        everywhere(w, &all, &b1, "Bob's earlier version", Judged::valid).await?;
        everywhere(w, &all, &c1, "Carol's earlier version", Judged::valid).await?;
        Ok(())
    })
}
