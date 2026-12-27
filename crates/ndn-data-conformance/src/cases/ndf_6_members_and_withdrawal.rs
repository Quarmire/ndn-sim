//! Policy, ndf_6 (its stage-3 half) — members, a removal, and a withdrawal.
//!
//! Alice's document lists Bob and Carol; Bob writes a version and every device takes it. Alice
//! removes Bob, keeping that version. Bob writes again. Dan's phone, which has not heard of the
//! removal, takes Bob's new version: it is the document's head there. Then the removal reaches
//! Dan.
//!
//! The guard: `members()` lists the writers and, after the removal, Bob among the removed (S5);
//! nothing new of Bob's counts and what he wrote before stays; a device that showed the later
//! value withdraws it once the policy arrives — its heads fall back to Bob's earlier version and
//! `take_changed` names the document.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, dan's phone.

use std::time::Duration;

use super::po_kit::{changed, fetched, person, removed, settled, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ndf_6",
    title: "Members, a removal, and a withdrawal",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "After Bob's removal members() lists him as removed, his later version counts \
             nowhere and his earlier one stays; a device that showed the later value withdraws \
             it when the policy arrives.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const DAN: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dan", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let dan = w.policy(DAN).await?;
        let owner = person("alice");

        let pv = alice
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "doc", &pv, &[], 0, "bob 1")).await?;
        for p in [&alice, &carol, &dan] {
            take(w, &**p, &b1).await?;
        }
        let sorted = |mut v: Vec<ndn_heap::Name>| {
            v.sort();
            v
        };
        let m = alice.members(&pv).await?;
        ensure!(
            sorted(m.writers.clone())
                == sorted(vec![owner.clone(), person("bob"), person("carol")])
                && m.removed.is_empty(),
            "before the removal Alice's members are {m:?} (the owner is always one)"
        );

        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        let m = alice.members(&pv).await?;
        ensure!(
            sorted(m.writers.clone()) == sorted(vec![owner.clone(), person("carol")])
                && m.removed == vec![person("bob")],
            "after the removal Alice's members are {m:?}"
        );
        let b2 = bob
            .put(write(
                &owner,
                "doc",
                &pv,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;

        ensure!(
            take(w, &*dan, &b2).await?.valid(),
            "Dan refuses Bob's later version"
        );
        let heads = dan.heads(&pv, &b1).await?;
        ensure!(
            heads.all == vec![b2.clone()],
            "before the removal reaches him Dan shows {heads:?}, not Bob's later version"
        );

        dan.take_changed();
        fetched(w, &*dan, &pv2).await?;
        dan.refresh().await?;
        let heads = dan.heads(&pv, &b1).await?;
        ensure!(
            heads.all == vec![b1.clone()] && heads.winner == Some(b1.clone()),
            "after the removal Dan shows {heads:?}, not Bob's earlier version"
        );
        let changed = dan.take_changed().unwrap_or_default();
        let document = ndn_object::VersionName::parse(b1.clone()).map(|v| v.pid());
        // The policy governs the document it is named after: one oid for both.
        ensure!(
            document.is_ok_and(|d| changed == [d]),
            "Dan's changed objects are {changed:?}, not the document once"
        );
        let j = settled(w, &*dan, &b2).await?;
        ensure!(removed(&j), "Dan judges Bob's later version {j:?}");
        for p in [&carol, &alice] {
            fetched(w, &**p, &pv2).await?;
            let j = take(w, &**p, &b2).await?;
            ensure!(removed(&j), "{} judges Bob's later version {j:?}", p.key());
            let j = settled(w, &**p, &b1).await?;
            ensure!(j.valid(), "{} judges Bob's earlier version {j:?}", p.key());
        }
        let m = dan.members(&pv).await?;
        ensure!(
            m.removed == vec![person("bob")],
            "Dan's members after the removal are {m:?}"
        );
        Ok(())
    })
}
