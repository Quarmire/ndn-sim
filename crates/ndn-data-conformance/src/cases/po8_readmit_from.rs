//! Policy, po8 — re-admission with `FROM` (§2.4 p8).
//!
//! Alice removes Bob, keeping his first version. Bob, not yet told, writes a second. Alice then
//! re-admits him from just after that second version on his stream. Bob writes a third version
//! on the same lane, and a fourth on a lane he never used.
//!
//! The guard: a re-admission lifts the removal from its `FROM` on (S3): the third version is
//! valid; the second, below `FROM`, stays refused as removed; the first stands inside the cut;
//! and a fresh stream that the removal's cuts never named is lifted from its start, so the
//! fourth is valid.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture};
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po8",
    title: "Re-admission with FROM",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A re-admission lifts a removal from its FROM on: later versions on that stream and \
             on a fresh stream are valid; the one written between removal and FROM stays \
             refused.",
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
        let b3 = bob
            .put(write(
                &owner,
                "note",
                &pv3,
                std::slice::from_ref(&b2),
                0,
                "bob 3",
            ))
            .await?;
        let fresh = bob
            .put(write(&owner, "note", &pv3, &[], 1, "bob, fresh lane"))
            .await?;

        for v in [&pv2, &pv3, &b1, &b2, &b3, &fresh] {
            take(w, &*carol, v).await?;
        }
        take(w, &*alice, &b3).await?;
        take(w, &*alice, &fresh).await?;
        let all = [&alice, &carol];
        everywhere(w, &all, &b1, "Bob's version inside the cut", Judged::valid).await?;
        everywhere(w, &all, &b2, "Bob's version below FROM", removed).await?;
        everywhere(w, &all, &b3, "Bob's version from FROM on", Judged::valid).await?;
        everywhere(
            w,
            &all,
            &fresh,
            "Bob's version on a fresh lane",
            Judged::valid,
        )
        .await?;
        Ok(())
    })
}
