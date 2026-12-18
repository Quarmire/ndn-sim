//! Policy, po1 — a writer removed while offline (§2.4 p1; heap's c02, q2).
//!
//! Alice owns a note's policy and lists Bob as a writer. Bob writes once; Carol and Alice take
//! it. Bob goes offline, and Alice removes him, keeping what she holds of his. Bob, still
//! offline and unaware, writes again under the policy version he holds, then comes back. Carol
//! takes Bob's second version before Alice's change reaches her: under the version it names it
//! is valid, as she can know nothing else. Once she fetches the change it is refused, and Bob's
//! first version stands, on every device.
//!
//! The guard: removal is sticky across every head a device holds (S2); what the removed writer
//! wrote inside the cut stands.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{changed, everywhere, person, removed, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po1",
    title: "A writer removed while offline",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Bob's versions from before his removal stay valid; the one he wrote offline \
             afterwards is refused on every device once the removing policy version arrives.",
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
        let first = bob
            .put(write(&owner, "note", &pv, &[], 0, "bob, before"))
            .await?;
        ensure!(
            take(w, &*carol, &first).await?.valid(),
            "Carol does not take Bob's first version"
        );
        ensure!(
            take(w, &*alice, &first).await?.valid(),
            "Alice does not take Bob's first version"
        );

        w.net().offline(BOB);
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![first.clone()],
            }],
        )
        .await?;
        let later = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&first),
                0,
                "bob, after",
            ))
            .await?;
        w.net().online(BOB);

        let before = take(w, &*carol, &later).await?;
        ensure!(
            before.valid(),
            "Carol, not holding the removal, judges Bob's later version {before:?}"
        );
        take(w, &*carol, &pv2).await?;
        take(w, &*alice, &later).await?;
        let all = [&alice, &bob, &carol];
        take(w, &*bob, &pv2).await?;
        everywhere(w, &all, &later, "Bob's later version", removed).await?;
        everywhere(w, &all, &first, "Bob's first version", Judged::valid).await?;
        Ok(())
    })
}
