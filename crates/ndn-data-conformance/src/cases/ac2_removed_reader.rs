//! Access, ac2 (§2.3 a2) — a removed reader opens what was sealed before, not after.
//!
//! Alice's document lists Bob and Carol as readers; Bob also writes. Alice seals a value and
//! Carol opens it. Alice removes Carol from the list and seals again: Carol, holding the new
//! list version and every key packet under it, opens nothing of that value. Bob has not seen
//! the change: he seals under the list he holds, and Carol reads that value (R4b, the old-list
//! residual), which stays valid.
//!
//! The guard: a removal takes effect for what is sealed under the new list, and a writer that
//! has not seen it seals under the old one (stated, R4b).
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, opens_nothing, reads, sealed};
use super::po_kit::{person, settled};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac2",
    title: "A removed reader opens the old, not the new",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "After Carol's removal she opens nothing sealed under the new list; what was sealed \
             before, and what a writer that has not seen the change seals under the old list, \
             she opens (R4b).",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB).await?, w.access(BOB).await?);
        let (carol, carol_a) = (w.policy(CAROL).await?, w.access(CAROL).await?);
        let owner = person("alice");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[person("bob")],
            &[
                (person("bob"), Reading::Now),
                (person("carol"), Reading::Now),
            ],
        )
        .await?;
        let before = sealed(w, &*alice_a, &*alice, &pv, &[], "before").await?;
        hand_over(w, &*alice_a, &*bob, &owner).await?;
        hand_over(w, &*alice_a, &*carol, &owner).await?;
        reads(w, &*carol_a, &*carol, &before, "before").await?;
        super::po_kit::take(w, &*bob, &pv).await?;

        let removed = alice_a
            .change_list(&pv, &[(person("bob"), Reading::Now)])
            .await?;
        let after = sealed(w, &*alice_a, &*alice, &removed.policy, &[], "after").await?;
        opens_nothing(w, &*carol_a, &*carol, &*alice_a, &after).await?;
        reads(w, &*carol_a, &*carol, &before, "before").await?;

        // Bob holds only the policy version before the change.
        let old = sealed(w, &*bob_a, &*bob, &pv, &[], "old list").await?;
        reads(w, &*carol_a, &*carol, &old, "old list").await?;
        let j = settled(w, &*alice, &old).await?;
        ensure!(
            j.valid(),
            "Alice judges Bob's value sealed under the old list {j:?} (R4b: valid)"
        );
        Ok(())
    })
}
