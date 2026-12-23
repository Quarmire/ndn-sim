//! Access, ac7 (§2.3 a7) — a reader added with the history opens what came before.
//!
//! Alice's document lists Bob; Alice seals two values. She adds Dave with `History`. Dave opens
//! both earlier values through the history packets made for him under the earlier list
//! version, and a value sealed after.
//!
//! The guard: adding a reader renames nothing (the earlier versions keep their Names and stay
//! valid); history reaches a new reader through key packets only.
//!
//! Devices: alice's laptop (the owner), bob's phone, dave's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, packets, reads, sealed};
use super::po_kit::{person, settled};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac7",
    title: "A reader added with the history",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A reader added with History opens earlier values through history packets under \
             the earlier list version; no earlier version is renamed or re-sealed.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const DAVE: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("dave", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (dave, dave_a) = (w.policy(DAVE).await?, w.access(DAVE).await?);
        let owner = person("alice");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[],
            &[(person("bob"), Reading::Now)],
        )
        .await?;
        let one = sealed(w, &*alice_a, &*alice, &pv, &[], "one").await?;
        let two = sealed(w, &*alice_a, &*alice, &pv, &[], "two").await?;
        let (first_list, _) = alice_a.sealed_parts(&one).await?;
        let before = packets(&*alice_a, &first_list)?;

        let added = alice_a
            .change_list(
                &pv,
                &[
                    (person("bob"), Reading::Now),
                    (person("dave"), Reading::History),
                ],
            )
            .await?;
        ensure!(
            added.pending.is_empty() && added.history_pending == 0,
            "adding Dave left {:?} pending and {} history packets",
            added.pending,
            added.history_pending
        );
        let after = packets(&*alice_a, &first_list)?;
        ensure!(
            after.len() == before.len() + 1,
            "the earlier list version has {} key packets after adding Dave, {} before (one \
             history packet for Dave)",
            after.len(),
            before.len()
        );
        let three = sealed(w, &*alice_a, &*alice, &added.policy, &[], "three").await?;

        hand_over(w, &*alice_a, &*dave, &owner).await?;
        for (v, text) in [(&one, "one"), (&two, "two"), (&three, "three")] {
            reads(w, &*dave_a, &*dave, v, text).await?;
        }
        for v in [&one, &two] {
            let j = settled(w, &*alice, v).await?;
            ensure!(j.valid(), "after adding Dave Alice judges {v} {j:?}");
        }
        Ok(())
    })
}
