//! Policy, po18 — a deep proof with unheld links stops at the budget (§2.4 p18).
//!
//! Bob writes a long chain of versions. Alice takes only the last and removes Bob, keeping it:
//! the removal's cut has that one tip, and everything below is reached from it only by
//! following `O_WPREV` link by link. Carol takes the removal, the tip and Bob's very first
//! version, then judges the first version, fetching each link her verdict asks for.
//!
//! The guard: a proof walk asks for at most 256 unheld links per (removal entry, tip) (C3);
//! past them the verdict is `Unproven` asking for nothing — never valid, never refused — and
//! the number of links asked stays within the budget.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{changed, fetched, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po18",
    title: "A deep proof stops at the budget",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A proof needing more than 256 unheld links stops asking at the budget, leaving the \
             version Unproven with nothing wanted.",
    budget: Duration::from_secs(7200),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
/// The links one walk may ask for (C3).
const BUDGET: usize = 256;
/// Bob's chain: deeper than the budget.
const CHAIN: usize = BUDGET + 24;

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
        let first = bob.put(write(&owner, "note", &pv, &[], 0, "bob 0")).await?;
        let mut tip = first.clone();
        for i in 1..CHAIN {
            tip = bob
                .put(write(&owner, "note", &pv, &[tip], 0, &format!("bob {i}")))
                .await?;
        }
        take(w, &*alice, &tip).await?;
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![tip.clone()],
            }],
        )
        .await?;

        for v in [&pv2, &tip] {
            take(w, &*carol, v).await?;
        }
        fetched(w, &*carol, &first).await?;
        let mut asked = 0usize;
        let last = loop {
            match carol.judge(&first).await {
                Judged::Unproven { want } if !want.is_empty() => {
                    ensure!(
                        asked <= CHAIN,
                        "Carol asked for {asked} links on a chain of {CHAIN}"
                    );
                    for n in &want {
                        fetched(w, &*carol, n).await?;
                        asked += 1;
                    }
                }
                other => break other,
            }
        };
        ensure!(
            matches!(&last, Judged::Unproven { want } if want.is_empty()),
            "after {asked} links Carol judges Bob's first version {last:?}"
        );
        ensure!(
            asked <= BUDGET,
            "Carol asked for {asked} links, over the budget of {BUDGET}"
        );
        w.measure(
            "links asked before the budget stopped the walk",
            asked as u64,
            "links",
        );
        Ok(())
    })
}
