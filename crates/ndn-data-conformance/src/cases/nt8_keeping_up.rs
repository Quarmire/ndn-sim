//! Notices, nt8 — a writer that never pauses.
//!
//! Bob's phone writes five times a second for a minute. Carol reads along: at any moment she is
//! only a little behind, and she is never made to wait for him to stop.
//!
//! The guard: following keeps up with a writer.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::time::Duration;

use super::nt_kit::member;
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt8",
    title: "A reader keeps up with a writer",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A reader stays a bounded number of versions behind a writer that never pauses.",
    budget: Duration::from_secs(1_800),
    plan,
    run,
};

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
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, Dev(2)).await?,
        );
        let pv = alice.p.create("log", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let faulty = w.net().faults().is_some();
        let mut vs = Vec::new();
        let mut worst = 0;
        for i in 0..300 {
            vs.push(bob.writes(&pv, &format!("line{i}"), &[], "line").await?);
            w.sleep(Duration::from_millis(200)).await;
            if i % 25 == 24 {
                let mut behind = 0;
                for v in &vs {
                    behind += usize::from(carol.p.wire(v)?.is_none());
                }
                worst = worst.max(behind);
            }
        }
        w.measure("most versions behind", worst as u64, "versions");
        // On the faulty network five looks in a row may bring nothing: five asks of 4 s and the
        // pauses of 1 to 16 s after them, at five versions a second.
        let most = if faulty { (5 * 4 + 31) * 5 } else { 25 };
        ensure!(worst <= most, "Carol was {worst} versions behind");
        carol.gets(w, &vs).await
    })
}
