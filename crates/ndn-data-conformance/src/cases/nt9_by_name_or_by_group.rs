//! Notices, nt9 — the group decides nothing.
//!
//! Alice's document forks and merges between Bob and Carol, who follow it. Dave's phone follows
//! nothing: it is handed every version by Name, the last first. In the end it has the same heads
//! as those who followed.
//!
//! The guard: how a version came says nothing of what it counts for.
//!
//! Devices: alice's laptop (the owner), bob's, carol's and dave's phones.

use std::time::Duration;

use super::nt_kit::member;
use super::po_kit::{person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt9",
    title: "By Name or by the group, the same heads",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "Versions handed over by Name in another order give the heads the group gives.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dave", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, Dev(2)).await?,
        );
        let owner = person("alice");
        let pv = alice
            .p
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let mut all = vec![pv.clone()];
        let mut tops = Vec::new();
        for round in 0..3 {
            let mut next = Vec::new();
            for (m, who) in [(&bob, "bob"), (&carol, "carol")] {
                let text = format!("{who} {round}");
                let v = m.p.put(write(&owner, "doc", &pv, &tops, 0, &text)).await?;
                all.push(v.clone());
                next.push(v);
            }
            for m in [&alice, &bob, &carol] {
                m.gets(w, &next).await?;
            }
            tops = if round == 1 {
                next
            } else {
                vec![next.remove(0)]
            };
        }
        let dave = w.policy(Dev(3)).await?;
        for v in all.iter().rev() {
            take(w, &*dave, v).await?;
        }
        dave.refresh().await?;
        let mut mine = dave.heads(&pv, &all[1]).await?;
        mine.all.sort();
        for m in [&alice, &bob, &carol] {
            let mut theirs = m.p.heads(&pv, &all[1]).await?;
            theirs.all.sort();
            ensure!(
                theirs == mine,
                "{} has {theirs:?}, Dave {mine:?}",
                m.n.device()
            );
        }
        Ok(())
    })
}
