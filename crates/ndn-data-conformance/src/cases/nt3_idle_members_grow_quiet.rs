//! Notices, nt3 — a collection nobody writes in costs almost nothing.
//!
//! Alice's laptop, Bob's phone and Carol's, which only reads, follow a collection. With nothing
//! written, each one's Sync Interests thin out to one per eight base periods; Bob's next write is
//! heard at once all the same. None of them ever names Carol's phone.
//!
//! The guard: following is cheap while nothing happens, and that delays nothing.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::time::Duration;

use super::nt_kit::{PERIOD, entries, member, policy_of};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt3",
    title: "Idle members grow quiet",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "An idle member sends one Sync Interest per eight base periods, and the next write is \
             heard at once; a device that only reads is never named.",
    budget: Duration::from_secs(3_600),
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
        let (alice, bob) = (member(w, Dev(0)).await?, member(w, Dev(1)).await?);
        let carol = member(w, Dev(2)).await?;
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        let group = ndn_notice::group_of(&policy_of(&pv)?);
        let all = w.net().tap(&group).await;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let v = bob.writes(&pv, "a", &[], "one").await?;
        alice.gets(w, &[v]).await?;

        w.sleep(PERIOD * 40).await;
        let before = all.interests().len();
        w.sleep(PERIOD * 80).await;
        let sent = all.interests().len() - before;
        // Three members, one each per eight periods, and a fifth more for jitter and corrections.
        ensure!(sent <= 36, "{sent} Sync Interests in 80 idle periods");
        ensure!(sent > 0, "nobody says anything any more");

        let next = bob.writes(&pv, "a", &[], "two").await?;
        let took = alice.gets_within(w, &[next], PERIOD * 9).await?;
        w.converged(took);
        if w.net().faults().is_none() {
            ensure!(took < Duration::from_secs(2), "heard after {took:?}");
        }
        let said = entries(&all.interests());
        ensure!(!said.is_empty(), "no Sync Interest was read");
        let reader = carol.n.device();
        ensure!(
            said.iter().all(|e| e.name != reader),
            "a Sync Interest names {reader}, which only reads"
        );
        Ok(())
    })
}
