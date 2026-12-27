//! Notices, nt18 — somebody answers for Bob before he can.
//!
//! Mallory loses Bob's first announcement (his phone is out of reach at that moment) and from
//! then on sends vectors that already carry his number and more, several a second, so that
//! nobody seems to be behind. The others still hear of his write within four base periods.
//!
//! The guard: a flood can delay news, and no longer than that.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones, mallory's phone.

use std::time::Duration;

use super::nt_kit::{PERIOD, member, policy_of, shout};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt18",
    title: "Covering vectors for ever",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "With the first announcement lost and covering vectors sent for ever, a write is \
             still heard within four base periods.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, BOB).await?,
            member(w, Dev(2)).await?,
        );
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let first = bob.writes(&pv, "a", &[], "one").await?;
        for m in [&alice, &carol] {
            m.gets(w, std::slice::from_ref(&first)).await?;
        }
        let (p, conn) = (policy_of(&pv)?, w.net().app_face(Dev(3)));
        let covering = [(bob.n.device(), 1 << 50), (alice.n.device(), 1 << 50)];
        let flood = {
            let p = p.clone();
            tokio::spawn(async move {
                loop {
                    let _ = shout(&conn, &p, &covering).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            })
        };
        w.net().offline(BOB);
        let next = bob.writes(&pv, "a", &[first], "two").await?;
        bob.n.announced(&pv).await?;
        w.sleep(Duration::from_secs(1)).await;
        w.net().online(BOB);
        let clean = w.net().faults().is_none();
        let limit = if clean {
            PERIOD * 4
        } else {
            super::nt_kit::LONG
        };
        let mut took = Duration::ZERO;
        for m in [&alice, &carol] {
            took = took.max(m.gets_within(w, std::slice::from_ref(&next), limit).await?);
        }
        flood.abort();
        w.converged(took);
        ensure!(!clean || took <= PERIOD * 4, "heard only after {took:?}");
        Ok(())
    })
}
