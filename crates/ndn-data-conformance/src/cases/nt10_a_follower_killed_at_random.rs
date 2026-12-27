//! Notices, nt10 — a follower killed over and over.
//!
//! Bob's phone writes while Carol's is killed at random moments and starts again on what it had
//! stored. Alice's laptop, never killed, is offline while Carol catches up, so every ask seen is
//! Carol's. She ends with what Alice has, and after no start asks for a packet she held.
//!
//! The guard: what is owed follows from what is held.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::collections::BTreeSet;
use std::time::Duration;

use ndn_heap::Name;

use super::nt_kit::{flush, member, names, policy_of};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt10",
    title: "A follower killed at random moments",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A follower killed at any moment ends where one never killed does, and asks for no \
             packet it held.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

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
        let (alice, bob) = (member(w, Dev(0)).await?, member(w, Dev(1)).await?);
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        alice.follows(w, &pv).await?;
        bob.follows(w, &pv).await?;
        let mut carol = member(w, CAROL).await?;
        carol.follows(w, &pv).await?;
        w.net().offline(Dev(0));
        let mut vs: Vec<Name> = Vec::new();
        for kill in 0..10 {
            for i in 0..8 {
                vs.push(bob.writes(&pv, &format!("{kill}-{i}"), &[], "w").await?);
            }
            // Somewhere between hearing of them and having them all.
            w.sleep(Duration::from_micros(fastrand::u64(0..60_000)))
                .await;
            w.restart_policy(CAROL, None).await?;
            carol = member(w, CAROL).await?;
            let mut had: BTreeSet<Name> = BTreeSet::new();
            for v in vs.iter().chain([&pv]) {
                if carol.p.wire(v)?.is_some() {
                    had.insert(v.clone());
                }
            }
            let gid = ndn_notice::wire::gid_of(&policy_of(&pv)?);
            let of = bob.n.device();
            for seq in carol.numbers(&pv, &of)? {
                had.insert(ndn_notice::Notice::name_of(&of, &gid, seq));
            }
            // What a cache answers the relay forwards to nobody, and the tap would not see it.
            flush(w).await;
            let tap = w.net().tap(&Name::root()).await;
            carol.n.join(&pv).await?;
            if kill % 3 == 0 {
                carol.gets(w, &vs).await?;
            } else {
                w.sleep(Duration::from_millis(200)).await;
            }
            let again: Vec<Name> = names(&tap.interests())
                .intersection(&had)
                .cloned()
                .collect();
            ensure!(
                again.is_empty(),
                "after start {kill} she asked again for {again:?}"
            );
        }
        carol.gets(w, &vs).await?;
        w.net().online(Dev(0));
        alice.gets(w, &vs).await?;
        for v in [&vs[0], &vs[40], vs.last().expect("written")] {
            let (a, c) = (alice.p.heads(&pv, v).await?, carol.p.heads(&pv, v).await?);
            ensure!(a == c, "of {v} Alice has {a:?}, Carol {c:?}");
        }
        Ok(())
    })
}
