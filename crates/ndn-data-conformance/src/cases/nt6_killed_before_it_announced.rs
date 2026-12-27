//! Notices, nt6 — a writer killed twice between writing and announcing.
//!
//! Bob's phone writes and is killed before it announced anything, then again. Then six times it
//! writes and is killed at any moment of announcing it. Started a last time it announces
//! everything it holds. Carol joins afterwards: she has every write, holds his notices without a
//! hole and no two of one number, and nobody ever asked for a number that did not exist.
//!
//! The guard: what is stored is announced, whatever happened in between.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::time::Duration;

use ndn_packet::NameComponent;

use super::nt_kit::{asked, keyword, member};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt6",
    title: "Killed before it announced",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "Writes stored before a crash are announced after it, with no number skipped or \
             invented.",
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
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = member(w, Dev(0)).await?;
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        alice.follows(w, &pv).await?;
        let tap = w.net().tap(&person("bob")).await;
        let mut all = Vec::new();
        let mut bob = member(w, BOB).await?;
        bob.follows(w, &pv).await?;
        all.push(bob.writes(&pv, "a", &[], "announced").await?);
        bob.n.announced(&pv).await?;
        for run in 0..2 {
            bob.n.hold(true);
            for i in 0..3 {
                all.push(
                    bob.writes(&pv, &format!("{run}-{i}"), &[], "stored")
                        .await?,
                );
            }
            w.sleep(Duration::from_secs(1)).await;
            w.restart_policy(BOB, None).await?;
            bob = member(w, BOB).await?;
            if run == 0 {
                // Killed again before it joined, so before it announced.
                w.sleep(Duration::from_secs(1)).await;
            }
        }
        bob.n.join(&pv).await?;
        bob.n.announced(&pv).await?;
        for run in 0..6 {
            for i in 0..3 {
                let id = format!("k{run}-{i}");
                all.push(bob.writes(&pv, &id, &[], "announcing").await?);
            }
            w.sleep(Duration::from_micros(fastrand::u64(0..4_000)))
                .await;
            w.restart_policy(BOB, None).await?;
            bob = member(w, BOB).await?;
            bob.n.join(&pv).await?;
        }
        bob.n.announced(&pv).await?;

        let carol = member(w, Dev(2)).await?;
        carol.follows(w, &pv).await?;
        carol.gets(w, &all).await?;
        let of = bob.n.device();
        let numbers = carol.numbers(&pv, &of)?;
        let last = numbers.len() as u64;
        ensure!(
            numbers == (1..=last).collect::<Vec<u64>>(),
            "Carol holds Bob's notices {numbers:?}"
        );
        let forks = alice.n.forks() + carol.n.forks();
        ensure!(forks == 0, "{forks} of Bob's numbers were given twice");
        w.sleep(Duration::from_secs(120)).await;
        let ntc = keyword(b"ntc");
        for (n, _) in tap.interests().iter().filter_map(asked) {
            if n.has_prefix(&of) && n.components().contains(&ntc) {
                let seq = n
                    .components()
                    .last()
                    .and_then(NameComponent::as_sequence_num);
                ensure!(
                    seq.is_some_and(|s| s <= last),
                    "somebody asked for {n}, past Bob's last, {last}"
                );
            }
        }
        Ok(())
    })
}
