//! Notices, nt7 — three persons write, and one goes offline.
//!
//! Alice, Bob and Carol write in turn. Bob's phone goes off in the middle, and the others go on.
//! Every member holds each writer's notices without a hole up to the highest it holds, and Bob's
//! number stays where he left it, also after somebody claims a higher one, which no member passes
//! on; once he is back he has the others' writes and goes on.
//!
//! The guard: a number says what a member holds, and only its owner moves it.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones, and mallory's, no member.

use std::time::Duration;

use super::nt_kit::{LONG, Member, entries, member, policy_of, shout};
use super::po_kit::person;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt7",
    title: "Every member holds every notice",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "Each member holds each writer's notices whole up to its highest, and an absent \
             writer's number does not move.",
    budget: Duration::from_secs(3_600),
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

/// `of`'s notices as `m` holds them: whole, their highest number.
fn whole(m: &Member, pv: &ndn_heap::Name, of: &Member) -> Result<u64, Failure> {
    let numbers = m.numbers(pv, &of.n.device())?;
    let last = numbers.len() as u64;
    ensure!(
        numbers == (1..=last).collect::<Vec<u64>>(),
        "{} holds {numbers:?} of {}",
        m.n.device(),
        of.n.device()
    );
    Ok(last)
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let all = [
            member(w, Dev(0)).await?,
            member(w, BOB).await?,
            member(w, Dev(2)).await?,
        ];
        let [alice, bob, carol] = &all;
        let pv = alice
            .p
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        for m in &all {
            m.follows(w, &pv).await?;
        }
        let mut vs = Vec::new();
        for i in 0..5 {
            for m in &all {
                vs.push(m.writes(&pv, &format!("a{i}"), &[], "on").await?);
                w.sleep(Duration::from_secs(1)).await;
            }
        }
        for m in &all {
            m.gets(w, &vs).await?;
        }
        w.net().offline(BOB);
        let bobs = whole(bob, &pv, bob)?;
        let mut later = Vec::new();
        for i in 0..5 {
            for m in [alice, carol] {
                later.push(m.writes(&pv, &format!("b{i}"), &[], "without him").await?);
                w.sleep(Duration::from_secs(1)).await;
            }
        }
        for m in [alice, carol] {
            m.gets(w, &later).await?;
        }
        let policy = policy_of(&pv)?;
        let claim = [(bob.n.device(), bobs + 5)];
        shout(&w.net().app_face(Dev(3)), &policy, &claim).await?;
        // Past the forger's own, on the faulty network too.
        w.sleep(Duration::from_secs(10)).await;
        let tap = w.net().tap(&ndn_notice::group_of(&policy)).await;
        w.sleep(Duration::from_secs(600)).await;
        let said = entries(&tap.interests());
        ensure!(!said.is_empty(), "no Sync Interest was read");
        ensure!(
            (said.iter()).all(|e| e.name != bob.n.device() || e.seq <= bobs),
            "a member passed on Bob's number as claimed, over {bobs}"
        );
        for m in [alice, carol] {
            ensure!(
                whole(m, &pv, bob)? == bobs,
                "Bob's number moved without him"
            );
        }
        w.net().online(BOB);
        bob.gets(w, &later).await?;
        let last = bob.writes(&pv, "back", &[], "here").await?;
        for m in &all {
            m.gets(w, std::slice::from_ref(&last)).await?;
        }
        w.until("everybody holds every notice", LONG, || async {
            for of in &all {
                let own = whole(of, &pv, of)?;
                for m in &all {
                    // A hole not filled yet is waited for here.
                    if whole(m, &pv, of).ok() != Some(own) {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        })
        .await
        .map(|_| ())
    })
}
