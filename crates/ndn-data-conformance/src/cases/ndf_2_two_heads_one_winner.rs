//! Policy, ndf_2 — two members write one object without seeing each other.
//!
//! Alice's document lists Bob and Carol. Each writes a version of it while neither has seen the
//! other's. Mallory, a stranger, makes a policy of her own and writes a version of the same
//! document under it. Alice, Bob and Carol each take everything.
//!
//! The guard: concurrent versions are two heads, never merged (H1–H3, D3.7): every member shows
//! both in `all` and the same `winner` (a display rule only); no version merges them; the
//! stranger's self-made-policy version is not counted.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, mallory's phone.

use std::time::Duration;

use super::po_kit::{person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ndf_2",
    title: "Two heads, one winner",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Two members' concurrent versions of one object are two heads on every member, \
             with the same winner everywhere, nothing merged, and a stranger's self-made-policy \
             version not counted.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const MALLORY: Dev = Dev(3);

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
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let mallory = w.policy(MALLORY).await?;
        let owner = person("alice");

        let pv = alice
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        take(w, &*bob, &pv).await?;
        take(w, &*carol, &pv).await?;
        let b = bob
            .put(write(&owner, "doc", &pv, &[], 0, "bob's text"))
            .await?;
        let c = carol
            .put(write(&owner, "doc", &pv, &[], 0, "carol's text"))
            .await?;
        let pm = mallory.create("mine", &[]).await?;
        let m = mallory
            .put(write(
                &owner,
                "doc",
                &pm,
                &[b.clone(), c.clone()],
                0,
                "mallory",
            ))
            .await?;

        let mut both = vec![b.clone(), c.clone()];
        both.sort();
        let mut winner = None;
        for p in [&alice, &bob, &carol] {
            for v in [&b, &c, &pm, &m] {
                take(w, &**p, v).await?;
            }
            let heads = p.heads(&pv, &b).await?;
            let mut all = heads.all.clone();
            all.sort();
            ensure!(
                all == both,
                "{} shows heads {:?}, not Bob's and Carol's versions",
                p.key(),
                heads.all
            );
            ensure!(heads.winner.is_some(), "{} shows no winner", p.key());
            match &winner {
                None => winner = heads.winner.clone(),
                Some(x) => ensure!(
                    heads.winner.as_ref() == Some(x),
                    "{} shows winner {:?}, another member {x}",
                    p.key(),
                    heads.winner
                ),
            }
        }
        Ok(())
    })
}
