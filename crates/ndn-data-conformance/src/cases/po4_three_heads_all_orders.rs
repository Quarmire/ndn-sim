//! Policy, po4 — a three-way fork of the owner's heads, in every order (§2.4 p4).
//!
//! Alice's laptop, tablet and phone each change her note's policy without hearing from the
//! others: the laptop adds Carol, the tablet removes Bob (keeping his first version), the phone
//! adds Dave. Bob writes again under the first version, Carol under the laptop's head, Dave
//! under the phone's. Six readers each take the three heads in one of the six orders, then the
//! four data versions.
//!
//! The guard: the effective view does not depend on arrival order (A2): every reader ends with
//! the same three policy heads and the same verdicts — Bob's first version valid, his later one
//! refused as removed, Carol's and Dave's valid. Only the final state is asserted.
//!
//! Devices: alice's laptop, tablet and phone (the owner), bob's, carol's and dave's phones, and
//! erin's six readers.

use std::time::Duration;

use super::po_kit::{changed, fetched, permutations, person, removed, settled, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po4",
    title: "Three concurrent heads in all six orders",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Readers taking three concurrent owner heads in each of the six orders end with \
             identical policy heads and identical verdicts on every data version.",
    budget: Duration::from_secs(1800),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const TABLET: Dev = Dev(1);
const PHONE: Dev = Dev(2);
const BOB: Dev = Dev(3);
const CAROL: Dev = Dev(4);
const DAVE: Dev = Dev(5);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "tablet");
    p.member("alice", "phone");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dave", "phone");
    for i in 0..6 {
        p.member("erin", &format!("r{i}"));
    }
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let laptop = w.policy(LAPTOP).await?;
        let tablet = w.policy(TABLET).await?;
        let phone = w.policy(PHONE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let dave = w.policy(DAVE).await?;
        let owner = person("alice");

        let pv = laptop.create("note", &[person("bob")]).await?;
        for p in [&tablet, &phone, &bob] {
            take(w, &**p, &pv).await?;
        }
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        take(w, &*tablet, &b1).await?;

        let h1 = changed(&*laptop, &pv, vec![Edit::Add(person("carol"))]).await?;
        let h2 = changed(
            &*tablet,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        let h3 = changed(&*phone, &pv, vec![Edit::Add(person("dave"))]).await?;
        take(w, &*carol, &h1).await?;
        take(w, &*dave, &h3).await?;
        let b2 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;
        let c1 = carol
            .put(write(&owner, "note", &h1, &[], 0, "carol"))
            .await?;
        let d1 = dave.put(write(&owner, "note", &h3, &[], 0, "dave")).await?;

        let heads = [h1, h2, h3];
        let data = [b1, b2, c1, d1];
        let mut first: Option<(Vec<_>, Vec<Judged>)> = None;
        for (i, order) in permutations(3).into_iter().enumerate() {
            let reader = w.policy(Dev(6 + i)).await?;
            for k in order {
                fetched(w, &*reader, &heads[k]).await?;
            }
            let mut verdicts = Vec::with_capacity(data.len());
            for v in &data {
                fetched(w, &*reader, v).await?;
            }
            for v in &data {
                verdicts.push(settled(w, &*reader, v).await?);
            }
            let mut held = reader.policy_heads(&heads[0]).await?;
            held.sort();
            match &first {
                None => first = Some((held, verdicts)),
                Some((h, v)) => ensure!(
                    *h == held && *v == verdicts,
                    "reader {i} ends with heads {held:?} and verdicts {verdicts:?}, reader 0 \
                     with {h:?} and {v:?}"
                ),
            }
        }
        let (held, verdicts) = first.ok_or_else(|| Failure::new("no reader ran"))?;
        ensure!(
            held.len() == 3,
            "the readers hold {} policy heads",
            held.len()
        );
        ensure!(
            verdicts[0].valid()
                && removed(&verdicts[1])
                && verdicts[2].valid()
                && verdicts[3].valid(),
            "the readers' verdicts on Bob 1, Bob 2, Carol, Dave are {verdicts:?}"
        );
        Ok(())
    })
}
