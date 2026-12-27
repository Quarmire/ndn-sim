//! Policy, po21 — a device that has not heard of a revocation merges nothing new (A2's gate).
//!
//! Alice's tablet is stolen, and the thief signs a version of her note's policy that lets
//! Mallory write. Alice revokes the tablet on her laptop, her root device, but the revocation has
//! not reached her phone. The phone takes the thief's version, looks for news and gets only the
//! older trust context it holds; then she adds Dan on it.
//!
//! The guard: the thief's version is a head on the phone, which cannot know better, yet the
//! phone builds nothing on it: its change is refused until a fresh trust context answers. Once
//! the revocation is there the change goes through, with Dan and without Mallory.
//!
//! Devices: alice's laptop (root device), phone and tablet (the owner).

use std::time::Duration;

use super::ob_kit::full;
use super::po_kit::{changed, loss_time, person, take};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po21",
    title: "A device that has not heard of a revocation merges nothing new",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A thief's policy version held by an owner's device that has not heard of the \
             revocation is built on by no change of that device.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const PHONE: Dev = Dev(1);
const TABLET: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "phone");
    p.member("alice", "tablet");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let laptop = w.policy(LAPTOP).await?;
        let phone = w.policy(PHONE).await?;
        let tablet = w.policy(TABLET).await?;

        let pv = laptop.create("note", &[person("bob")]).await?;
        for p in [&phone, &tablet] {
            take(w, &**p, &pv).await?;
        }
        phone.refresh().await?;

        let lost = loss_time();
        let theirs = changed(&*tablet, &pv, vec![Edit::Add(person("mallory"))]).await?;
        laptop.mark(&tablet.key(), lost)?;
        let tops = laptop
            .ratify(&pv, &[(tablet.key_digest(), lost)])
            .await?
            .checkpoints;
        let mut listed = Vec::with_capacity(tops.len());
        for top in &tops {
            let wire = laptop
                .wire(top)?
                .ok_or_else(|| Failure::new(format!("the root holds no {top}")))?;
            listed.push(full(&wire)?);
        }
        w.revoke_listing_at(LAPTOP, TABLET, &listed).await?;

        take(w, &*phone, &theirs).await?;
        ensure!(
            phone.policy_heads(&pv).await? == [theirs.clone()],
            "before the revocation the thief's version is the phone's only head"
        );
        match changed(&*phone, &pv, vec![Edit::Add(person("dan"))]).await {
            Ok(v) => {
                return Err(Failure::new(format!(
                    "the phone built {v} on what it holds, unheard of the revocation: members {:?}",
                    phone.members(&pv).await?
                )));
            }
            Err(e) => ensure!(e.kind_is("RefreshFirst"), "the change failed: {e:?}"),
        }

        w.spread_all().await?;
        for top in &tops {
            take(w, &*phone, top).await?;
        }
        changed(&*phone, &pv, vec![Edit::Add(person("dan"))]).await?;
        let m = phone.members(&pv).await?;
        ensure!(
            m.writers.contains(&person("dan")) && !m.writers.contains(&person("mallory")),
            "after the revocation the phone's members are {m:?}"
        );
        Ok(())
    })
}
