//! Policy, po13 — the owner's device key is revoked after it signed a removal (§2.4 p13, for one
//! owner; pa21 across the network).
//!
//! Alice's phone removes Bob from her note's policy; her laptop (her root device), Carol and Bob
//! take the change. Then the phone is lost. The revoke flow runs on the laptop (D3.9): it marks
//! the phone's key from the loss time, ratifies the policy — a checkpoint, signed by the
//! laptop's key, restating what the phone signed before the loss — and the checkpoint reaches
//! the members before the revocation does; the revocation lists the checkpoint by full name
//! (its manifest). Bob writes again.
//!
//! The guard: once the phone's key is revoked, its policy version is no longer in force, but
//! the removal it carried stands through the checkpoint: Bob's later version is refused as
//! removed on every member, and his version from before stands.
//!
//! Devices: alice's laptop (root device) and phone (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::full;
use super::po_kit::{changed, everywhere, loss_time, person, removed, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po13",
    title: "The owner's removing key is revoked; the root ratifies first",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A removal signed by an owner's device key that is later revoked stands on every \
             member through the root device's checkpoint, published before the revocation.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const PHONE: Dev = Dev(1);
const BOB: Dev = Dev(2);
const CAROL: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "phone");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let laptop = w.policy(LAPTOP).await?;
        let phone = w.policy(PHONE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = laptop.create("note", &[person("bob")]).await?;
        take(w, &*phone, &pv).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        take(w, &*phone, &b1).await?;
        let p2 = changed(
            &*phone,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b1.clone()],
            }],
        )
        .await?;
        for p in [&laptop, &bob, &carol] {
            take(w, &**p, &p2).await?;
            take(w, &**p, &b1).await?;
        }

        let lost = loss_time();
        laptop.mark(&phone.key(), lost)?;
        let ratified = laptop.ratify(&pv, &[(phone.key_digest(), lost)]).await?;
        let tops = ratified.checkpoints;
        ensure!(!tops.is_empty(), "the root device signed no checkpoint");
        ensure!(
            ratified.not_adopted.is_empty(),
            "the checkpoint leaves out {:?}, which the root recorded before the loss",
            ratified.not_adopted
        );
        let mut listed = Vec::with_capacity(tops.len());
        for top in &tops {
            for p in [&bob, &carol] {
                take(w, &**p, top).await?;
            }
            let wire = laptop
                .wire(top)?
                .ok_or_else(|| Failure::new(format!("the root holds no {top}")))?;
            listed.push(full(&wire)?);
        }
        w.revoke_listing(LAPTOP, PHONE, &listed).await?;
        let m = laptop.members(&pv).await?;
        ensure!(
            m.removed.contains(&person("bob")),
            "after the revocation the root device's members are {m:?}, heads {:?}",
            laptop.policy_heads(&pv).await?
        );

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
        for p in [&laptop, &carol] {
            take(w, &**p, &b2).await?;
        }
        let all = [&laptop, &carol, &bob];
        everywhere(w, &all, &b2, "Bob's version after the revocation", removed).await?;
        everywhere(
            w,
            &all,
            &b1,
            "Bob's version before his removal",
            Judged::valid,
        )
        .await?;
        let m = carol.members(&pv).await?;
        ensure!(
            m.removed.contains(&person("bob")) && !m.writers.contains(&person("bob")),
            "Carol's members after the revocation are {m:?}"
        );
        Ok(())
    })
}
