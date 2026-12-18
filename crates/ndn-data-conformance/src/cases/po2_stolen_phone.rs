//! Policy, po2 — a writer's phone is stolen (§2.4 p2; heap's c03, k2, k7).
//!
//! Bob writes twice from his phone; Alice and Carol take both. Then the phone is lost, at a
//! moment Bob states. The thief, holding the phone and its key, writes on: once continuing Bob's
//! stream, once on a fresh lane at position 1 — a version that looks older than anything Bob
//! wrote. Alice and Carol take both while nobody knows of the loss, then each marks Bob's key
//! suspected since the stated loss time (stage 1c): the marks are the revocation source (K2),
//! its cut built from what each device first verified before that time.
//!
//! The guard: the thief's versions, backdated or not, are refused (`AskOwner` 38) everywhere;
//! Bob's honest pre-loss versions stand; the cut is bounded by the stated loss time, not by when
//! the mark was made.
//!
//! Devices: alice's laptop (the owner), bob's phone (later the thief's), carol's phone.

use std::time::Duration;

use super::po_kit::{everywhere, loss_time, person, revoked, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Judged;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po2",
    title: "A writer's phone is stolen",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Once the stolen key is marked from the stated loss time, the thief's versions \
             (continuing the stream, or at position 1 of a fresh lane) are refused on every \
             device and Bob's versions from before the loss stand.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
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
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let h1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        let h2 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&h1),
                0,
                "bob 2",
            ))
            .await?;
        for p in [&alice, &carol] {
            for v in [&h1, &h2] {
                ensure!(
                    take(w, &**p, v).await?.valid(),
                    "{} does not take Bob's {v}",
                    p.key()
                );
            }
        }

        let lost = loss_time();
        let on = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&h2),
                0,
                "thief, on",
            ))
            .await?;
        let back = bob
            .put(write(&owner, "note", &pv, &[], 1, "thief, backdated"))
            .await?;
        for p in [&alice, &carol] {
            for v in [&on, &back] {
                ensure!(
                    take(w, &**p, v).await?.valid(),
                    "{} refuses the thief's {v} before anyone knows of the loss",
                    p.key()
                );
            }
        }

        for p in [&alice, &carol] {
            p.mark(&bob.key(), lost)?;
        }
        let all = [&alice, &carol];
        everywhere(w, &all, &on, "the thief's version on the stream", revoked).await?;
        everywhere(w, &all, &back, "the thief's backdated version", revoked).await?;
        everywhere(w, &all, &h1, "Bob's first version", Judged::valid).await?;
        everywhere(w, &all, &h2, "Bob's second version", Judged::valid).await?;
        Ok(())
    })
}
