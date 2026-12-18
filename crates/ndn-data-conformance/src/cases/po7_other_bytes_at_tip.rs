//! Policy, po7 — other bytes at a cut tip's Name (§2.4 p7; heap's k9).
//!
//! Bob writes two versions; Alice removes him, keeping both: his removal's cut ends at the
//! second, its tip, bound to its signed bytes. Bob's key then signs the tip's Name and content
//! again with other metadata: other bytes at the very same Name. Carol is delivered the other
//! bytes first, then the tip's own; Dan the tip's first, then the other bytes.
//!
//! The guard: a cut tip is passed only by its own bytes (C2, same Name and same signed-region
//! digest): holding only the other bytes, Carol refuses the version as removed; once the tip's
//! bytes are held, the version stands, whichever copy arrived first.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, dan's phone.

use std::time::Duration;

use ndn_packet::encode::DataBuilder;

use super::ob_kit::data;
use super::po_kit::{changed, delivered, fetched, person, removed, settled, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po7",
    title: "Other bytes at a cut tip's Name",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Other bytes signed at a removal cut's tip Name do not pass the cut; the tip's own \
             bytes do, in either arrival order.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const DAN: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dan", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let dan = w.policy(DAN).await?;
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        let tip = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;
        take(w, &*alice, &b1).await?;
        take(w, &*alice, &tip).await?;
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![tip.clone()],
            }],
        )
        .await?;

        let own = bob
            .wire(&tip)?
            .ok_or_else(|| Failure::new("Bob does not hold his own tip"))?;
        let d = data(&own)?;
        let content = d.content().cloned().unwrap_or_default();
        let other = bob
            .copied_key_signs(
                DataBuilder::new((*d.name).clone(), &content).freshness(Duration::from_secs(1)),
            )
            .await?;
        ensure!(other != own, "the re-signed copy has the tip's own bytes");

        for p in [&carol, &dan] {
            fetched(w, &**p, &pv).await?;
            fetched(w, &**p, &pv2).await?;
        }
        delivered(&*carol, &other).await?;
        let j = settled(w, &*carol, &tip).await?;
        ensure!(
            removed(&j),
            "holding only other bytes at the tip's Name, Carol judges it {j:?}"
        );
        delivered(&*carol, &own).await?;
        delivered(&*dan, &own).await?;
        delivered(&*dan, &other).await?;
        for p in [&carol, &dan] {
            ensure!(
                p.copies(&tip)?.len() == 2,
                "{} holds {} copies at the tip's Name",
                p.key(),
                p.copies(&tip)?.len()
            );
            let j = settled(w, &**p, &tip).await?;
            ensure!(
                j.valid(),
                "{} holding the tip's own bytes judges it {j:?}",
                p.key()
            );
        }
        Ok(())
    })
}
