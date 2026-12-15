//! Objects, ob2 — other bytes at a version Name are evidence, never the first copy.
//!
//! Alice's phone puts a version; Bob's phone fetches it. A copy of Alice's key then signs other
//! bytes at the very same version Name (the same Content, so the same digest component; another
//! FreshnessPeriod, so other octets) and hands them to Bob. Bob keeps them beside the first as
//! evidence and raises an equivocation naming both digests. With Alice offline and every cache
//! emptied, Carol asks the network for the bare version Name: Bob, serving Alice's name, answers
//! with the first copy.
//!
//! The guard: one name, one content — a second copy at a version Name never displaces the first,
//! is kept as evidence, and is reported.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use ndn_packet::encode::DataBuilder;

use super::ob_kit::{asked, data, digest, draft, fetched, policy, value};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::{ObjectAlert, Took};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob2",
    title: "Other bytes at a version Name are evidence",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A copied key signs other bytes at Alice's version Name: Bob, holding the first, \
             keeps the other as evidence, raises an equivocation naming both, and serves the \
             first for the bare Name.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p.device("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let carol = w.objects(CAROL).await?;

        let pol = policy(&*alice).await?;
        let v = alice.put(draft("doc", &pol, &[], value(2, 200))).await?;
        fetched(w, &*bob, &v).await?;
        let first = bob
            .local(&v)?
            .ok_or_else(|| Failure::new("Bob holds no copy of what he fetched"))?;

        let d = data(&first)?;
        let content = d
            .content()
            .cloned()
            .ok_or_else(|| Failure::new("a version without Content"))?;
        let other = alice
            .copied_key_signs(
                DataBuilder::new(v.clone(), &content).freshness(Duration::from_secs(7)),
            )
            .await?;
        ensure!(other != first, "the copied key made the same octets");
        let took = bob.admit(other.clone())?;
        ensure!(
            took == Took::Equivocation(v.clone()),
            "Bob took the other copy as {took:?}"
        );
        ensure!(
            bob.copies(&v)? == [digest(&first), digest(&other)],
            "Bob's copies at the Name are not the first then the evidence"
        );
        ensure!(
            bob.local(&v.clone().append_implicit_digest(digest(&other)))? == Some(other.clone()),
            "the evidence is not kept at its full name"
        );
        ensure!(
            bob.local(&v)? == Some(first.clone()),
            "the bare Name no longer gives the first copy"
        );
        let alerts = bob.alerts();
        ensure!(
            alerts.contains(&ObjectAlert::Equivocation {
                name: v.clone(),
                first: digest(&first),
                other: digest(&other),
            }),
            "Bob raised no equivocation naming both copies: {alerts:?}"
        );

        // Only Bob can answer now.
        bob.serve(&alice.writer()).await?;
        w.net().offline(ALICE);
        w.net().forget_cached(&alice.writer()).await;
        let served = asked(w, &*carol, &v, None).await?;
        ensure!(
            served == first,
            "Bob served other octets than the first copy for the bare Name"
        );
        Ok(())
    })
}
