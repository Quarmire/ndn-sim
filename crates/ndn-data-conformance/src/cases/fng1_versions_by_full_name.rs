//! file-ng, fng1 — clause 1 of file-ng's backend contract on file-ng's own names.
//!
//! file-ng (DESIGN.md "2. Versions", "4. Backends") names every version of an item
//! `<ns>/shared/fng/<id>/32=v` and tells them apart by their implicit digest; a backend MUST "store
//! and return a version by its exact name, byte for byte, never altering it". Alice's phone
//! makes two versions of one note as file-ng shapes them — `VERSION` (0x08C1) holding an
//! `ACCESS` and an `ITEM`, the second naming the first as its `PARENT` — signed with her key, and
//! stores both. Each is returned by its full name, octet for octet, from her store; Bob's phone
//! asks the network for each by its full name, gets the same octets, and stores both beside each
//! other.
//!
//! The guard: many versions at one Name coexist, each kept and returned by its full name.
//!
//! Devices: alice's phone, bob's phone.

use std::time::Duration;

use super::ob_kit::{asked, digest, fng_item, fng_version, fng_versions};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::Kept;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "fng1",
    title: "file-ng versions at one name, by full name",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Two file-ng VERSION packets at one <ns>/shared/fng/<id>/32=v are both stored and \
             returned by full name byte for byte, from the store and over the network.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let item = fng_item(&alice.writer(), "p4wz8n1c6hte");
        let acl = fng_item(&alice.writer(), "k2ac9vlq0d7m");

        let first = alice
            .copied_key_signs(fng_version(&item, &[], &acl, b"first draft"))
            .await?;
        let second = alice
            .copied_key_signs(fng_version(&item, &[digest(&first)], &acl, b"second draft"))
            .await?;
        let versions = fng_versions(&item);
        for wire in [&first, &second] {
            ensure!(
                alice.insert(wire.clone())? == Kept::New,
                "Alice did not keep a file-ng version as new"
            );
        }
        ensure!(
            alice.copies(&versions)? == [digest(&first), digest(&second)],
            "Alice does not hold both versions at {versions}"
        );

        for wire in [&first, &second] {
            let full = versions.clone().append_implicit_digest(digest(wire));
            ensure!(
                alice.local(&full)?.as_ref() == Some(wire),
                "Alice's store returns other octets at {full}"
            );
            let got = asked(w, &*bob, &versions, Some(digest(wire))).await?;
            ensure!(got == *wire, "Bob got other octets for {full}");
            ensure!(
                bob.insert(got)? == Kept::New,
                "Bob did not keep {full} as new"
            );
            ensure!(
                bob.local(&full)?.as_ref() == Some(wire),
                "Bob's store returns other octets at {full}"
            );
        }
        ensure!(
            bob.copies(&versions)? == [digest(&first), digest(&second)],
            "Bob does not hold both versions at {versions}"
        );
        Ok(())
    })
}
