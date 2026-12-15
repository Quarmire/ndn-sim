//! Objects, ob1 — any Data, kept and served by its exact name, byte for byte.
//!
//! Alice's phone stores a Data that is no `OBJECT` (a note signed by her key) and puts a version
//! of an object of hers. Bob's phone asks for each by its exact name, the note by its full name
//! too, and fetches the version: what arrives is, octet for octet, what Alice holds.
//!
//! The guard: the store keeps any Data verbatim by its full name, and serves it as kept; a
//! version crosses the network unchanged.
//!
//! Devices: alice's phone, bob's phone.

use std::time::Duration;

use ndn_packet::encode::DataBuilder;

use super::ob_kit::{asked, data, digest, draft, fetched, full, policy, value};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::{Kept, Took};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob1",
    title: "Any Data, by its exact name, byte for byte",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A Data that is no OBJECT and a version, stored at Alice's, reach Bob by their exact \
             names (the note by its full name too) octet for octet as Alice holds them.",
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

        let note_name = alice.writer().append("note").append("1");
        let note = alice
            .copied_key_signs(DataBuilder::new(note_name.clone(), b"milk, eggs, bread"))
            .await?;
        ensure!(
            alice.insert(note.clone())? == Kept::New,
            "Alice's note was not stored as new"
        );
        let pol = policy(&*alice).await?;
        let v = alice.put(draft("list", &pol, &[], value(1, 300))).await?;

        let by_name = asked(w, &*bob, &note_name, None).await?;
        ensure!(by_name == note, "Bob got other octets for the note's Name");
        let by_full = asked(w, &*bob, &note_name, Some(digest(&note))).await?;
        ensure!(
            by_full == note,
            "Bob got other octets for the note's full name"
        );
        ensure!(
            full(&by_full)? == full(&note)?,
            "the note's full name changed on the way"
        );

        let took = fetched(w, &*bob, &v).await?;
        ensure!(
            matches!(&took, Took::New(n) if *n == v),
            "Bob's fetch of {v} took {took:?}"
        );
        let mine = alice
            .local(&v)?
            .ok_or_else(|| crate::Failure::new("Alice does not hold her own version"))?;
        let his = bob
            .local(&v)?
            .ok_or_else(|| crate::Failure::new("Bob holds no copy of the version he fetched"))?;
        ensure!(mine == his, "Bob holds other octets than Alice at {v}");
        ensure!(
            *data(&his)?.name == v,
            "the version Bob holds is named otherwise"
        );
        Ok(())
    })
}
