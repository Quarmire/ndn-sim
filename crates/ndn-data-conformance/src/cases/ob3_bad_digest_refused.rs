//! Objects, ob3 — a version whose digest component does not match is refused.
//!
//! Alice's phone puts a version. A copy of her key signs, at that version's Name, a Content
//! changed in its last octet: validly signed, but its digest component no longer is
//! SHA-256(object prefix ‖ Content). Bob's `admit` refuses it `BadDigest` (fix the request); Bob
//! holds no copy at the Name. With Alice offline and every cache emptied, Carol asks the network
//! for it by its full name and for the bare Name while Bob serves Alice's name: nothing answers.
//!
//! The guard: a version is admitted only if its Name commits to its Content; a refused one is
//! never stored and never served.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use ndn_packet::encode::DataBuilder;

use super::ob_kit::{digest, draft, policy, unanswered, value};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob3",
    title: "A version whose digest does not match is refused",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A validly signed version whose digest component does not match its Content is \
             refused BadDigest by admit, never stored and never served.",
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
        let v = alice.put(draft("doc", &pol, &[], value(3, 100))).await?;
        let genuine = alice
            .local(&v)?
            .ok_or_else(|| Failure::new("Alice does not hold her version"))?;
        let mut content = super::ob_kit::data(&genuine)?
            .content()
            .cloned()
            .ok_or_else(|| Failure::new("a version without Content"))?
            .to_vec();
        *content.last_mut().expect("a Content") ^= 0x01;
        let forged = alice
            .copied_key_signs(DataBuilder::new(v.clone(), &content))
            .await?;

        let refused = bob
            .admit(forged.clone())
            .err()
            .ok_or_else(|| Failure::new("Bob admitted a version whose digest does not match"))?;
        ensure!(
            refused.next_is("FixRequest") && refused.kind_is("BadDigest"),
            "Bob refused it otherwise: {refused} ({:?}, {:?})",
            refused.next,
            refused.kind
        );
        ensure!(
            bob.copies(&v)?.is_empty() && bob.local(&v)?.is_none(),
            "Bob stored the refused version"
        );

        bob.serve(&alice.writer()).await?;
        w.net().offline(ALICE);
        w.net().forget_cached(&alice.writer()).await;
        for (asked_for, digest) in [(&v, Some(digest(&forged))), (&v, None)] {
            ensure!(
                unanswered(&*carol, asked_for, digest).await?,
                "someone served {asked_for} (digest {}) after Bob refused it",
                digest.is_some()
            );
        }
        Ok(())
    })
}
