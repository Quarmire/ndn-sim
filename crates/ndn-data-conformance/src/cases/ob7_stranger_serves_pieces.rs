//! Objects, ob7 — any holder serves pieces; each is proven by its digest.
//!
//! Alice's phone puts a version whose 40,000-octet value is in pieces. Carol's phone — a
//! stranger to Alice's policy, named in no record of hers — fetches it and its value, so she
//! holds every piece. Bob's phone fetches the envelope. Alice goes offline and every cache is
//! emptied; Carol serves Alice's name from her store. Bob reads the value: it assembles from
//! Carol's pieces, equal to what Alice put, and every piece Bob now holds is stored at the full
//! name its own octets digest to.
//!
//! The guard: a piece verifies by its implicit digest alone, from anyone; who served it does not
//! matter.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::{digest, draft, fetched, pieces_of, policy, value, valued};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob7",
    title: "A stranger serves the pieces",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "With Alice offline, Bob assembles her value from pieces Carol serves, Carol a \
             stranger to Alice's policy; the value is Alice's and every piece Bob holds digests \
             to its full name.",
    budget: Duration::from_secs(900),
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
        let octets = value(9, 40_000);
        let v = alice.put(draft("video", &pol, &[], octets.clone())).await?;
        fetched(w, &*carol, &v).await?;
        ensure!(
            valued(w, &*carol, &v).await? == octets,
            "Carol read another value"
        );
        let carols = carol.held(&pieces_of(&v));
        ensure!(!carols.is_empty(), "Carol holds no piece of the value");
        fetched(w, &*bob, &v).await?;

        w.net().offline(ALICE);
        w.net().forget_cached(&alice.writer()).await;
        carol.serve(&alice.writer()).await?;
        let read = valued(w, &*bob, &v).await?;
        ensure!(read == octets, "Bob assembled another value");

        let bobs = bob.held(&pieces_of(&v));
        ensure!(
            bobs == carols,
            "Bob holds {} pieces, Carol served {}",
            bobs.len(),
            carols.len()
        );
        for full in &bobs {
            let wire = bob
                .local(full)?
                .ok_or_else(|| Failure::new(format!("Bob lists {full} but holds nothing")))?;
            let named = full
                .components()
                .last()
                .map(|c| c.value.to_vec())
                .unwrap_or_default();
            ensure!(
                named == digest(&wire),
                "Bob holds a piece at {full} whose octets digest otherwise"
            );
        }
        w.measure("pieces Bob took from Carol", bobs.len() as u64, "pieces");
        Ok(())
    })
}
