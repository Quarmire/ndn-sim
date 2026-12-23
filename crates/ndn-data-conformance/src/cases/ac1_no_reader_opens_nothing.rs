//! Access, ac1 (§2.3 a1) — Mallory, no reader, holds everything and opens nothing.
//!
//! Alice's document lists Bob as its one reader. Alice seals a value; Bob opens it. Mallory,
//! who is no reader, takes the sealed version, its list version and every key packet under it.
//!
//! The guard: with all of it Mallory's device opens nothing — `open` gives no plaintext and
//! each key packet's unwrap is `unwrap-not-a-reader` — and she cannot name a reader: neither the
//! list version she holds nor any key packet's Name carries Bob's name (the reader list is
//! sealed, D4.6, and the tags are pairwise, D4.5).
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone.

use std::time::Duration;

use super::ac_kit::{held, listed, opens_nothing, reads, sealed, under};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac1",
    title: "No reader opens nothing, nor names a reader",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A person who is no reader, holding a sealed version, its list version and every \
             key packet, opens nothing (unwrap-not-a-reader) and finds no reader's name in any \
             of them.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const MALLORY: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("mallory", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB).await?, w.access(BOB).await?);
        let (mallory, mallory_a) = (w.policy(MALLORY).await?, w.access(MALLORY).await?);
        let bob_name = person("bob");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            std::slice::from_ref(&bob_name),
            &[(bob_name.clone(), Reading::Now)],
        )
        .await?;
        let v = sealed(w, &*alice_a, &*alice, &pv, &[], "for bob").await?;
        super::ac_kit::hand_over(w, &*alice_a, &*bob, &person("alice")).await?;
        reads(w, &*bob_a, &*bob, &v, "for bob").await?;

        opens_nothing(w, &*mallory_a, &*mallory, &*alice_a, &v).await?;

        let bob_tlv = bob_name.encode_to_tlv();
        let carries = |octets: &[u8]| octets.windows(bob_tlv.len()).any(|x| x == &bob_tlv[..]);
        let lists = held(&*mallory_a, &under(&person("alice"), b"acl"));
        let keys = held(&*mallory_a, &under(&person("alice"), b"key"));
        ensure!(
            !lists.is_empty() && keys.len() == 2,
            "Mallory holds lists {lists:?} and key packets {keys:?} (one list version, Bob's \
             packet and Alice's)"
        );
        for n in lists.iter().chain(&keys) {
            let wire = mallory
                .wire(n)?
                .ok_or_else(|| Failure::new(format!("Mallory does not hold {n}")))?;
            ensure!(
                !carries(&wire) && !carries(&n.encode_to_tlv()),
                "{n} as Mallory holds it names the reader {bob_name}"
            );
        }
        Ok(())
    })
}
