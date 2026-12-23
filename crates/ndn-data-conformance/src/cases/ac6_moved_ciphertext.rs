//! Access, ac6 (§2.3 a6) — a ciphertext moved elsewhere does not open.
//!
//! Alice's document lists Bob, who also writes. Alice seals a value. Its ciphertext is then
//! written again, octet for octet: by Alice as a new object, by Bob as a continuation of
//! Alice's object, and by Alice under the next list version of the same policy.
//!
//! The guard: a sealed value is bound to its writer, its object and its list version (D4.4's
//! AAD), so each moved copy is refused `seal-tampered` (`FixRequest` 67) by a reader who opens
//! the original. (§2.3's `[q9]` is not in ndn-sim's suite; this restates the binding.)
//!
//! Devices: alice's laptop (the owner), bob's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, read, reads, sealed};
use super::po_kit::{person, take};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac6",
    title: "A moved ciphertext is refused",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A sealed value's ciphertext written again at another object, by another writer or \
             under another list version is refused seal-tampered (67) by a reader.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB).await?, w.access(BOB).await?);
        let owner = person("alice");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[person("bob")],
            &[(person("bob"), Reading::Now)],
        )
        .await?;
        let v = sealed(w, &*alice_a, &*alice, &pv, &[], "bound").await?;
        hand_over(w, &*alice_a, &*bob, &owner).await?;
        reads(w, &*bob_a, &*bob, &v, "bound").await?;
        let (acl, ct) = alice_a.sealed_parts(&v).await?;

        let other_object = alice_a.put_sealed_as(&pv, &[], 0, &acl, ct.clone()).await?;
        take(w, &*bob, &v).await?;
        let other_writer = bob_a
            .put_sealed_as(&pv, std::slice::from_ref(&v), 0, &acl, ct.clone())
            .await?;
        let next = alice_a
            .change_list(&pv, &[(person("bob"), Reading::Now)])
            .await?;
        let other_list = alice_a
            .put_sealed_as(&next.policy, &[], 0, &next.version, ct)
            .await?;
        hand_over(w, &*alice_a, &*bob, &owner).await?;

        for (moved, what) in [
            (&other_object, "at another object"),
            (&other_writer, "by another writer"),
            (&other_list, "under another list version"),
        ] {
            let got = read(w, &*bob_a, &*bob, moved).await;
            ensure!(
                matches!(&got, Err(f) if f.kind_is("SealTampered")),
                "Bob opening the ciphertext moved {what} ({moved}): {got:?}, not seal-tampered"
            );
        }
        Ok(())
    })
}
