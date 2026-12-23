//! Access, ac12 (§2.3 a12, R47) — a reader revokes a device; the owner re-versions.
//!
//! Alice's document lists Bob and Carol; Carol also writes. Alice seals a value to Bob's
//! KeyRole-3 key and both of Bob's devices open it. Bob revokes his phone: his context's next
//! version rotates his person key (stage 1d rule 5), and it reaches everyone. Alice's list now
//! wraps Bob's packet to a revoked key: it is stale (L7), and a writer (Carol) waits. Alice
//! re-versions the list; Carol seals again; Bob's laptop opens what is sealed after, his phone
//! opens nothing of it.
//!
//! The guard: a reader's device revocation stops sealing under lists that wrap to the revoked
//! key until the owner re-versions them (V1, `RetryLater` 66), and the revoked device opens
//! nothing sealed after (`unwrap-not-a-reader`).
//!
//! Devices: alice's laptop (the owner), bob's laptop (his root device) and phone, carol's
//! phone.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, opens_nothing, reads, sealed};
use super::po_kit::{person, take};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac12",
    title: "A reader revokes a device; the list goes stale until re-versioned",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "After a reader's device revocation rotates their key, the owner's list is stale \
             and writers wait (66) until the owner re-versions it; the revoked device opens \
             nothing sealed after, the reader's other device does.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB_LAPTOP: Dev = Dev(1);
const BOB_PHONE: Dev = Dev(2);
const CAROL: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (laptop, laptop_a) = (w.policy(BOB_LAPTOP).await?, w.access(BOB_LAPTOP).await?);
        let (phone, phone_a) = (w.policy(BOB_PHONE).await?, w.access(BOB_PHONE).await?);
        let (carol, carol_a) = (w.policy(CAROL).await?, w.access(CAROL).await?);
        let owner = person("alice");
        let readers = [
            (person("bob"), Reading::Now),
            (person("carol"), Reading::Now),
        ];

        let pv = listed(&*alice, &*alice_a, "doc", &[person("carol")], &readers).await?;
        let one = sealed(w, &*alice_a, &*alice, &pv, &[], "one").await?;
        for (p, a) in [(&laptop, &laptop_a), (&phone, &phone_a)] {
            hand_over(w, &*alice_a, &**p, &owner).await?;
            reads(w, &**a, &**p, &one, "one").await?;
        }
        hand_over(w, &*alice_a, &*carol, &owner).await?;
        take(w, &*carol, &pv).await?;

        w.revoke_listing(BOB_LAPTOP, BOB_PHONE, &[]).await?;
        ensure!(
            alice_a.stale(&pv).await?,
            "Alice's list is not stale after Bob's key rotated"
        );
        let waited = carol_a.put_sealed(&pv, &[], 0, b"too early").await;
        ensure!(
            matches!(&waited, Err(f) if f.kind_is("Stale") && f.retry_later()),
            "Carol sealing under the stale list: {waited:?}, not RetryLater 66"
        );

        let fresh = alice_a.change_list(&pv, &readers).await?;
        ensure!(
            fresh.pending.is_empty() && !alice_a.stale(&pv).await?,
            "Alice's re-versioned list is stale, or left {:?} pending",
            fresh.pending
        );
        hand_over(w, &*alice_a, &*carol, &owner).await?;
        take(w, &*carol, &fresh.policy).await?;
        let two = sealed(w, &*carol_a, &*carol, &fresh.policy, &[], "two").await?;
        hand_over(w, &*alice_a, &*laptop, &owner).await?;
        reads(w, &*laptop_a, &*laptop, &two, "two").await?;
        opens_nothing(w, &*phone_a, &*phone, &*alice_a, &two).await?;
        Ok(())
    })
}
