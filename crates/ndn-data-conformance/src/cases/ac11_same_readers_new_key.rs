//! Access, ac11 (§2.3 a11, library half) — every list change rotates the content key.
//!
//! Alice's document lists Bob. An app on Bob's phone holds the content key of the list version
//! (it unwrapped Bob's key packet once) and opens what Alice seals under it. Alice makes a new
//! list version with the same reader and seals again.
//!
//! The guard: a list change, even with the same readers, makes a new content key (§6 item 3,
//! L2): the app's old key opens nothing sealed after (`seal-tampered`), while Bob's device
//! opens it through his packet under the new version.
//!
//! Devices: alice's laptop (the owner), bob's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, reads, sealed};
use super::po_kit::{person, take};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac11",
    title: "The same readers, a new content key",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A list change with the same readers rotates the content key: an app holding the \
             old key opens nothing sealed after (67); the reader's device opens it.",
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
        let readers = [(person("bob"), Reading::Now)];

        let pv = listed(&*alice, &*alice_a, "doc", &[], &readers).await?;
        let before = sealed(w, &*alice_a, &*alice, &pv, &[], "before").await?;
        let (old_list, _) = alice_a.sealed_parts(&before).await?;
        hand_over(w, &*alice_a, &*bob, &owner).await?;
        take(w, &*bob, &before).await?;
        let app = bob_a.open_with_list(&before, &old_list).await?;
        ensure!(
            app.as_ref() == b"before",
            "the app's key opened the value before as {app:?}"
        );

        let next = alice_a.change_list(&pv, &readers).await?;
        ensure!(
            next.version != old_list,
            "the list change made no new list version"
        );
        let after = sealed(w, &*alice_a, &*alice, &next.policy, &[], "after").await?;
        hand_over(w, &*alice_a, &*bob, &owner).await?;
        take(w, &*bob, &after).await?;
        let got = bob_a.open_with_list(&after, &old_list).await;
        ensure!(
            matches!(&got, Err(f) if f.kind_is("SealTampered")),
            "the app's old content key opening the value after the change: {got:?}"
        );
        reads(w, &*bob_a, &*bob, &after, "after").await?;
        Ok(())
    })
}
