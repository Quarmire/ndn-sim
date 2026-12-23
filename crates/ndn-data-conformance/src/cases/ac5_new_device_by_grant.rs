//! Access, ac5 (§2.3 a5; heap q6) — a reader's other device opens through its person key.
//!
//! Alice's document lists Bob and Carol. Alice seals a value; then she removes Carol and seals
//! another. Bob's phone, which took part in nothing (its person key reached it by grant, stage
//! 1d), opens both with the key packets the lists already carry: one per reader, none for the
//! phone. Carol's phone opens the first and nothing sealed after her removal.
//!
//! The guard: key packets are per reader person, never per device; a device of a removed
//! reader opens nothing new.
//!
//! Devices: alice's laptop (the owner), bob's laptop and phone, carol's laptop and phone.
//!
//! The sim's devices all exist from the start, so "paired after the list version" is a device
//! that held no part in it and received the person key by grant.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, opens_nothing, packets, reads, sealed};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac5",
    title: "A reader's other device opens by its person key",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A reader's device that took part in nothing opens sealed values with the packets \
             made for its person; a removed reader's device opens nothing sealed after.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB_PHONE: Dev = Dev(2);
const CAROL_PHONE: Dev = Dev(4);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "laptop");
    p.member("bob", "phone");
    p.member("carol", "laptop");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let owner = person("alice");

        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[],
            &[
                (person("bob"), Reading::Now),
                (person("carol"), Reading::Now),
            ],
        )
        .await?;
        let first = sealed(w, &*alice_a, &*alice, &pv, &[], "first").await?;
        let removed = alice_a
            .change_list(&pv, &[(person("bob"), Reading::Now)])
            .await?;
        let second = sealed(w, &*alice_a, &*alice, &removed.policy, &[], "second").await?;
        let made = packets(&*alice_a, &removed.version)?;
        ensure!(
            made.len() == 2,
            "the list without Carol has {} key packets (Bob's and Alice's)",
            made.len()
        );

        let (phone, phone_a) = (w.policy(BOB_PHONE).await?, w.access(BOB_PHONE).await?);
        hand_over(w, &*alice_a, &*phone, &owner).await?;
        reads(w, &*phone_a, &*phone, &first, "first").await?;
        reads(w, &*phone_a, &*phone, &second, "second").await?;
        ensure!(
            packets(&*alice_a, &removed.version)? == made,
            "Bob's phone opening made Alice write key packets"
        );

        let (carol, carol_a) = (w.policy(CAROL_PHONE).await?, w.access(CAROL_PHONE).await?);
        hand_over(w, &*alice_a, &*carol, &owner).await?;
        reads(w, &*carol_a, &*carol, &first, "first").await?;
        opens_nothing(w, &*carol_a, &*carol, &*alice_a, &second).await?;
        Ok(())
    })
}
