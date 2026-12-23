//! Access, ac9 (§2.3 a9; D4.5) — a reader's tags differ across lists and versions.
//!
//! Alice lists Bob and Carol on two documents, and makes a second version of the first list.
//! Bob finds his own key packet under each of the three list versions (the one his device
//! opens), and so does Carol.
//!
//! The guard: Bob's three tags all differ, and no tag repeats anywhere among the packets, so an
//! observer holding them all — Mallory, who also holds every person's public key — links
//! nothing by comparing them; and her device opens none of them.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, mallory's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, held, listed, not_a_reader, own_packet, under};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac9",
    title: "A reader's tags link nothing",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A reader's tags in two lists and two versions differ and none repeats among the \
             packets; an observer with every public key opens none of them.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const MALLORY: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

/// The tag `<B>` of a key packet Name `/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`.
fn tag(k: &ndn_heap::Name) -> Vec<u8> {
    k.components()[k.len() - 2].value.to_vec()
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let owner = person("alice");
        let readers = [
            (person("bob"), Reading::Now),
            (person("carol"), Reading::Now),
        ];
        let one = listed(&*alice, &*alice_a, "one", &[], &readers).await?;
        listed(&*alice, &*alice_a, "two", &[], &readers).await?;
        alice_a.change_list(&one, &readers).await?;
        let lists = held(&*alice_a, &under(&owner, b"acl"));
        ensure!(lists.len() == 3, "Alice holds list versions {lists:?}");

        for d in [BOB, CAROL] {
            let (p, a) = (w.policy(d).await?, w.access(d).await?);
            hand_over(w, &*alice_a, &*p, &owner).await?;
            let mut own = Vec::new();
            for l in &lists {
                own.push(tag(&own_packet(&*a, l).await?));
            }
            own.sort();
            own.dedup();
            ensure!(
                own.len() == 3,
                "{}'s tags repeat across lists: {own:?}",
                p.key()
            );
        }
        let all: Vec<Vec<u8>> = held(&*alice_a, &under(&owner, b"key"))
            .iter()
            .map(tag)
            .collect();
        let mut distinct = all.clone();
        distinct.sort();
        distinct.dedup();
        ensure!(
            distinct.len() == all.len() && all.len() == 9,
            "{} key packets carry {} distinct tags (9 and 9)",
            all.len(),
            distinct.len()
        );

        let (mallory, mallory_a) = (w.policy(MALLORY).await?, w.access(MALLORY).await?);
        hand_over(w, &*alice_a, &*mallory, &owner).await?;
        for k in held(&*mallory_a, &under(&owner, b"key")) {
            let u = mallory_a.unwrap(&k).await;
            ensure!(
                matches!(&u, Err(f) if not_a_reader(f)),
                "Mallory unwrapping {k}: {u:?}"
            );
        }
        Ok(())
    })
}
