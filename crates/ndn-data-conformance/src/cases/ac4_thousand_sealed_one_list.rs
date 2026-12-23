//! Access, ac4 (§2.3 a4; heap f1) — a thousand sealed objects under one list.
//!
//! Alice's album lists Bob and Carol. Alice seals 1,000 objects under it. Bob and Carol each
//! take them and open every one.
//!
//! The guard: the list costs one list version and one key packet per reader (and Alice's), not
//! one per object; each open (and each seal) unwraps exactly once, no content key kept across
//! calls (V3).
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, held, listed, reads, sealed, under};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac4",
    title: "A thousand sealed objects, one list",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "1,000 sealed objects under one policy cost one list version and one key packet \
             per reader plus the owner's; every seal and every open unwraps once (V3).",
    budget: Duration::from_secs(7200),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const OBJECTS: usize = 1000;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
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
            "album",
            &[],
            &[
                (person("bob"), Reading::Now),
                (person("carol"), Reading::Now),
            ],
        )
        .await?;
        let start = alice_a.unwraps();
        let mut vs = Vec::with_capacity(OBJECTS);
        for i in 0..OBJECTS {
            vs.push(sealed(w, &*alice_a, &*alice, &pv, &[], &format!("photo {i}")).await?);
        }
        ensure!(
            alice_a.unwraps() - start == OBJECTS as u64,
            "Alice's {OBJECTS} seals unwrapped {} times",
            alice_a.unwraps() - start
        );
        let lists = held(&*alice_a, &under(&owner, b"acl"));
        let keys = held(&*alice_a, &under(&owner, b"key"));
        ensure!(
            lists.len() == 1 && keys.len() == 3,
            "{OBJECTS} sealed objects cost {} list versions and {} key packets (1 and 3)",
            lists.len(),
            keys.len()
        );

        for reader in [BOB, CAROL] {
            let (p, a) = (w.policy(reader).await?, w.access(reader).await?);
            hand_over(w, &*alice_a, &*p, &owner).await?;
            for (i, v) in vs.iter().enumerate() {
                let before = a.unwraps();
                reads(w, &*a, &*p, v, &format!("photo {i}")).await?;
                ensure!(
                    a.unwraps() - before == 1,
                    "{} opened {v} with {} unwraps",
                    p.key(),
                    a.unwraps() - before
                );
            }
        }
        Ok(())
    })
}
