//! Access, ac8 (§2.3 a8; L6) — who registers a list's key packets.
//!
//! Alice's document lists Bob and has Carol as a writer. Bob, Carol and Mallory, who is
//! neither, all take the policy, the list version and every key packet.
//!
//! The guard: the owner's and a writer's devices register the list's `32=key` and `32=acl`
//! prefixes; a reader's device registers none of Alice's lists, since answering for one would
//! show that it reads it (§13.5 D5.10), and neither does a stranger's.
//!
//! Devices: alice's laptop (the owner), bob's phone (a reader), mallory's phone, carol's phone
//! (a writer).

use std::time::Duration;

use super::ac_kit::{hand_over, listed, under};
use super::po_kit::{person, take};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac8",
    title: "Writers register key packets, readers and strangers do not",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "The owner's and a writer's devices register a list's 32=key and 32=acl prefixes; \
             a reader's and a stranger's device holding the same packets register none of them \
             (L6).",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const MALLORY: Dev = Dev(2);
const CAROL: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("mallory", "phone");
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
            &[person("carol")],
            &[(person("bob"), Reading::Now)],
        )
        .await?;
        let (keys, acls) = (under(&owner, b"key"), under(&owner, b"acl"));
        let registers = |prefixes: &[ndn_heap::Name]| {
            prefixes.iter().any(|p| p.has_prefix(&keys))
                && prefixes.iter().any(|p| p.has_prefix(&acls))
        };
        let own = alice_a.serve_prefixes().await?;
        ensure!(registers(&own), "Alice's laptop registers {own:?}");

        for (d, who, registered) in [
            (CAROL, "Carol, a writer,", true),
            (BOB, "Bob, a reader,", false),
            (MALLORY, "Mallory, neither,", false),
        ] {
            let (p, a) = (w.policy(d).await?, w.access(d).await?);
            take(w, &*p, &pv).await?;
            hand_over(w, &*alice_a, &*p, &owner).await?;
            let got = a.serve_prefixes().await?;
            if registered {
                ensure!(registers(&got), "{who} registers {got:?}");
            } else {
                ensure!(
                    !got.iter().any(|p| p.has_prefix(&owner)),
                    "{who} registers {got:?}"
                );
            }
        }
        Ok(())
    })
}
