//! Access, ac8 (§2.3 a8; L6) — who registers a list's key packets.
//!
//! Alice's document lists Bob. Bob and Mallory, who is no reader, both take the policy, the
//! list version and every key packet.
//!
//! The guard: a reader's device (and the owner's) registers the list's `32=key` and `32=acl`
//! prefixes; a stranger's device holding the same packets registers none of Alice's lists.
//!
//! Devices: alice's laptop (the owner), bob's phone, mallory's phone.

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
    title: "Readers register key packets, strangers do not",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "The owner's and a reader's devices register a list's 32=key and 32=acl prefixes; \
             a stranger's device holding the same packets registers none of them (L6).",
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
        let owner = person("alice");
        let pv = listed(
            &*alice,
            &*alice_a,
            "doc",
            &[],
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

        for (d, reader) in [(BOB, true), (MALLORY, false)] {
            let (p, a) = (w.policy(d).await?, w.access(d).await?);
            take(w, &*p, &pv).await?;
            hand_over(w, &*alice_a, &*p, &owner).await?;
            let got = a.serve_prefixes().await?;
            if reader {
                ensure!(registers(&got), "Bob, a reader, registers {got:?}");
            } else {
                ensure!(
                    !got.iter().any(|p| p.has_prefix(&owner)),
                    "Mallory, no reader, registers {got:?}"
                );
            }
        }
        Ok(())
    })
}
