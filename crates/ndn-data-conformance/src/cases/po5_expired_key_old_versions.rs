//! Policy, po5 — an expired, unrevoked key's earlier versions (§2.4 p5; heap's k1).
//!
//! Bob writes two versions of Alice's note from his phone. Later his phone's certificate expires
//! without a renewal, and nobody revokes the key. Carol's phone, whose clock is a year ahead,
//! takes both versions for the first time.
//!
//! The guard: step 2 runs on the durable path, so a version's validity does not depend on the
//! reader's clock or the key's later expiry: both versions are valid on Carol's phone and on
//! Alice's laptop.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone (a year ahead).

use std::time::Duration;

use ndn_sim::ClockSkew;

use super::po_kit::{everywhere, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::feature::Feature;
use crate::policy::Judged;
use crate::provider::Certs;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po5",
    title: "An expired key's earlier versions",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Versions an unrevoked key wrote before its certificate expired stay valid for a \
             reader whose clock is a year ahead.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const YEAR: Duration = Duration::from_secs(365 * 24 * 3600);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        let b2 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b1),
                0,
                "bob 2",
            ))
            .await?;

        w.expire(BOB, Certs::All).await?;
        w.net().set_clock(CAROL, ClockSkew::ahead(YEAR));
        for v in [&b1, &b2] {
            take(w, &*carol, v).await?;
            take(w, &*alice, v).await?;
        }
        let all = [&carol, &alice];
        everywhere(w, &all, &b1, "Bob's first version", Judged::valid).await?;
        everywhere(w, &all, &b2, "Bob's second version", Judged::valid).await?;
        Ok(())
    })
}
