//! Notices, nt5 — Bob writes and switches his phone off.
//!
//! Alice's laptop has what Bob wrote. Carol, who holds neither Bob's trust context nor his
//! certificate, joins once his phone is off and no cache has anything of his. No route leads to
//! his names but her own network's to his silent phone. She gets his notice, his context and
//! certificate, the version and its value from Alice, by asking her laptop for its copies.
//!
//! The guard: a writer need not be there for what it wrote to be had.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::nt_kit::{asked, flush, member};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World, self_certifying_person};

pub(super) const CASE: Case = Case {
    id: "nt5",
    title: "From a member while the writer is away",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A newcomer gets an absent writer's notice, context, certificate, version and value \
             from another member's copies.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const BOB_KEY: [u8; 32] = [0xb5; 32];

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.self_certifying_member(BOB_KEY, "phone");
    p.member("carol", "phone");
    p.unheld(CAROL, BOB);
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (member(w, Dev(0)).await?, member(w, BOB).await?);
        let bob_ns = self_certifying_person(&BOB_KEY);
        let pv = alice.p.create("doc", std::slice::from_ref(&bob_ns)).await?;
        alice.follows(w, &pv).await?;
        bob.follows(w, &pv).await?;
        let big = "a long letter. ".repeat(400);
        let v = bob.writes(&pv, "letter", &[], &big).await?;
        alice.gets(w, std::slice::from_ref(&v)).await?;
        w.retry_later(|| alice.n.fetch_value(&pv, &v)).await?;

        w.net().offline(BOB);
        flush(w).await;
        let tap = w.net().tap(&alice.n.device()).await;
        let carol = member(w, CAROL).await?;
        carol.follows(w, &pv).await?;
        let took = carol
            .gets_within(w, std::slice::from_ref(&v), super::nt_kit::LONG)
            .await?;
        w.converged(took);
        w.retry_later(|| carol.n.fetch_value(&pv, &v)).await?;

        let copies = (tap.interests().iter().filter_map(asked))
            .filter(|(n, of)| of.is_some() && n.has_prefix(&bob_ns))
            .count();
        ensure!(
            copies >= 4,
            "only {copies} of Bob's packets came from Alice"
        );
        Ok(())
    })
}
