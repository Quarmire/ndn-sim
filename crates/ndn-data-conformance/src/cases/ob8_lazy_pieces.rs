//! Objects, ob8 — fetching a version fetches its envelope only.
//!
//! Alice's phone puts a version whose 30,000-octet value is in pieces. A tap on the hub watches
//! every Interest under the version's pieces. Bob's phone fetches the version and waits ten
//! seconds: no piece Interest has crossed. Only when Bob asks for the value do piece Interests
//! cross, and the value is Alice's.
//!
//! The guard: `fetch` is lazy — the envelope alone; a value costs nothing until it is read.
//!
//! Devices: alice's phone, bob's phone.

use std::time::Duration;

use super::ob_kit::{draft, fetched, pieces_of, policy, value, valued};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob8",
    title: "Fetch takes the envelope; pieces wait for value",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Bob fetches a version whose value is in pieces: no piece Interest leaves him until he \
             reads the value, which then assembles as Alice put it.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let pol = policy(&*alice).await?;
        let octets = value(8, 30_000);
        let v = alice.put(draft("scan", &pol, &[], octets.clone())).await?;

        let tap = w.net().tap(&pieces_of(&v)).await;
        fetched(w, &*bob, &v).await?;
        w.sleep(Duration::from_secs(10)).await;
        let early = tap.interests().len();
        ensure!(
            early == 0,
            "{early} piece Interests crossed before Bob read the value"
        );
        ensure!(
            bob.held(&pieces_of(&v)).is_empty(),
            "Bob holds pieces he never asked for"
        );

        let read = valued(w, &*bob, &v).await?;
        ensure!(read == octets, "Bob read another value");
        let asked = tap.interests().len();
        ensure!(asked > 0, "the value assembled with no piece Interest");
        w.measure(
            "piece Interests before the value was read",
            early as u64,
            "interests",
        );
        Ok(())
    })
}
