//! Policy, po6 — a version naming an unheld policy version (§2.4 p6).
//!
//! Bob writes a version of Alice's note under her policy. Carol fetches Bob's version alone: she
//! holds no version of the policy. Her verdict says what to fetch; she fetches it by Name and
//! judges again.
//!
//! The guard: a version whose policy version is not held is `Unproven` naming that version —
//! neither valid nor refused — and valid once it is fetched (B11.4).
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use super::po_kit::{fetched, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Judged;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po6",
    title: "An unheld policy version, then fetched",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A version naming a policy version the device does not hold is Unproven wanting \
             that version, and valid once the device fetches it by Name.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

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

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let b1 = bob
            .put(write(&person("alice"), "note", &pv, &[], 0, "bob"))
            .await?;

        fetched(w, &*carol, &b1).await?;
        let j = carol.judge(&b1).await;
        let Judged::Unproven { want } = &j else {
            return Err(crate::case::Failure::new(format!(
                "Carol, holding no policy version, judges Bob's version {j:?}"
            )));
        };
        ensure!(
            want.contains(&pv),
            "Carol's verdict wants {want:?}, not the policy version {pv}"
        );
        for n in want {
            fetched(w, &*carol, n).await?;
        }
        let j = carol.judge(&b1).await;
        ensure!(
            j.valid(),
            "with the policy version held, Carol judges {j:?}"
        );
        Ok(())
    })
}
