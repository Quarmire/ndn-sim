//! Policy, po5 — an expired key's earlier versions (§2.4 p5; heap's k1).
//!
//! Bob writes two versions of Alice's note from his phone. Later his phone's certificate expires
//! without a renewal, and Alice removes Bob with a cut keeping both. Carol's phone, whose clock
//! is a year ahead, takes them for the first time, from Alice's copies: no forwarder carries a
//! packet of an ended key by its own name.
//!
//! The guard: Bob's trust context, as every one made today, lists his device's role among those
//! whose data needs a cut, so while his phone's key is merely expired its versions count nowhere
//! (`AskOwner` 38), whoever held them. What a removal's cut keeps outlives the certificate,
//! whatever a reader's clock says: both versions are valid on Carol's phone and on Alice's
//! laptop, and one signed after them with the ended key counts nowhere.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone (a year ahead).

use std::time::Duration;

use ndn_sim::ClockSkew;

use super::po_kit::{changed, everywhere, person, revoked, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::provider::Certs;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po5",
    title: "An expired key's earlier versions",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "An expired key's versions count nowhere until its writer is removed with a cut; \
             those the cut keeps then stay valid for a reader whose clock is a year ahead.",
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

        for v in [&b1, &b2] {
            ensure!(take(w, &*alice, v).await?.valid(), "Alice refuses {v}");
        }

        w.expire(BOB, Certs::All).await?;
        w.net().set_clock(CAROL, ClockSkew::ahead(YEAR));
        let j = alice.judge(&b1).await;
        ensure!(revoked(&j), "Bob's key expired, and Alice judges {j:?}");
        let copy = |v: &ndn_heap::Name| {
            alice
                .wire(v)?
                .ok_or_else(|| Failure::new(format!("Alice holds no {v}")))
        };
        ensure!(
            carol.admit(copy(&b1)?).await.is_err(),
            "Carol took a version of an expired key"
        );

        let removal = Edit::Remove {
            person: person("bob"),
            keep: vec![b2.clone()],
        };
        let gone = changed(&*alice, &pv, vec![removal]).await?;
        let j = take(w, &*carol, &gone).await?;
        ensure!(j.valid(), "Carol judges the removal {j:?}");
        for v in [&b1, &b2] {
            carol.admit(copy(v)?).await?;
        }
        let all = [&carol, &alice];
        everywhere(w, &all, &b1, "Bob's first version", Judged::valid).await?;
        everywhere(w, &all, &b2, "Bob's second version", Judged::valid).await?;
        // His own device judges as the others do: what it signs with the ended key counts nowhere.
        let late = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&b2),
                0,
                "bob 3",
            ))
            .await;
        ensure!(
            late.is_err(),
            "Bob's phone took {late:?}, signed after the cut with its ended key"
        );
        Ok(())
    })
}
