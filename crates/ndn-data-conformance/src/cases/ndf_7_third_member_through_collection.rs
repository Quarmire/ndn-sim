//! Policy, ndf_7 (its stage-3 half) — a third member's write, judged through the collection.
//!
//! Alice's document lists Bob; Carol's phone holds that first policy version. Alice adds Dave,
//! and Dave writes under the new version. Carol fetches Dave's version alone. Her verdict says
//! what it lacks, by Name; asked again before she fetches anything, it says the same (an
//! `Unproven` is never cached as an answer). She fetches what it names and judges again.
//!
//! The guard: a reader needs nothing but the collection's own Names to judge a member it never
//! met: the policy version is fetched by Name after `Unproven`, and the writer is named (the
//! verdict's person) only once the version is valid. In this world every device's node already
//! holds every person's trust context and certificates, so the verdict names no context.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, dave's phone.

use std::time::Duration;

use super::po_kit::{changed, fetched, person, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ndf_7",
    title: "A third member's write through the collection",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A member the reader never met is judged from Names the collection gives: Unproven \
             (asked again, the same) until the policy version is fetched, then valid, naming \
             the writer only then.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const CAROL: Dev = Dev(1);
const DAVE: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("carol", "phone");
    p.member("dave", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let carol = w.policy(CAROL).await?;
        let dave = w.policy(DAVE).await?;
        let owner = person("alice");

        let pv = alice.create("doc", &[person("bob")]).await?;
        take(w, &*carol, &pv).await?;
        let pv2 = changed(&*alice, &pv, vec![Edit::Add(person("dave"))]).await?;
        take(w, &*dave, &pv2).await?;
        let d = dave.put(write(&owner, "doc", &pv2, &[], 0, "dave")).await?;

        fetched(w, &*carol, &d).await?;
        let first = carol.judge(&d).await;
        let again = carol.judge(&d).await;
        let Judged::Unproven { want } = &first else {
            return Err(Failure::new(format!(
                "Carol, holding only the first policy version, judges Dave's version {first:?}"
            )));
        };
        ensure!(
            again == first,
            "asked again Carol judges Dave's version {again:?}, first {first:?}"
        );
        ensure!(
            want.contains(&pv2),
            "Carol's verdict wants {want:?}, not the policy version Dave wrote under"
        );
        for n in want {
            fetched(w, &*carol, n).await?;
        }
        let j = carol.judge(&d).await;
        ensure!(
            j == Judged::Valid {
                writer: person("dave")
            },
            "with the policy version fetched Carol judges Dave's version {j:?}"
        );
        Ok(())
    })
}
