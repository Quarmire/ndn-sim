//! Policy, ndf_7 (its stage-3 half) — a third member's write, judged through the collection.
//!
//! Alice's document lists Bob; Carol's phone holds that first policy version. Alice adds Dave,
//! a self-certifying person, and Dave writes under the new version. Carol's node holds neither
//! Dave's trust context nor his certificates, so her forwarder takes nothing under his name
//! until she adopts him. Carol takes the new policy version (Alice's namespace she holds) and
//! knows Dave's version by Name only. Each verdict says what it lacks, by Name; asked again
//! before she fetches anything, it says the same (an `Unproven` is never cached as an answer).
//! She fetches what it names — Dave's trust context, adopted by his name alone, then his
//! version — and judges again, until the verdict is final.
//!
//! The guard: a reader needs nothing but the Names the collection gives to judge a member it
//! never met. A writer the held in-force policy lists, in a namespace not held, is `Unproven`
//! wanting that namespace's trust context by Name; the writer is named (the verdict's person)
//! only once the version is valid.
//!
//! Devices: alice's laptop (the owner), carol's phone, dave's phone.

use std::time::Duration;

use super::po_kit::{changed, fetched, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World, self_certifying_person};

pub(super) const CASE: Case = Case {
    id: "ndf_7",
    title: "A third member's write through the collection",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A member the reader never met is judged from Names the collection gives: Unproven \
             (asked again, the same) wanting the listed writer's trust context by Name, then \
             the version, then valid, naming the writer only then.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const CAROL: Dev = Dev(1);
const DAVE: Dev = Dev(2);

/// Dave's genesis root: he is `/user/<hash of its key>`, adopted by that name alone.
const DAVE_KEY: [u8; 32] = [0xd7; 32];

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("carol", "phone");
    p.self_certifying_member(DAVE_KEY, "phone");
    p.unheld(CAROL, DAVE);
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
        let dave_ns = self_certifying_person(&DAVE_KEY);
        let pv2 = changed(&*alice, &pv, vec![Edit::Add(dave_ns.clone())]).await?;
        take(w, &*dave, &pv2).await?;
        let d = dave.put(write(&owner, "doc", &pv2, &[], 0, "dave")).await?;

        take(w, &*carol, &pv2).await?;
        let mut wanted = Vec::new();
        let j = loop {
            let first = carol.judge(&d).await;
            let Judged::Unproven { want } = &first else {
                break first;
            };
            let again = carol.judge(&d).await;
            ensure!(
                again == first,
                "asked again Carol judges Dave's version {again:?}, first {first:?}"
            );
            ensure!(
                !want.is_empty() && want.iter().all(|n| !wanted.contains(n)),
                "Carol's verdict wants {want:?}, having fetched {wanted:?}"
            );
            for n in want {
                fetched(w, &*carol, n).await?;
            }
            wanted.extend(want.iter().cloned());
        };
        ensure!(
            wanted.contains(&d),
            "Carol's verdicts wanted {wanted:?}, never Dave's version itself"
        );
        ensure!(
            wanted.iter().any(|n| n.has_prefix(&dave_ns) && *n != d),
            "Carol's verdicts wanted {wanted:?}, not Dave's trust context ({dave_ns})"
        );
        ensure!(
            j == Judged::Valid { writer: dave_ns },
            "with {wanted:?} fetched Carol judges Dave's version {j:?}"
        );
        Ok(())
    })
}
