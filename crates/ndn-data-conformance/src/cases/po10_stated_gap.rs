//! Policy, po10 — a stated gap does not orphan earlier positions (§2.4 p10).
//!
//! Bob writes two versions on his stream. His phone then starts again uncleanly, as after a
//! power loss: its next version names no previous one (`O_WPREV` absent — a stated gap, L5) and
//! sits a few positions on. He writes once more after it. Alice removes him, keeping all four:
//! the removal's cut has two tips, the version before the gap and the last one. Bob writes
//! again after the removal.
//!
//! The guard: the walk from a tip stops at a stated gap (C3), and what lies below the gap is
//! reached from the other tip: all four versions stand on Carol's phone; the one after the
//! removal is refused.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone.

use std::time::Duration;

use bytes::Bytes;

use super::ob_kit::{object_prefix, signed_object, wprev, wseq};
use super::po_kit::{changed, everywhere, person, removed, signed_by, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Judged};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po10",
    title: "A stated gap does not orphan earlier positions",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "Versions below a stated gap in a removed writer's stream stand, reached from the \
             removal cut's other tip.",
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
        let owner = person("alice");

        let pv = alice.create("note", &[person("bob")]).await?;
        take(w, &*bob, &pv).await?;
        let w1 = bob.put(write(&owner, "note", &pv, &[], 0, "bob 1")).await?;
        let w2 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&w1),
                0,
                "bob 2",
            ))
            .await?;
        let held = |v: &dyn crate::policy::Policy, n: &ndn_heap::Name| -> Result<Bytes, Failure> {
            v.wire(n)?
                .ok_or_else(|| Failure::new(format!("{n} is not held")))
        };
        let (_, seq2) = wseq(&held(&*bob, &w2)?)?;
        // After the unclean start: a few positions on, no `O_WPREV`.
        let content = signed_object(
            bob.key_digest(),
            16,
            std::slice::from_ref(&w2),
            Some(&pv),
            0,
            seq2 + 8,
            None,
            b"bob, after a restart",
        );
        let (w3, wire3) = signed_by(&*bob, &object_prefix(&w2), &content).await?;
        bob.admit(wire3.clone()).await?;
        let w4 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&w3),
                0,
                "bob 4",
            ))
            .await?;
        ensure!(
            wprev(&wire3)?.is_none(),
            "the version after the restart names a previous one"
        );
        ensure!(
            wprev(&held(&*bob, &w4)?)? == Some(w3.clone()),
            "the version after the gap does not continue from it"
        );

        for v in [&w1, &w2, &w3, &w4] {
            take(w, &*alice, v).await?;
        }
        let pv2 = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![w4.clone()],
            }],
        )
        .await?;
        let w5 = bob
            .put(write(
                &owner,
                "note",
                &pv,
                std::slice::from_ref(&w4),
                0,
                "bob 5",
            ))
            .await?;

        for v in [&pv2, &w1, &w2, &w3, &w4, &w5] {
            take(w, &*carol, v).await?;
        }
        let all = [&carol, &alice];
        for v in [&w1, &w2, &w3, &w4] {
            everywhere(
                w,
                &all,
                v,
                "Bob's version before his removal",
                Judged::valid,
            )
            .await?;
        }
        take(w, &*alice, &w5).await?;
        everywhere(w, &all, &w5, "Bob's version after his removal", removed).await?;
        Ok(())
    })
}
