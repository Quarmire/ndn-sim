//! Policy, po11 (§2.4 p11; D4.9) — a removal cut's tip stands with its stream's values
//! forgotten.
//!
//! Alice's notes policy, its values disposable, lists Bob as a writer. Bob writes two versions
//! of a note on his stream, each payload in pieces; Alice removes Bob, the cut keeping up to
//! his second. Under `Heads` Alice forgets the payload of Bob's first version (no head carries
//! it). Bob goes offline; Carol takes the removal and Bob's second version from Alice alone.
//!
//! The guard: the cut's tip passes C2/C3 through envelopes alone — valid on Alice's device and
//! on Carol's, which never held a payload — and the policy's removed set `R(p)` is the same on
//! both.
//!
//! Devices: alice's laptop (the owner), bob's phone (the writer), carol's phone.

use std::time::Duration;

use bytes::Bytes;

use super::po_kit::{changed, person, settled, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po11",
    title: "A cut's tip stands with its stream's values forgotten",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3", "M4"],
    guards: "A removal cut's tip whose stream's earlier values were forgotten under Heads still \
             passes C2/C3 on every device, and R(p) is unchanged.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let bob = w.policy(BOB).await?;
        let (carol, carol_a) = (w.policy(CAROL).await?, w.access(CAROL).await?);
        let owner = person("alice");
        alice_a.keep_heads()?;

        let pv = alice.create("notes", &[person("bob")]).await?;
        let pv = changed(
            &*alice,
            &pv,
            vec![Edit::Keep {
                k: 1,
                validity_s: 600,
                disposable: true,
            }],
        )
        .await?;
        take(w, &*bob, &pv).await?;
        let mut first = write(&owner, "note", &pv, &[], 0, "");
        first.value = Bytes::from(vec![b'1'; 4 * 1024]);
        let b1 = bob.put(first).await?;
        let mut second = write(&owner, "note", &pv, std::slice::from_ref(&b1), 0, "");
        second.value = Bytes::from(vec![b'2'; 4 * 1024]);
        let b2 = bob.put(second).await?;
        for v in [&b1, &b2] {
            take(w, &*alice, v).await?;
            w.retry_later(|| alice_a.fetch_value(v)).await?;
        }
        let removal = changed(
            &*alice,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![b2.clone()],
            }],
        )
        .await?;
        alice_a.forget(&b1).await?;
        ensure!(
            !alice_a.holds_value(&b1).await,
            "Alice still holds the payload of Bob's first version"
        );

        w.net().offline(BOB);
        alice.serve(&person("bob")).await?;
        w.net().forget_cached(&person("bob")).await;
        take(w, &*carol, &removal).await?;
        let on_carol = take(w, &*carol, &b2).await?;
        let on_alice = settled(w, &*alice, &b2).await?;
        ensure!(
            on_alice.valid() && on_carol.valid(),
            "the cut's tip is {on_alice:?} on Alice's device and {on_carol:?} on Carol's"
        );
        ensure!(
            !carol_a.holds_value(&b1).await,
            "Carol fetched the forgotten payload"
        );
        let (ma, mc) = (alice.members(&pv).await?, carol.members(&pv).await?);
        ensure!(
            ma.removed == vec![person("bob")] && mc.removed == ma.removed,
            "R(p) is {:?} on Alice's device and {:?} on Carol's",
            ma.removed,
            mc.removed
        );
        Ok(())
    })
}
