//! Objects, ob13 (§2.1 o13; D4.9) — under `Heads`, values no head carries go, envelopes stay.
//!
//! Alice's notes policy, its values disposable (`P_KEEP`), lists Bob as a writer. Bob writes
//! three versions of a note on his stream, each payload in pieces. Alice holds them under
//! `Heads`: exactly the two older ones are forgettable, and she forgets their payloads with no
//! proof. Bob goes offline. Carol, who never held any of it, takes the newest version from
//! Alice alone and judges it.
//!
//! The guard: only payloads no head carries are forgotten; the envelopes stay and are served,
//! and the writer-stream proof through them passes on another device without any payload.
//!
//! Devices: alice's laptop (the owner), bob's phone (the writer), carol's phone.

use std::time::Duration;

use bytes::Bytes;

use super::po_kit::{changed, person, take, write};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob13",
    title: "Heads forgets values, keeps envelopes",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "Under Heads only payloads no head carries are forgotten; their envelopes stay and \
             are served, and a writer-stream proof through them passes elsewhere with no \
             payload fetched.",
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
        let mut versions = Vec::new();
        for i in 0..3u8 {
            let mut wr = write(
                &owner,
                "note",
                &pv,
                &versions[versions.len().saturating_sub(1)..],
                0,
                "",
            );
            wr.value = Bytes::from(vec![b'a' + i; 4 * 1024]);
            versions.push(bob.put(wr).await?);
        }
        for v in &versions {
            take(w, &*alice, v).await?;
            w.retry_later(|| alice_a.fetch_value(v)).await?;
        }
        let mut allowed = alice_a.forgettable(&pv).await?;
        allowed.sort();
        let mut older = versions[..2].to_vec();
        older.sort();
        ensure!(
            allowed == older,
            "under Heads Alice may forget {allowed:?}, not exactly the two older {older:?}"
        );
        for v in &versions[..2] {
            alice_a.forget(v).await?;
            ensure!(
                !alice_a.holds_value(v).await && alice.wire(v)?.is_some(),
                "after forgetting {v} Alice holds its payload, or lost its envelope"
            );
        }
        let head = alice_a.forget(&versions[2]).await;
        ensure!(
            matches!(&head, Err(f) if f.kind_is("NotForgettable")),
            "Alice forgetting the head: {head:?}"
        );

        w.net().offline(BOB);
        alice.serve(&person("bob")).await?;
        w.net().forget_cached(&person("bob")).await;
        let j = take(w, &*carol, &versions[2]).await?;
        ensure!(j.valid(), "Carol judges the newest version {j:?}");
        for v in &versions[..2] {
            ensure!(
                !carol_a.holds_value(v).await,
                "Carol holds {v}'s payload; the proof needed only its envelope"
            );
        }
        Ok(())
    })
}
