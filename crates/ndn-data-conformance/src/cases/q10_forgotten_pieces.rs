//! Chain, fold, grant, q10 — forgetting pieces (heap.md invariant 7, §8.8, §10.3 `forget`, §13.3).
//!
//! Alice's laptop writes a path twice: the first value, 2,048 octets, in pieces, the second
//! inline over it. Bob's and Carol's laptops open the space and Bob reads the superseded value
//! (`kept_entry`), so its pieces are held on Alice's laptop and on Bob's. Bob forgets them: a read
//! of it on his laptop is then not whole (retry later), and reading on fetches it again from
//! Alice's. Then Alice forgets her own copy: without `allow_last_copy` that is refused (no holder
//! is named, so hers may be the last copy), with it her laptop answers a piece Interest for it
//! with a Nack, and Carol, reading it, gets it from Bob's laptop, which holds it again. A current
//! value is never forgotten.
//!
//! The guard: forgetting drops pieces, never an entry: the forgotten value reads as unavailable
//! and never as another value, it comes back whole from any holder, every piece proved against the
//! root the still-held signed entry carries (the faulty network's forged packets included).

use std::time::Duration;

use bytes::Bytes;

use super::kit::{LIMIT, has, n, octets, public};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "q10",
    title: "Forgetting pieces: a forgotten value is not served, is read again from a holder",
    slice: 7,
    needs: &[Feature::Log, Feature::LargePayloads],
    model: &[],
    guards: "A device that forgot the pieces of a superseded value reads it as unavailable until \
             it fetched them again from another holder, and a reader whose writer forgot them gets \
             them from a device that holds them; a current value is never forgotten.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p.device("bob", "laptop");
    p.device("carol", "laptop");
    p
}

/// The first value: 2,048 octets, written in pieces.
fn first() -> Bytes {
    Bytes::from((0..2048u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let space = n("/alice/32=data/tiles");
        let path = n("/tile");
        let (alice, bob, carol) = (w.spaces(ALICE), w.spaces(BOB), w.spaces(CAROL));
        w.gesture();
        alice.create(&space, public(&["/bob", "/carol"])).await?;
        w.retry_later(|| bob.open(&space)).await?;
        w.retry_later(|| carol.open(&space)).await?;
        w.retry_later(|| bob.members(&space)).await?;
        w.retry_later(|| carol.members(&space)).await?;

        let start = tokio::time::Instant::now();
        let old = w
            .retry_later(|| alice.put_in_pieces(&space, &path, first()))
            .await?;
        let head = w.space_put(ALICE, &space, &path, octets("two")).await?;
        w.until("bob holds the head", LIMIT, || has(&*bob, &space, &head))
            .await?;
        w.until("carol holds the head", LIMIT, || {
            has(&*carol, &space, &head)
        })
        .await?;
        w.converged(start.elapsed());
        let read = w
            .retry_later(|| bob.kept_entry(&space, &old, &path))
            .await?;
        ensure!(read == first(), "bob reads {} octets", read.len());

        // A current value is never forgotten.
        let refused = bob.forget(&space, std::slice::from_ref(&head), false).await;
        ensure!(
            refused.is_err(),
            "bob forgot the current value: {refused:?}"
        );

        // Bob forgets; his read is not whole until he fetched it again from Alice.
        let gone = bob
            .forget(&space, std::slice::from_ref(&old), false)
            .await?;
        ensure!(gone == vec![old.clone()], "bob forgot {gone:?}");
        match bob.kept_entry(&space, &old, &path).await {
            Err(e) if e.retry_later() => {}
            other => {
                return Err(Failure::new(format!(
                    "a forgotten value reads as unavailable (retry later), not {other:?}"
                )));
            }
        }
        let again = w
            .retry_later(|| bob.kept_entry(&space, &old, &path))
            .await?;
        ensure!(again == first(), "bob reads {} octets again", again.len());

        // Alice's own value, with no holder named, may be its last copy: refused, saying why,
        // unless she opts in.
        match alice
            .forget(&space, std::slice::from_ref(&old), false)
            .await
        {
            Err(e) if e.detail.contains("last copy") && e.detail.contains("allow_last_copy") => {}
            other => {
                return Err(Failure::new(format!(
                    "alice's forget of her own value without allow_last_copy is refused as \
                     maybe its last copy, not {other:?}"
                )));
            }
        }
        // With the opt-in Alice forgets her own; Carol gets the value from Bob.
        let gone = alice
            .forget(&space, std::slice::from_ref(&old), true)
            .await?;
        ensure!(gone == vec![old.clone()], "alice forgot {gone:?}");
        let carols = w
            .retry_later(|| carol.kept_entry(&space, &old, &path))
            .await?;
        ensure!(
            carols == first(),
            "carol reads {} octets, not the {} written",
            carols.len(),
            first().len()
        );
        Ok(())
    })
}
