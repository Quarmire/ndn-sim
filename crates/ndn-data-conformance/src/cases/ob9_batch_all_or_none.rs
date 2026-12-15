//! Objects, ob9 — a crash inside `put_many` leaves all of the batch or none.
//!
//! Alice's phone stores on the suite's crash store (a disk with a write cache). Three crashes:
//!
//! 1. A batch of five on a new lane, whose stream must reserve positions and flush the
//!    reservation before signing: the flush is held, so the batch is still inside `put_many` when
//!    the process is killed. After the restart none of the five is held.
//! 2. A batch of five returns; the process is killed. After the restart all five are held.
//! 3. With the flush held, a batch of five returns; the power is cut, so only what a flush covered
//!    stays. After the restart the five are all held or none is.
//!
//! The guard: a batch is one store write — a crash never leaves part of it.
//!
//! Devices: alice's phone.

use std::sync::Arc;
use std::time::Duration;

use ndn_heap::Name;

use super::ob_kit::{draft, policy, value};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::{ObjectDraft, Objects};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob9",
    title: "A crash inside put_many leaves all or none",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Killed inside put_many, killed after it returned, and cut off from power after it \
             returned unflushed, the device holds each batch whole or not at all.",
    budget: Duration::from_secs(300),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BATCH: usize = 5;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p
}

fn batch(pol: &Name, round: u8, lane: u16) -> Vec<ObjectDraft> {
    (0..BATCH as u8)
        .map(|i| {
            let mut d = draft(
                &format!("r{round}i{i}"),
                pol,
                &[],
                value(round * 16 + i, 100 + usize::from(i) * 400),
            );
            d.lane = lane;
            d
        })
        .collect()
}

/// How many of the batch's objects hold a version, by their object prefixes' contents.
fn kept(o: &dyn Objects, round: u8) -> usize {
    let writer = o.writer();
    (0..BATCH as u8)
        .filter(|i| {
            o.held(&writer)
                .iter()
                .any(|n| n.to_string().contains(&format!("/r{round}i{i}/")))
        })
        .count()
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let pol = policy(&*alice).await?;

        // 1. Killed inside put_many: the new lane's reservation cannot be flushed.
        alice.hold_flush(true);
        let inside = {
            let alice = Arc::clone(&alice);
            let drafts = batch(&pol, 1, 1);
            tokio::spawn(async move { alice.put_many(drafts).await })
        };
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        ensure!(
            !inside.is_finished(),
            "put_many returned while its reservation's flush was held"
        );
        inside.abort();
        alice.kill().await?;
        let n = kept(&*alice, 1);
        ensure!(
            n == 0,
            "killed inside put_many, {n} of {BATCH} versions are held"
        );

        // 2. Killed after put_many returned.
        let names = alice.put_many(batch(&pol, 2, 0)).await?;
        ensure!(
            names.len() == BATCH,
            "put_many named {} versions",
            names.len()
        );
        alice.kill().await?;
        let n = kept(&*alice, 2);
        ensure!(
            n == BATCH,
            "killed after put_many returned, {n} of {BATCH} versions are held"
        );
        for v in &names {
            ensure!(
                alice.local(v)?.is_some(),
                "killed after put_many returned, {v} is gone"
            );
        }

        // 3. The power cut after put_many returned, its flush held. A put first moves the
        // stream's reservation past the restart, so the batch itself needs no flush.
        alice.put(draft("r3warm", &pol, &[], value(0, 10))).await?;
        alice.hold_flush(true);
        alice.put_many(batch(&pol, 3, 0)).await?;
        alice.crash().await?;
        let n = kept(&*alice, 3);
        ensure!(
            n == 0 || n == BATCH,
            "after a power cut {n} of {BATCH} versions of one batch are held"
        );
        w.measure(
            "versions of the unflushed batch after the power cut",
            n as u64,
            "versions",
        );
        Ok(())
    })
}
