//! Storage, m1 — a Puts entry is one act within its space (heap.md §3.5, §10.1, §13.1).
//!
//! Alice's laptop and Bob's laptop each write a burst of 32 paths offline, each burst one
//! `put_many` entry over the same paths. Once both are online, every device (Alice's phone too)
//! reads at each path the put of the higher-ranked burst: one entry is the head of all 32 paths,
//! and every device agrees. Each burst reads back by its name as all 32 of its puts, the one no
//! longer a head of any path too (sealed history). A later single put supersedes one path of that
//! burst and leaves the other 31 as they were. Then Bob writes a second burst over the same 32
//! paths while Alice's laptop is offline, superseding the later put at one path and the first
//! bursts at the others, and her phone applies it; the laptop, which never saw it, removes Bob.
//! When the removal reaches the phone, the burst lies past the removal's cut and is withdrawn:
//! every one of its 32 puts goes together, each path's heads from before it come back (the later
//! put at one, the higher-ranked first burst at the others), and the first bursts, inside the
//! cut, stay.
//!
//! The guard: a Puts entry is applied, read, superseded per path, and withdrawn as one entry,
//! never in part, and its withdrawal restores what it superseded at each path.

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;

use super::kit::{LIMIT, has, holds_key, item, n, octets, people, private, winning};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::spaces::{EntryRead, SpaceChange, SpaceEntry, SpaceItem};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "m1",
    title: "A Puts entry is one act: applied, superseded per path and withdrawn whole",
    slice: 7,
    needs: &[Feature::Log, Feature::Merge, Feature::RemovalCut],
    model: &[],
    guards: "Two devices each write a burst of 32 paths offline as one put_many entry, and \
             every device converges on the same value at each path and reads every put of each \
             burst by its name; a later single put supersedes one path of a burst and leaves the \
             others; withdrawing a burst's writer ends every put of the entry together and \
             restores at each path the heads it superseded.",
    budget: Duration::from_secs(1800),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const PHONE: Dev = Dev(1);
const BOB: Dev = Dev(2);
const BURST: usize = 32;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p.device("alice", "phone");
    p.device("bob", "laptop");
    p
}

/// Path `i` of the burst under `dir`.
fn path(dir: &str, i: usize) -> Name {
    n(&format!("/{dir}/{i:02}"))
}

/// A burst of `BURST` puts under `dir`, each saying `who` wrote it.
fn burst(dir: &str, who: &str) -> Vec<(Name, Bytes)> {
    (0..BURST)
        .map(|i| (path(dir, i), octets(&format!("{who} {i:02}"))))
        .collect()
}

/// Whether `spaces` reads at every path of `dir` the put of `entry`.
async fn reads_all(
    w: &World,
    d: Dev,
    space: &Name,
    dir: &str,
    entry: &SpaceEntry,
) -> Result<bool, Failure> {
    let spaces = w.spaces(d);
    for i in 0..BURST {
        match item(&*spaces, space, &path(dir, i)).await? {
            Some(got) if got.key() == entry.key() => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// What `d` reads of the Puts entry `entry` by its name: every put, path `i` of `dir` saying
/// `who` and `i`, in order.
async fn puts_of(
    w: &World,
    d: Dev,
    space: &Name,
    entry: &SpaceEntry,
    dir: &str,
    who: &str,
) -> Result<Vec<SpaceItem>, Failure> {
    let read = w.spaces(d).entry(space, &entry.name).await?;
    let EntryRead::Read(puts) = read else {
        return Err(Failure::new(format!(
            "reading the burst {} by its name answered {read:?}",
            entry.name
        )));
    };
    ensure!(
        puts.len() == BURST,
        "reading the burst {} by its name gave {} of its {BURST} puts",
        entry.name,
        puts.len()
    );
    for (i, put) in puts.iter().enumerate() {
        ensure!(
            put.key() == entry.key()
                && put.path == path(dir, i)
                && put.bytes == octets(&format!("{who} {i:02}")),
            "put {i} of the burst {} reads {:?} at {}, not its own put at {}",
            entry.name,
            String::from_utf8_lossy(&put.bytes),
            put.path,
            path(dir, i)
        );
    }
    Ok(puts)
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let space = n("/alice/32=data/ledger");
        let (laptop, phone, bob) = (w.spaces(LAPTOP), w.spaces(PHONE), w.spaces(BOB));
        w.gesture();
        laptop.create(&space, private(&["/bob"], &["/bob"])).await?;
        w.retry_later(|| phone.open(&space)).await?;
        w.retry_later(|| bob.open(&space)).await?;
        // Both hold the creation and the epoch key before anyone goes offline.
        w.retry_later(|| phone.members(&space)).await?;
        w.retry_later(|| bob.members(&space)).await?;
        for spaces in [&phone, &bob] {
            w.until("the epoch key arrives", LIMIT, || {
                holds_key(&**spaces, &space)
            })
            .await?;
        }

        // Two bursts over the same 32 paths, each written offline as one entry.
        w.net().offline(LAPTOP);
        w.net().offline(BOB);
        let mine = laptop.put_many(&space, burst("p", "alice")).await?;
        let his = w
            .retry_later(|| bob.put_many(&space, burst("p", "bob")))
            .await?;
        w.net().online(LAPTOP);
        w.net().online(BOB);
        let start = tokio::time::Instant::now();
        for d in [LAPTOP, PHONE, BOB] {
            let spaces = w.spaces(d);
            w.until("every device holds both bursts", LIMIT, || async {
                Ok(has(&*spaces, &space, &mine).await? && has(&*spaces, &space, &his).await?)
            })
            .await?;
        }
        w.converged(start.elapsed());
        let top = if mine.signed > his.signed {
            &mine
        } else {
            &his
        };
        for d in [LAPTOP, PHONE, BOB] {
            for i in 0..BURST {
                winning(&*w.spaces(d), &space, &path("p", i), &[&mine, &his]).await?;
            }
        }
        ensure!(
            reads_all(w, PHONE, &space, "p", top).await?,
            "one burst is the head of all 32 paths"
        );
        // Both bursts read back whole by name: the one heading every path, and the other, which
        // heads none (sealed history).
        for d in [LAPTOP, PHONE, BOB] {
            puts_of(w, d, &space, &mine, "p", "alice").await?;
            puts_of(w, d, &space, &his, "p", "bob").await?;
        }

        // A later single put supersedes one path of the burst and leaves the 31 others.
        let one = w
            .space_put(PHONE, &space, &path("p", 0), octets("phone 00"))
            .await?;
        for d in [LAPTOP, PHONE, BOB] {
            let spaces = w.spaces(d);
            w.until(
                "every device reads the later put at /p/00",
                LIMIT,
                || async {
                    Ok(item(&*spaces, &space, &path("p", 0))
                        .await?
                        .is_some_and(|got| got.key() == one.key()))
                },
            )
            .await?;
            for i in 1..BURST {
                let got = item(&*spaces, &space, &path("p", i)).await?;
                ensure!(
                    got.as_ref().is_some_and(|got| got.key() == top.key()),
                    "/p/{i:02} left the burst after a put at /p/00: {got:?}"
                );
            }
        }

        // Bob's second burst over the same paths, which Alice's laptop never sees, and his
        // removal by that laptop.
        w.net().offline(LAPTOP);
        let late = w
            .retry_later(|| bob.put_many(&space, burst("p", "bob late")))
            .await?;
        w.until("the phone applies Bob's second burst", LIMIT, || async {
            reads_all(w, PHONE, &space, "p", &late).await
        })
        .await?;
        // Each put of it superseded what its path held: the later put at /p/00, the first
        // bursts at the others.
        let puts = puts_of(w, PHONE, &space, &late, "p", "bob late").await?;
        for (i, put) in puts.iter().enumerate() {
            let over = if i == 0 { &one } else { top };
            ensure!(
                put.after.iter().any(|a| a.covers(&over.key())),
                "put {i} of Bob's second burst does not supersede {} at its path: it lists {:?}",
                over.name,
                put.after
            );
        }
        w.gesture();
        laptop
            .change(
                &space,
                SpaceChange {
                    remove: people(&["/bob"]),
                    ..SpaceChange::default()
                },
            )
            .await?;
        w.net().online(LAPTOP);
        w.until("the phone withdraws Bob's second burst", LIMIT, || async {
            Ok(!has(&*phone, &space, &late).await?)
        })
        .await?;
        ensure!(
            has(&*phone, &space, &his).await?,
            "Bob's first burst, inside the removal's cut, left the phone"
        );
        // Every path's heads from before the withdrawn burst come back.
        let got = item(&*phone, &space, &path("p", 0)).await?;
        ensure!(
            got.as_ref().is_some_and(|got| got.key() == one.key()),
            "/p/00 does not read the later put again once the burst over it was withdrawn: \
             {got:?}"
        );
        for i in 1..BURST {
            let got = item(&*phone, &space, &path("p", i)).await?;
            ensure!(
                got.as_ref().is_some_and(|got| got.key() == top.key()),
                "/p/{i:02} does not read the first burst again once the burst over it was \
                 withdrawn: {got:?}"
            );
            winning(&*phone, &space, &path("p", i), &[&mine, &his]).await?;
        }
        w.measure("puts in one entry", BURST as u64, "puts");
        Ok(())
    })
}
