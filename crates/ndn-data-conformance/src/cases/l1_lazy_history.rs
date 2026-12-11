//! Storage, l1 — lazy values: history is read on demand (heap.md §3.5, §8.5, §10.3, §13.1).
//!
//! Alice's laptop writes four versions of one path: the first, 2,048 octets, in pieces (the
//! writer's choice of the band), the three after it inline. Bob's laptop follows the space. A
//! superseded value is never fetched by default, so when Bob holds the fourth version he has
//! not asked for the first one's pieces; he walks back from the head by `earlier` (each entry's
//! signed `after` at the path), reads the inline versions from the entries he holds, and reads
//! the first by `kept_entry`, which fetches its pieces from Alice's laptop while he keeps
//! asking. The same walk on Alice's laptop reads her own history.
//!
//! The guard: history is the entries' signed `after` chain, each step and each value checked
//! against what the writer signed; a value in pieces that nothing supersedes is fetched as
//! before, and a superseded one only when asked for.

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;

use super::kit::{LIMIT, has, n, octets, public};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::spaces::SpaceEntry;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "l1",
    title: "Lazy values: history walked by earlier and read by kept_entry, pieces on demand",
    slice: 7,
    needs: &[Feature::Log, Feature::LargePayloads],
    model: &[],
    guards: "A path written four times (the first in pieces) is walked back from its head by \
             each entry's signed after on another device, every version reads as written, and \
             the superseded value in pieces is fetched when kept_entry asks for it.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p.device("bob", "laptop");
    p
}

/// The first version: 2,048 octets, in the band where the writer chooses pieces.
fn first() -> Bytes {
    Bytes::from((0..2048u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

/// Walk back from `head` at `path` on `d`: every step must name exactly the version before, and
/// every version must read as written.
async fn walk(
    w: &World,
    d: Dev,
    space: &Name,
    path: &Name,
    versions: &[(SpaceEntry, Bytes)],
) -> Result<(), Failure> {
    let spaces = w.spaces(d);
    for k in (0..versions.len()).rev() {
        let (entry, bytes) = &versions[k];
        let back = spaces.earlier(space, entry, path).await?;
        let want: Vec<SpaceEntry> = versions[..k]
            .last()
            .map(|(e, _)| e.clone())
            .into_iter()
            .collect();
        ensure!(
            back == want,
            "{d:?}: earlier of version {} is {back:?}, the writer signed {want:?}",
            k + 1
        );
        let read = w
            .retry_later(|| spaces.kept_entry(space, entry, path))
            .await?;
        ensure!(
            read == *bytes,
            "{d:?}: version {} reads {} octets, not the {} written",
            k + 1,
            read.len(),
            bytes.len()
        );
    }
    Ok(())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let space = n("/alice/32=data/drafts");
        let path = n("/doc");
        let (alice, bob) = (w.spaces(ALICE), w.spaces(BOB));
        w.gesture();
        alice.create(&space, public(&["/bob"])).await?;
        w.retry_later(|| bob.open(&space)).await?;
        w.retry_later(|| bob.members(&space)).await?;

        let start = tokio::time::Instant::now();
        let mut versions = vec![(
            w.retry_later(|| alice.put_in_pieces(&space, &path, first()))
                .await?,
            first(),
        )];
        for text in ["two", "three", "four"] {
            let entry = w.space_put(ALICE, &space, &path, octets(text)).await?;
            versions.push((entry, octets(text)));
        }
        let head = versions.last().expect("four versions").0.clone();
        w.until("bob holds the head", LIMIT, || has(&*bob, &space, &head))
            .await?;
        w.converged(start.elapsed());

        walk(w, ALICE, &space, &path, &versions).await?;
        walk(w, BOB, &space, &path, &versions).await?;
        Ok(())
    })
}
