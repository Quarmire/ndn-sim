//! file-ng, fng2 — clause 2: large values as chunks, each checked by its digest.
//!
//! file-ng's backend MUST "hold large values as chunks each checked by digest": a chunk is a
//! DigestSha256 Data at `/<creator>/<id>/32=c`, listed by its implicit digest in the version's
//! `CHUNKS`. Alice's phone makes three such chunks and the version listing them, and puts an
//! `ndn-object` version whose 20,000-octet value is in pieces. Carol's phone, an honest holder,
//! takes every chunk and the value. Mallory's phone holds each chunk and each piece with its last
//! octet altered (re-digested, so each verifies as a Data under the same Name) and serves Alice's
//! name with them. Alice goes offline and every cache is emptied. Bob's phone asks for each
//! chunk by its name and digest and gets the honest octets; it reads the object's value, which
//! assembles from Carol's pieces, and holds none of Mallory's.
//!
//! The guard: a chunk or piece is believed for its digest alone; a holder serving other octets
//! under its Name is not believed, and the value comes whole from an honest holder.
//!
//! Devices: alice's phone, bob's phone, carol's phone, mallory's phone.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;
use ndn_packet::encode::DataBuilder;

use super::ob_kit::{
    asked, data, digest, draft, fetched, fng_chunk, fng_chunked, fng_chunks, fng_item, pieces_of,
    policy, value, valued,
};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "fng2",
    title: "file-ng chunks and pieces, believed by digest",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "file-ng chunks and an object's pieces are each fetched by name and digest; a holder \
             serving tampered octets under their Names is not believed, and the value assembles \
             from an honest holder.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const MALLORY: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p.device("carol", "phone");
    p.device("mallory", "phone");
    p
}

/// `wire` with the last octet of its Content altered, re-digested under the same Name.
fn tampered(wire: &Bytes) -> Result<Bytes, Failure> {
    let d = data(wire)?;
    let mut content = d
        .content()
        .cloned()
        .ok_or_else(|| Failure::new("a piece without Content"))?
        .to_vec();
    *content
        .last_mut()
        .ok_or_else(|| Failure::new("an empty piece"))? ^= 0x80;
    Ok(DataBuilder::new((*d.name).clone(), &content).sign_digest_sha256())
}

/// A full name without its implicit digest.
fn bare(full: &Name) -> Name {
    let c = full.components();
    Name::from_components(c[..c.len() - 1].iter().cloned())
}

/// An app on `at`'s node that answers every Interest under `prefix` whose Name (without a
/// trailing implicit digest) is the Name of one of `packets` with that packet, whatever digest
/// was asked for: a holder serving what it likes. Counts what it sent.
async fn serve_altered(
    w: &World,
    at: Dev,
    prefix: &Name,
    packets: Vec<Bytes>,
    sent: Arc<AtomicU64>,
) -> Result<tokio::task::JoinHandle<()>, Failure> {
    let conn = w.net().app_face(at);
    conn.register_prefix(prefix)
        .await
        .map_err(|e| Failure::new(format!("Mallory cannot serve {prefix}: {e}")))?;
    let by_name: Vec<(Name, Bytes)> = packets
        .into_iter()
        .map(|p| Ok(((*data(&p)?.name).clone(), p)))
        .collect::<Result<_, Failure>>()?;
    Ok(tokio::spawn(async move {
        while let Some(wire) = conn.recv().await {
            let wire = match ndn_packet::LpPacket::decode(wire.clone()) {
                Ok(lp) if wire.first() == Some(&0x64) => lp.fragment.unwrap_or(wire),
                _ => wire,
            };
            let Ok(interest) = ndn_packet::Interest::decode(wire) else {
                continue;
            };
            let asked = (*interest.name).clone();
            let found = by_name
                .iter()
                .find(|(n, _)| *n == asked || *n == bare(&asked));
            if let Some((_, p)) = found
                && conn.send(p.clone()).await.is_ok()
            {
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    }))
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let carol = w.objects(CAROL).await?;
        let altered_sent = Arc::new(AtomicU64::new(0));

        // file-ng's chunks and the version listing them.
        let item = fng_item(&alice.writer(), "v8q2hn5tr0xk");
        let acl = fng_item(&alice.writer(), "k2ac9vlq0d7m");
        let chunks: Vec<Bytes> = (0..3u8)
            .map(|i| fng_chunk(&item, &value(40 + i, 4_000)))
            .collect();
        let digests: Vec<[u8; 32]> = chunks.iter().map(digest).collect();
        let listing = alice
            .copied_key_signs(fng_chunked(&item, &acl, 12_000, &digests))
            .await?;
        for wire in chunks.iter().chain([&listing]) {
            alice.insert(wire.clone())?;
        }

        // An object's value in pieces.
        let pol = policy(&*alice).await?;
        let octets = value(50, 20_000);
        let v = alice.put(draft("film", &pol, &[], octets.clone())).await?;
        fetched(w, &*bob, &v).await?;

        // Carol holds it all honestly.
        for d in &digests {
            let wire = asked(w, &*carol, &fng_chunks(&item), Some(*d)).await?;
            carol.insert(wire)?;
        }
        fetched(w, &*carol, &v).await?;
        valued(w, &*carol, &v).await?;

        // Mallory holds every chunk and piece altered.
        let mut forged = BTreeSet::new();
        let mut altered = Vec::new();
        let pieces: Vec<Bytes> = alice
            .held(&pieces_of(&v))
            .iter()
            .map(|full| {
                alice
                    .local(full)?
                    .ok_or_else(|| Failure::new(format!("Alice lists {full} and holds nothing")))
            })
            .collect::<Result<_, _>>()?;
        ensure!(!pieces.is_empty(), "the value has no pieces");
        for wire in chunks.iter().chain(&pieces) {
            let bad = tampered(wire)?;
            forged.insert(digest(&bad));
            altered.push(bad);
        }
        let _mallory = serve_altered(
            w,
            MALLORY,
            &alice.writer(),
            altered,
            Arc::clone(&altered_sent),
        )
        .await?;
        carol.serve(&alice.writer()).await?;
        w.net().offline(ALICE);
        w.net().forget_cached(&alice.writer()).await;

        for (wire, d) in chunks.iter().zip(&digests) {
            let got = asked(w, &*bob, &fng_chunks(&item), Some(*d)).await?;
            ensure!(
                got == *wire,
                "Bob got other octets for a chunk he asked by digest"
            );
        }
        let read = valued(w, &*bob, &v).await?;
        ensure!(read == octets, "Bob assembled another value");
        for full in bob.held(&pieces_of(&v)) {
            let last: [u8; 32] = full
                .components()
                .last()
                .and_then(|c| c.value.as_ref().try_into().ok())
                .ok_or_else(|| Failure::new(format!("{full} ends in no digest")))?;
            ensure!(
                !forged.contains(&last),
                "Bob holds Mallory's altered piece at {}",
                bare(&full)
            );
        }
        w.measure(
            "altered chunks and pieces Mallory sent",
            altered_sent.load(Ordering::Relaxed),
            "packets",
        );
        Ok(())
    })
}
