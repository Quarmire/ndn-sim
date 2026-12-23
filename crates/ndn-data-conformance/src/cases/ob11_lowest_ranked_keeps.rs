//! Objects, ob11 (§2.1 o11; HP5, HP6) — holders forget at once; the lowest-ranked keeps.
//!
//! Alice's album lists Bob, Carol and Mallory as writers. Alice writes a photo `V` (its payload
//! in pieces) and then a newer one, so `V` is no head. Under `Heads`, Alice, Bob and Carol hold
//! `V` whole, prove each other holding it, and all forget at once (`k` = 1): in every one of
//! the six orders the lowest-ranked person's device keeps it and the others forget. Then, with
//! `k` = 2, Mallory — ranked lowest of the four — answers proofs and discards her copy by hand:
//! the honest person ranked second-lowest (Bob or Carol) keeps it, the others forget. Last, a
//! revert: a head carrying `V`'s payload again keeps that payload unforgettable (69).
//!
//! The guard: a payload survives any order of concurrent forgetting, as the `k` lowest-ranked
//! holder persons never forget by proofs (HP6), and a payload a head carries is never
//! forgotten.
//!
//! Devices: alice's laptop (the owner), bob's, carol's and mallory's phones.

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;
use sha2::{Digest, Sha256};

use super::po_kit::{changed, fetched, permutations, person, take, write};
use crate::access::Access;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::{Edit, Policy, Write};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob11",
    title: "Holders forget at once; the lowest-ranked keeps",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "Holders forgetting a payload at once, each with the others' proofs, leave it with \
             the lowest-ranked person in every order; with k = 2 and the lowest discarding, the \
             second-lowest honest person keeps it; a head's payload is never forgotten.",
    budget: Duration::from_secs(3600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const MALLORY: Dev = Dev(3);
const SIZE: usize = 8 * 1024;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

/// A payload of `SIZE` octets made from `seed`.
fn payload(seed: &str) -> Bytes {
    Bytes::from(
        seed.as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(SIZE)
            .collect::<Vec<u8>>(),
    )
}

/// A device's rank for a payload (HP5): SHA-256(device Name TLV ‖ prefix TLV ‖ digest).
fn rank(device: &Name, prefix: &Name, value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(device.encode_to_tlv());
    h.update(prefix.encode_to_tlv());
    h.update(Sha256::digest(value));
    h.finalize().into()
}

/// The object prefix `/<owner>/32=obj/<root>/<id>` of `owner`'s object `id`.
fn prefix(owner: &Name, id: &str) -> Name {
    owner
        .clone()
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            b"obj",
        )))
        .append_component(ndn_packet::NameComponent::generic(Bytes::copy_from_slice(
            &ndn_object::ObjectRoot::derived(owner, id.as_bytes()).0,
        )))
        .append(id)
}

fn with_value(mut wr: Write, value: Bytes) -> Write {
    wr.value = value;
    wr
}

type Holder = (std::sync::Arc<dyn Policy>, std::sync::Arc<dyn Access>);

/// Every holder holds `v` whole and has proved every other holding it.
async fn all_hold(w: &World, holders: &[&Holder], v: &Name) -> Result<(), Failure> {
    for (p, a) in holders {
        take(w, &**p, v).await?;
        if !a.holds_value(v).await {
            w.retry_later(|| a.fetch_value(v)).await?;
        }
    }
    for (_, a) in holders {
        for (_, other) in holders {
            if a.device() != other.device() {
                let them = other.device();
                w.retry_later(|| a.prove(v, &them)).await?;
            }
        }
    }
    Ok(())
}

/// Each of `holders` forgets `v` in `order`; returns the devices that kept it.
async fn forget_all(holders: &[&Holder], order: &[usize], v: &Name) -> Result<Vec<Name>, Failure> {
    let mut kept = Vec::new();
    for &i in order {
        let a = &holders[i].1;
        match a.forget(v).await {
            Ok(()) => {}
            Err(f) if f.kind_is("FewProofs") => kept.push(a.device()),
            Err(f) => return Err(f),
        }
    }
    kept.sort();
    Ok(kept)
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut hs: Vec<Holder> = Vec::new();
        for d in [ALICE, BOB, CAROL, MALLORY] {
            let h = (w.policy(d).await?, w.access(d).await?);
            h.1.keep_heads()?;
            hs.push(h);
        }
        let (alice, owner) = (&hs[0].0, person("alice"));
        let pv = alice
            .create(
                "album",
                &[person("bob"), person("carol"), person("mallory")],
            )
            .await?;
        // Every holder serves what it holds of Alice's names.
        for h in &hs {
            if h.0.key() != alice.key() {
                take(w, &*h.0, &pv).await?;
            }
            h.0.serve(&owner).await?;
        }

        let at = prefix(&owner, "photo");
        // k = 1: Alice, Bob and Carol.
        let three: Vec<&Holder> = hs[..3].iter().collect();
        let v = alice
            .put(with_value(
                write(&owner, "photo", &pv, &[], 0, ""),
                payload("one"),
            ))
            .await?;
        let newer = alice
            .put(with_value(
                write(&owner, "photo", &pv, std::slice::from_ref(&v), 0, ""),
                payload("two"),
            ))
            .await?;
        for h in &three {
            take(w, &*h.0, &newer).await?;
        }
        let lowest = three
            .iter()
            .map(|h| h.1.device())
            .min_by_key(|d| rank(d, &at, &payload("one")))
            .expect("three holders");
        for order in permutations(3) {
            all_hold(w, &three, &v).await?;
            let kept = forget_all(&three, &order, &v).await?;
            ensure!(
                kept == vec![lowest.clone()],
                "forgetting in order {order:?} left {v} with {kept:?}, not the lowest-ranked \
                 {lowest}"
            );
        }

        // k = 2: Mallory, ranked lowest of the four, discards.
        let pv2 = changed(
            &**alice,
            &pv,
            vec![Edit::Keep {
                k: 2,
                validity_s: 600,
                disposable: false,
            }],
        )
        .await?;
        let devices: Vec<Name> = hs.iter().map(|h| h.1.device()).collect();
        let seed = (0..10_000)
            .map(|i| format!("seed {i}"))
            .find(|s| {
                let r: Vec<[u8; 32]> = devices.iter().map(|d| rank(d, &at, &payload(s))).collect();
                r[3] < r[1] && r[3] < r[2] && r[1].min(r[2]) < r[0]
            })
            .ok_or_else(|| Failure::new("no payload ranks Mallory lowest and Alice above"))?;
        let v2 = alice
            .put(with_value(
                write(&owner, "photo", &pv2, std::slice::from_ref(&newer), 0, ""),
                payload(&seed),
            ))
            .await?;
        let top = alice
            .put(with_value(
                write(&owner, "photo", &pv2, std::slice::from_ref(&v2), 0, ""),
                payload("three"),
            ))
            .await?;
        let four: Vec<&Holder> = hs.iter().collect();
        for h in &four {
            take(w, &*h.0, &pv2).await?;
            take(w, &*h.0, &top).await?;
        }
        all_hold(w, &four, &v2).await?;
        hs[3].1.discard(&v2)?;
        let honest: Vec<&Holder> = hs[..3].iter().collect();
        let kept = forget_all(&honest, &[0, 1, 2], &v2).await?;
        let second =
            if rank(&devices[1], &at, &payload(&seed)) < rank(&devices[2], &at, &payload(&seed)) {
                devices[1].clone()
            } else {
                devices[2].clone()
            };
        ensure!(
            kept == vec![second.clone()],
            "with k = 2 and Mallory discarding, {v2} is kept by {kept:?}, not {second}"
        );

        // A revert: the head carries V's payload again.
        let revert = alice
            .put(with_value(
                write(&owner, "photo", &pv2, std::slice::from_ref(&top), 0, ""),
                payload("one"),
            ))
            .await?;
        fetched(w, &*hs[1].0, &revert).await?;
        let refused = hs[0].1.forget(&v).await;
        ensure!(
            matches!(&refused, Err(f) if f.kind_is("NotForgettable")),
            "Alice forgetting {v}, whose payload the head {revert} carries: {refused:?}"
        );
        ensure!(
            hs[0].1.holds_value(&revert).await,
            "Alice no longer holds the head's value"
        );
        Ok(())
    })
}
