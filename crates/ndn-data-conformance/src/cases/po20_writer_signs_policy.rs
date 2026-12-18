//! Policy, po20 — a writer signs a policy version of the owner's policy (new, D3.6).
//!
//! Bob is a writer of Alice's note. His key signs a `pol` version at a Name under Alice's
//! policy, continuing her version: it lists Bob and his friend Dave as writers, and removes and
//! at once re-admits Bob — an attempt to add a friend and to clear his own record. Alice,
//! Carol and Dave are each delivered it.
//!
//! The guard: only the policy's owner signs its versions (D3.6): every device refuses it at
//! admission, `FixRequest` 43, and Alice's version stays the policy's one head.
//!
//! Devices: alice's laptop (the owner), bob's phone, carol's phone, dave's phone.

use std::time::Duration;

use bytes::{BufMut, BytesMut};
use ndn_heap::Name;

use super::ob_kit::{object_prefix, signed_object, tlv};
use super::po_kit::{person, signed_by, take};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "po20",
    title: "A writer's policy version is refused",
    slice: 9,
    needs: &[Feature::Policy],
    model: &["M4"],
    guards: "A pol version under the owner's policy signed by a writer — adding a friend and \
             re-admitting himself — is refused FixRequest 43 at admission on every device.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const DAVE: Dev = Dev(3);

/// `POLICY` and its fields (SHAPES-DATA-CORE §13.3's wire table), read here by hand.
const POLICY: u64 = 0x08B1;
const P_SCOPE: u64 = 0x08B3;
const P_WRITER: u64 = 0x08B5;
const P_REMOVE: u64 = 0x08B9;
const P_READMIT: u64 = 0x08BB;
/// The `pol` kind.
const KIND_POL: u64 = 1;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dave", "phone");
    p
}

/// Bob's `POLICY`: every oid in scope, Bob and Dave writers, Bob removed and re-admitted.
fn bobs_policy() -> bytes::Bytes {
    let entry = |p: &Name, tail: &[u8]| {
        let mut v = BytesMut::new();
        v.put_slice(&p.encode_to_tlv());
        v.put_slice(tail);
        v.freeze()
    };
    let rid = [7u8; 16];
    let mut body = BytesMut::new();
    body.put_slice(&tlv(P_SCOPE, &[]));
    for w in ["bob", "dave"] {
        body.put_slice(&tlv(P_WRITER, &entry(&person(w), &[2])));
    }
    body.put_slice(&tlv(P_REMOVE, &entry(&person("bob"), &rid)));
    body.put_slice(&tlv(P_READMIT, &entry(&person("bob"), &rid)));
    tlv(POLICY, &body)
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.policy(ALICE).await?;
        let bob = w.policy(BOB).await?;
        let carol = w.policy(CAROL).await?;
        let dave = w.policy(DAVE).await?;

        let pv = alice.create("note", &[person("bob")]).await?;
        for p in [&bob, &carol, &dave] {
            take(w, &**p, &pv).await?;
        }
        let content = signed_object(
            bob.key_digest(),
            KIND_POL,
            std::slice::from_ref(&pv),
            None,
            0,
            1,
            None,
            &bobs_policy(),
        );
        let (forged, wire) = signed_by(&*bob, &object_prefix(&pv), &content).await?;

        for p in [&alice, &carol, &dave] {
            match p.admit(wire.clone()).await {
                Err(e) if e.next_is("FixRequest") && e.kind_is("NotOwner") => {}
                other => {
                    return Err(crate::case::Failure::new(format!(
                        "{} admitting Bob's policy version {forged}: {other:?}",
                        p.key()
                    )));
                }
            }
            let heads = p.policy_heads(&pv).await?;
            ensure!(
                heads == vec![pv.clone()],
                "{}'s policy heads are {heads:?}",
                p.key()
            );
        }
        Ok(())
    })
}
