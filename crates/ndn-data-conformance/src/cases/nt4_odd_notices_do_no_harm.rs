//! Notices, nt4 — notices nobody can read.
//!
//! A program with the key of Bob's phone signs, as its next numbers, a notice with an unknown
//! critical field and a truncated one, and Dave, whose trust context Carol doesn't hold and who
//! is no writer, signs one too. Carol takes none of them and asks for no context of a stranger.
//! Bob's phone goes on, under those same numbers, and Carol gets what it writes.
//!
//! The guard: what can't be read stops nothing.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones, dave's phone.

use std::time::Duration;

use super::nt_kit::{Hand, absent, asked, keyword, member};
use super::ob_kit::tlv;
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World, self_certifying_person};

pub(super) const CASE: Case = Case {
    id: "nt4",
    title: "Notices nobody can read do no harm",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A notice with an unknown critical field, a truncated one and a stranger's are not \
             taken, and later notices still work.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const CAROL: Dev = Dev(2);
const DAVE: Dev = Dev(3);
const DAVE_KEY: [u8; 32] = [0xd4; 32];

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.self_certifying_member(DAVE_KEY, "phone");
    p.unheld(CAROL, DAVE);
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, CAROL).await?,
        );
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let first = bob.writes(&pv, "a", &[], "one").await?;
        carol.gets(w, &[first]).await?;
        let of = bob.n.device();
        let log = carol.n.log(&pv, &of)?;
        let held = log.len();

        let tap = w.net().tap(&self_certifying_person(&DAVE_KEY)).await;
        let mut hand = Hand::new(w, Dev(1), &pv, log.last().cloned()).await?;
        let list = |i| vec![absent(&person("bob"), b"obj", i)];
        // Inside NOTICE, after what is known: an odd number nobody defined.
        hand.notice(list(1), |c| {
            let inner = &c[header_len(&c)..];
            tlv(0x087D, &[inner, &tlv(0x0881, b"new")].concat())
        })
        .await?;
        hand.notice(list(2), |c| c.slice(..c.len() - 9)).await?;
        let mut dave = Hand::new(w, DAVE, &pv, None).await?;
        dave.notice(list(3), |c| c).await?;
        for _ in 0..10 {
            hand.tell().await?;
            dave.tell().await?;
            w.sleep(Duration::from_secs(6)).await;
        }
        ensure!(
            carol.n.log(&pv, &of)?.len() == held,
            "Carol took a notice she cannot read"
        );
        ensure!(
            carol.n.log(&pv, &w.net().spec(DAVE).name())?.is_empty(),
            "Carol took a stranger's notice"
        );
        let context = keyword(b"trust-context");
        let wanted = (tap.interests().iter().filter_map(asked))
            .filter(|(n, _)| n.components().contains(&context))
            .count();
        ensure!(wanted == 0, "{wanted} asks for a stranger's trust context");
        drop(hand);

        let mut all = Vec::new();
        for i in 0..5 {
            all.push(bob.writes(&pv, &format!("b{i}"), &[], "more").await?);
            bob.n.announced(&pv).await?;
        }
        carol.gets(w, &all).await
    })
}

/// The length of the outer TLV's type and length.
fn header_len(content: &bytes::Bytes) -> usize {
    // A type of three octets, then a length of one, or of three from 253 on.
    if content[3] < 253 { 4 } else { 6 }
}
