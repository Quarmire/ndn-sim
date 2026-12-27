//! Notices, nt15 and ndf_10 — an app that shows what changed.
//!
//! What Carol's app reads is `take_changed`: her own write, Bob's, one Bob made while he was
//! offline, one of Dave's that counts only once Alice's change of the policy is there, and the
//! withdrawal of Bob's late one when Alice removes him and keeps his first alone. Each is told
//! once, and nothing beside it; the heads read then show the written one, or no longer the
//! withdrawn.
//!
//! The guard: an app that reads the heads of what is told shows what is true, and does no work
//! for nothing.
//!
//! Devices: alice's laptop (the owner), bob's, carol's and dave's phones.

use std::time::Duration;

use ndn_heap::Name;

use super::nt_kit::{LONG, Member, member, oid_of};
use super::po_kit::{changed, person};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt15",
    title: "Told once of each change",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2", "M4"],
    guards: "Own writes, another member's, a late one, one made valid by a late policy and a \
             withdrawal are each told once.",
    budget: Duration::from_secs(3_600),
    plan,
    run,
};

pub(super) const NDF_10: Case = Case {
    id: "ndf_10",
    title: "What a get reads from",
    ..CASE
};

const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dave", "phone");
    p
}

/// `m` is told of exactly `expected` (of the collection's objects, `policy` aside), each once,
/// and once it is, each is a head of its object, or, `gone`, no longer.
async fn told(
    w: &World,
    m: &Member,
    pv: &Name,
    expected: &[&Name],
    gone: bool,
) -> Result<(), Failure> {
    let policy = &oid_of(pv)?;
    let mut all: Vec<Name> = Vec::new();
    let mut take = || -> Result<Vec<Name>, Failure> {
        let new =
            (m.n.take_changed()).ok_or_else(|| Failure::new("everything may have changed"))?;
        all.extend(new.into_iter().filter(|o| o != policy));
        Ok(all.clone())
    };
    let mut want = expected
        .iter()
        .map(|v| oid_of(v))
        .collect::<Result<Vec<_>, _>>()?;
    want.sort();
    let start = tokio::time::Instant::now();
    while want.iter().any(|x| !take().is_ok_and(|a| a.contains(x))) {
        ensure!(start.elapsed() < LONG, "not told of all of {want:?}");
        w.sleep(Duration::from_millis(100)).await;
    }
    for v in expected {
        let heads = m.p.heads(pv, v).await?.all;
        ensure!(
            heads.contains(v) != gone,
            "told of {v}, and the heads read are {heads:?}"
        );
    }
    // Nothing beside, nor once more.
    w.sleep(Duration::from_secs(90)).await;
    let mut got = take()?;
    got.sort();
    ensure!(got == want, "told of {got:?}, not {want:?}");
    Ok(())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol, dave) = (
            member(w, Dev(0)).await?,
            member(w, BOB).await?,
            member(w, Dev(2)).await?,
            member(w, Dev(3)).await?,
        );
        let pv = alice
            .p
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        for m in [&alice, &bob, &carol, &dave] {
            m.follows(w, &pv).await?;
        }
        carol.n.take_changed();

        let own = carol.writes(&pv, "own", &[], "mine").await?;
        told(w, &carol, &pv, &[&own], false).await?;
        let his = bob.writes(&pv, "his", &[], "bob's").await?;
        told(w, &carol, &pv, &[&his], false).await?;
        w.net().offline(BOB);
        let late = bob.writes(&pv, "late", &[], "offline").await?;
        w.sleep(Duration::from_secs(60)).await;
        told(w, &carol, &pv, &[], false).await?;
        w.net().online(BOB);
        told(w, &carol, &pv, &[&late], false).await?;

        // Dave may write from Alice's change on, which Carol gets after his version.
        let cut = w.net().cut_off(Dev(2), &person("alice")).await;
        let with = changed(&*alice.p, &pv, vec![Edit::Add(person("dave"))]).await?;
        dave.gets(w, std::slice::from_ref(&with)).await?;
        let daves = dave.writes(&with, "daves", &[], "dave's").await?;
        w.sleep(Duration::from_secs(30)).await;
        cut.restore();
        told(w, &carol, &pv, &[&daves], false).await?;

        alice.gets(w, &[his.clone(), late.clone()]).await?;
        changed(
            &*alice.p,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![his.clone()],
            }],
        )
        .await?;
        told(w, &carol, &pv, &[&late], true).await
    })
}
