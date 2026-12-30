//! Notices, nt12 — the list changed while Bob was away, and its owner is gone.
//!
//! Alice changes the readers' list of a sealed collection and seals a value under it, then goes
//! offline. Bob comes back: his key packet comes from Carol, who has written there, and he opens
//! the value. What Carol's phone is asked for is every key packet of the list, so nobody who
//! watches learns which one is Bob's.
//!
//! The guard: a reader needs the owner only once, and says nothing by asking.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::collections::BTreeSet;
use std::time::Duration;

use ndn_heap::Name;

use super::ac_kit::{own_packet, packets};
use super::nt_kit::{LONG, asked, flush, keyword, member, seals};
use super::po_kit::person;
use crate::access::{OpenRead, Reading};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt12",
    title: "A key packet from another member",
    slice: 9,
    needs: &[Feature::Notices, Feature::Access],
    model: &["M2", "M3"],
    guards: "A reader gets its key packet from another member while the owner is away, and asks \
             for every packet of the list alike.",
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
        let (alice, bob, carol) = (
            member(w, ALICE).await?,
            member(w, BOB).await?,
            member(w, CAROL).await?,
        );
        let (alice_a, bob_a, carol_a) = (
            w.access(ALICE).await?,
            w.access(BOB).await?,
            w.access(CAROL).await?,
        );
        let readers = [
            (person("bob"), Reading::Now),
            (person("carol"), Reading::Now),
        ];
        let pv = alice
            .p
            .create_shared("doc", &[person("bob"), person("carol")])
            .await?;
        alice.n.join(&pv).await?;
        let first = alice_a.create_list(&pv, &readers).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
            m.gets(w, std::slice::from_ref(&first.policy)).await?;
        }
        let hers = seals(w, &carol, &*carol_a, &first.policy, "carol").await?;
        for m in [&alice, &bob] {
            m.gets(w, std::slice::from_ref(&hers)).await?;
        }

        w.net().offline(BOB);
        alice.p.refresh().await?;
        let second = alice_a.change_list(&pv, &readers).await?;
        let value = seals(w, &alice, &*alice_a, &second.policy, "for both").await?;
        alice.n.announced(&pv).await?;
        carol
            .gets(w, &[second.policy.clone(), value.clone()])
            .await?;
        let all: BTreeSet<Name> = packets(&*alice_a, &second.version)?.into_iter().collect();
        w.until("Carol holds every key packet", LONG, || async {
            Ok(packets(&*carol_a, &second.version)?.len() == all.len())
        })
        .await?;
        w.net().offline(ALICE);
        // What is still on its way fills no cache afterwards.
        w.sleep(Duration::from_secs(10)).await;
        flush(w).await;

        let tap = w.net().tap(&carol.n.device()).await;
        w.net().online(BOB);
        bob.gets(w, std::slice::from_ref(&value)).await?;
        w.until("Bob opens it", LONG, || async {
            match bob_a.open(&value).await {
                Ok(OpenRead::Value(b)) => Ok(b.as_ref() == b"for both"),
                _ => Ok(false),
            }
        })
        .await?;
        let mine = own_packet(&*bob_a, &second.version).await?;
        w.until("Bob holds every key packet", LONG, || async {
            Ok(packets(&*bob_a, &second.version)?.len() == all.len())
        })
        .await?;
        let key = keyword(b"key");
        let of_carol: BTreeSet<Name> = (tap.interests().iter().filter_map(asked))
            .filter(|(n, of)| of.is_some() && n.components().contains(&key))
            .map(|(n, _)| n)
            .collect();
        ensure!(
            of_carol.contains(&mine) && of_carol.is_superset(&all),
            "of Carol he asked {of_carol:?}, of the list's packets {all:?}"
        );
        Ok(())
    })
}
