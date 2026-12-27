//! Notices, nt13 — a removed writer's part of the history.
//!
//! Alice removes Mallory, a self-certifying person, and keeps what she had written. Mallory's
//! phone still signs a notice: nobody asks for it or for what it lists. Then all her devices are
//! off. Dave, who holds nothing of hers, joins and gets what she wrote before the cut: Alice's
//! root device named it again, and gives Mallory's certificate and trust context from what it
//! holds. Then Mallory's certificate ends, and Erin, who joins after that, gets the same.
//!
//! The guard: the history outlives whoever wrote it.
//!
//! Devices: alice's laptop (the root device), carol's phone, mallory's phone, dave's and erin's
//! phones.

use std::time::Duration;

use ndn_heap::Name;
use ndn_packet::NameComponent;

use super::nt_kit::{Hand, LONG, absent, asked, flush, keyword, member};
use super::po_kit::{changed, person};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::provider::Certs;
use crate::world::{Dev, Plan, World, self_certifying_person};

pub(super) const CASE: Case = Case {
    id: "nt13",
    title: "What a removed writer left",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2", "M4"],
    guards: "A removed writer's later notices are not asked for, and newcomers get what the cut \
             kept from members, also after the writer's certificate ended.",
    budget: Duration::from_secs(1_800),
    plan,
    run,
};

const MALLORY: Dev = Dev(2);
const DAVE: Dev = Dev(3);
const ERIN: Dev = Dev(4);
const MALLORY_KEY: [u8; 32] = [0x3a; 32];

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("carol", "phone");
    p.self_certifying_member(MALLORY_KEY, "phone");
    p.member("dave", "phone");
    p.member("erin", "phone");
    p.unheld(DAVE, MALLORY);
    p.unheld(ERIN, MALLORY);
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, carol, mallory) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, MALLORY).await?,
        );
        let hers = self_certifying_person(&MALLORY_KEY);
        let pv = alice
            .p
            .create("doc", &[person("carol"), hers.clone()])
            .await?;
        for m in [&alice, &carol, &mallory] {
            m.follows(w, &pv).await?;
        }
        let one = mallory.writes(&pv, "a", &[], "one").await?;
        let two = mallory
            .writes(&pv, "a", std::slice::from_ref(&one), "two")
            .await?;
        let kept = [one, two];
        for m in [&alice, &carol] {
            m.gets(w, &kept).await?;
        }
        carol.writes(&pv, "c", &[], "carol").await?;
        let gone = changed(
            &*alice.p,
            &pv,
            vec![Edit::Remove {
                person: hers.clone(),
                keep: vec![kept[1].clone()],
            }],
        )
        .await?;
        for m in [&carol, &mallory] {
            m.gets(w, std::slice::from_ref(&gone)).await?;
        }

        // Her phone goes on: by hand, as her own program sees that it may not.
        let device = mallory.n.device();
        let last = alice.n.log(&pv, &device)?.last().cloned();
        let tap = w.net().tap(&hers).await;
        let mut hand = Hand::new(w, MALLORY, &pv, last).await?;
        hand.notice(vec![absent(&hers, b"obj", 7)], |c| c).await?;
        for _ in 0..10 {
            hand.tell().await?;
            w.sleep(Duration::from_secs(6)).await;
        }
        let ntc = keyword(b"ntc");
        for (n, _) in tap.interests().iter().filter_map(asked) {
            let seq = n
                .components()
                .last()
                .and_then(NameComponent::as_sequence_num);
            ensure!(
                !(n.components().contains(&ntc) && seq == Some(hand.seq)),
                "somebody asked for {n}, a removed writer's"
            );
        }
        drop(hand);
        w.until("the root names what she left", LONG, || async {
            let log = alice.n.log(&pv, &alice.n.device())?;
            Ok(kept.iter().all(|v| {
                log.iter()
                    .filter_map(|(_, wire)| ndn_notice::Notice::decode(wire).ok())
                    .any(|n| n.names.iter().any(|x| x.has_prefix(v)))
            }))
        })
        .await?;

        w.net().offline(MALLORY);
        flush(w).await;
        let dave = member(w, DAVE).await?;
        dave.follows(w, &pv).await?;
        dave.gets(w, &kept).await?;

        w.expire(MALLORY, Certs::All).await?;
        for m in [&alice, &carol, &dave] {
            m.n.hold_certificates_of(&mallory.p.key())?;
            m.p.refresh().await?;
            m.gets(w, &kept).await?;
        }
        flush(w).await;
        let tap = w.net().tap(&Name::root()).await;
        let erin = member(w, ERIN).await?;
        erin.follows(w, &pv).await?;
        erin.gets(w, &kept).await?;
        // Every node refuses them by their own names now: members' held copies brought them.
        let seen = tap.interests();
        for v in &kept {
            ensure!(
                (seen.iter().filter_map(asked)).any(|(n, of)| n == *v && of.is_some()),
                "nobody was asked for a held copy of {v}"
            );
        }
        let m = erin.p.members(&pv).await?;
        ensure!(m.removed.contains(&hers), "to Erin the members are {m:?}");
        Ok(())
    })
}
