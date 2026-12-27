//! Notices, nt11 — Alice's laptop is restored from a backup, twice.
//!
//! First online: it gets back from the members its own notices and versions the backup lacks,
//! and numbers above them. Then, restored again, it is used offline past the old numbers: on the
//! branch it lost it had removed Bob. Once it is back, members have what it wrote on both
//! branches, Alice's phone names the lost branch again, and Dave, who joins only then, refuses
//! Bob too.
//!
//! The guard: a restore loses nothing others have, a removal least of all.
//!
//! Devices: alice's laptop (the root device) and phone, bob's phone, carol's and dave's phones.

use std::time::Duration;

use super::nt_kit::{LONG, flush, member};
use super::po_kit::{changed, person};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt11",
    title: "Restored from an old image",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A restored device gets its own notices back and numbers above them; what a restore \
             left on a lost branch, a removal included, is named again and reaches newcomers.",
    budget: Duration::from_secs(7_200),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("alice", "phone");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("dave", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut laptop = member(w, LAPTOP).await?;
        let (phone, bob, carol) = (
            member(w, Dev(1)).await?,
            member(w, Dev(2)).await?,
            member(w, Dev(3)).await?,
        );
        let pv = laptop
            .p
            .create("doc", &[person("bob"), person("carol")])
            .await?;
        for m in [&laptop, &phone, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        // Everybody who may be asked for a copy has announced here.
        let mut all = Vec::new();
        for m in [&phone, &bob, &carol] {
            all.push(m.writes(&pv, "hello", &[], "here").await?);
        }
        all.push(laptop.writes(&pv, "a", &[], "in the backup").await?);
        for m in [&laptop, &phone, &bob, &carol] {
            m.gets(w, &all).await?;
        }
        laptop.n.announced(&pv).await?;
        let old = w.policy_image(LAPTOP).await?;

        let mut later = Vec::new();
        for i in 0..3 {
            later.push(
                laptop
                    .writes(&pv, &format!("b{i}"), &[], "after it")
                    .await?,
            );
            laptop.n.announced(&pv).await?;
        }
        for m in [&phone, &carol] {
            m.gets(w, &later).await?;
        }
        let device = laptop.n.device();
        let before = laptop.numbers(&pv, &device)?;
        w.restart_policy(LAPTOP, Some(old)).await?;
        laptop = member(w, LAPTOP).await?;
        laptop.n.join(&pv).await?;
        laptop.gets(w, &later).await?;
        // A version that came before the notice naming it is named once more, above them.
        w.until("its own notices are back", LONG, || async {
            let now = laptop.numbers(&pv, &device)?;
            Ok(before.iter().all(|n| now.contains(n)))
        })
        .await?;
        let above = laptop.writes(&pv, "c", &[], "above them").await?;
        laptop.n.announced(&pv).await?;
        carol.gets(w, std::slice::from_ref(&above)).await?;
        ensure!(
            carol.n.forks() == 0,
            "restored online, the laptop numbered twice"
        );

        // The second time: the backup lacks the removal of Bob, and the laptop writes on alone.
        w.until("the laptop has all", LONG, || async {
            Ok(laptop.n.standing(&pv)?.owed == 0)
        })
        .await?;
        let old = w.policy_image(LAPTOP).await?;
        let without_bob = changed(
            &*laptop.p,
            &pv,
            vec![Edit::Remove {
                person: person("bob"),
                keep: vec![all[1].clone()],
            }],
        )
        .await?;
        laptop.n.announced(&pv).await?;
        for m in [&phone, &carol] {
            m.gets(w, std::slice::from_ref(&without_bob)).await?;
        }
        w.net().offline(LAPTOP);
        w.restart_policy(LAPTOP, Some(old)).await?;
        laptop = member(w, LAPTOP).await?;
        laptop.n.join(&pv).await?;
        let mut alone = Vec::new();
        for i in 0..4 {
            alone.push(laptop.writes(&pv, &format!("d{i}"), &[], "alone").await?);
            laptop.n.announced(&pv).await?;
        }
        w.net().online(LAPTOP);
        for m in [&phone, &carol] {
            m.gets(w, &alone).await?;
        }
        laptop.gets(w, std::slice::from_ref(&without_bob)).await?;
        w.until(
            "Carol is told that the laptop numbered twice",
            LONG,
            || async { Ok(carol.n.forks() > 0) },
        )
        .await?;
        w.until("the lost branch is named again", LONG, || async {
            let named = |log: Vec<(u64, bytes::Bytes)>| {
                log.iter()
                    .filter_map(|(_, wire)| ndn_notice::Notice::decode(wire).ok())
                    .any(|n| n.names.iter().any(|x| x.has_prefix(&without_bob)))
            };
            Ok(named(phone.n.log(&pv, &phone.n.device())?)
                || laptop
                    .n
                    .log(&pv, &device)?
                    .last()
                    .is_some_and(|last| named(vec![last.clone()])))
        })
        .await?;

        flush(w).await;
        let dave = member(w, Dev(4)).await?;
        dave.follows(w, &pv).await?;
        dave.gets(w, std::slice::from_ref(&without_bob)).await?;
        dave.gets(w, &alone).await?;
        let m = dave.p.members(&pv).await?;
        ensure!(
            m.removed.contains(&person("bob")) && !m.writers.contains(&person("bob")),
            "to Dave the members are {m:?}"
        );
        Ok(())
    })
}
