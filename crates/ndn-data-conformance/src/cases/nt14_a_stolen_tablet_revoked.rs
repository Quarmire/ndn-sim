//! Notices, nt14 — Alice's tablet is stolen.
//!
//! The tablet had made Mallory a writer and later removed her. Alice's laptop, the root device,
//! revokes it by the whole run (RK1–RK7). While the run goes on nothing of it is announced: Bob
//! sees no new list before the revocation is about to be published. Afterwards everybody goes
//! on, and Alice's new phone, set up when the tablet's certificate has ended too, sees the
//! collection's hold end and reads its history, what Mallory wrote before her removal included.
//!
//! The guard: a revocation run is seen whole or not at all, and costs no history.
//!
//! Devices: alice's laptop (the root device), tablet and phone, bob's and mallory's phones.

use std::time::Duration;

use super::ac_kit::{held, rekey, under};
use super::nt_kit::{LONG, flush, member, seals};
use super::po_kit::{changed, person};
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::provider::Certs;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt14",
    title: "A stolen tablet revoked while notices are held back",
    slice: 9,
    needs: &[Feature::Notices, Feature::Access],
    model: &["M2", "M3", "M4"],
    guards: "No member sees a new list before the run publishes, and a device set up later reads \
             the history the revoked device wrote.",
    budget: Duration::from_secs(1_800),
    plan,
    run,
};

const LAPTOP: Dev = Dev(0);
const TABLET: Dev = Dev(1);
const PHONE: Dev = Dev(2);
const BOB: Dev = Dev(3);
const MALLORY: Dev = Dev(4);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("alice", "tablet");
    p.member("alice", "phone");
    p.member("bob", "phone");
    p.member("mallory", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (laptop, tablet, bob, mallory) = (
            member(w, LAPTOP).await?,
            member(w, TABLET).await?,
            member(w, BOB).await?,
            member(w, MALLORY).await?,
        );
        let (laptop_a, bob_a) = (w.access(LAPTOP).await?, w.access(BOB).await?);
        let mallory_a = w.access(MALLORY).await?;
        w.access(TABLET).await?;
        let first = laptop.p.create_shared("doc", &[person("bob")]).await?;
        let both = [
            (person("bob"), Reading::Now),
            (person("mallory"), Reading::Now),
        ];
        let first = laptop_a.create_list(&first, &both).await?.policy;
        for m in [&laptop, &tablet, &bob, &mallory] {
            m.follows(w, &first).await?;
        }
        let with = changed(&*tablet.p, &first, vec![Edit::Add(person("mallory"))]).await?;
        mallory.gets(w, std::slice::from_ref(&with)).await?;
        let hers = seals(w, &mallory, &*mallory_a, &with, "mallory").await?;
        tablet.gets(w, std::slice::from_ref(&hers)).await?;
        let without = changed(
            &*tablet.p,
            &first,
            vec![Edit::Remove {
                person: person("mallory"),
                keep: vec![hers.clone()],
            }],
        )
        .await?;
        let past = [with, without, hers];
        for m in [&laptop, &bob] {
            m.gets(w, &past).await?;
        }
        laptop.p.refresh().await?;
        let list = laptop_a
            .change_list(&first, &[(person("bob"), Reading::Now)])
            .await?;
        bob.gets(w, std::slice::from_ref(&list.policy)).await?;
        let theirs = seals(w, &bob, &*bob_a, &list.policy, "bob").await?;
        laptop.gets(w, std::slice::from_ref(&theirs)).await?;
        w.until("the laptop owes nothing", LONG, || async {
            Ok(laptop.n.standing(&first)?.owed == 0)
        })
        .await?;

        let lists = under(&person("alice"), b"acl");
        let known = held(&*bob_a, &lists);
        let run = rekey(
            w,
            LAPTOP,
            TABLET,
            std::slice::from_ref(&first),
            Some(&*laptop.n),
            async || {
                w.sleep(Duration::from_secs(120)).await;
                let now = held(&*bob_a, &lists);
                ensure!(
                    now == known,
                    "during the run Bob saw the lists {now:?}, before it {known:?}"
                );
                Ok(())
            },
        )
        .await?;
        ensure!(
            run.lists.len() == 1,
            "the run made {:?} of the one list; heads {:?}, readers {:?}, checkpoints {:?}",
            run.lists,
            laptop.p.policy_heads(&first).await?,
            laptop_a.readers(&first).await,
            run.checkpoints
        );
        let new = &run.lists[0].policy;
        bob.gets(w, std::slice::from_ref(new)).await?;
        // Not at the cost of what Mallory wrote before her removal.
        bob.gets(w, std::slice::from_ref(&past[2])).await?;
        let after = seals(w, &bob, &*bob_a, new, "after").await?;
        laptop.gets(w, std::slice::from_ref(&after)).await?;

        w.net().offline(TABLET);
        w.expire(TABLET, Certs::All).await?;
        for m in [&laptop, &bob] {
            m.n.hold_certificates_of(&tablet.p.key())?;
        }
        flush(w).await;
        w.access(PHONE).await?;
        let phone = member(w, PHONE).await?;
        phone.n.join(&first).await?;
        phone
            .gets(w, &[new.clone(), theirs, after, past[2].clone()])
            .await?;
        let s = phone.n.standing(&first)?;
        ensure!(!s.on_hold, "the new phone is still on hold: {s:?}");
        let m = phone.p.members(&first).await?;
        ensure!(
            m.writers.contains(&person("bob"))
                && !m.writers.contains(&person("mallory"))
                && m.removed.contains(&person("mallory")),
            "to the new phone the members are {m:?}"
        );
        Ok(())
    })
}
