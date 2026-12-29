//! Access, ac13 (§2.3 a13, library half; a sim driver for the root-device flow) — Alice
//! revokes her tablet: RK1–RK7.
//!
//! Alice owns two documents with lists: the first lists Bob and Carol (Carol writes), the
//! second Bob. Her tablet, a device of hers, changed the first list (its key signed that list
//! version, its key packets and the policy change), and her root device sealed a value under
//! it. Her laptop takes everything and goes offline, where it changes the second list. Then
//! the tablet is lost and the root runs the re-key ([`rekey`]): RK1 mark, RK2 `E′` made and
//! certified before any new key packet, RK3 checkpoints, RK4 the tablet's key packets re-signed
//! as they were, RK5 one new list version per document wrapping Alice's packet to `E′`, RK6
//! `N+1` signed after the last checkpoint, RK7 spread and granted.
//!
//! The guard: every list Alice owns has a new version; the tablet opens none of what is sealed
//! under them; her laptop opens it once it holds `N+1` and its grant; Bob's phone and Bob's
//! tablet, which took no part before, read the value sealed under the tablet's list through
//! the re-signed packets; and the laptop's offline change, reaching the root after `N+1`, makes
//! that list stale until the root re-versions it (L7).
//!
//! Devices: alice's desktop (root device), tablet and laptop; bob's phone and tablet; carol's
//! phone. They are put together for the case: the real service makes a stale list anew by itself
//! as soon as it sees one, so on it nobody can be sure to find the root's list stale.

use std::time::Duration;

use super::ac_kit::{hand_over, listed, opens_nothing, reads, rekey, sealed};
use super::po_kit::{person, take};
use crate::access::Reading;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac13",
    title: "The owner re-keys on a device revocation (RK1–RK7)",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "After the root device's re-key every list has a new version wrapping the owner's \
             packet to E′; the revoked device opens nothing sealed under it, the owner's other \
             device opens it after its grant, members read history through re-signed packets, \
             and an offline device's list change from before N+1 is stale until re-versioned.",
    budget: Duration::from_secs(1800),
    plan,
    run,
};

const ROOT: Dev = Dev(0);
const TABLET: Dev = Dev(1);
const LAPTOP: Dev = Dev(2);
const BOB: Dev = Dev(3);
const BOB_TABLET: Dev = Dev(4);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "desktop");
    p.member("alice", "tablet");
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("bob", "tablet");
    p.member("carol", "phone");
    p
}

/// A failure of a step, saying which device took it.
fn at(who: &'static str) -> impl Fn(Failure) -> Failure {
    move |f| Failure {
        detail: format!("{who}: {}", f.detail),
        ..f
    }
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (root, root_a) = (w.policy(ROOT).await?, w.access(ROOT).await?);
        let (tablet, tablet_a) = (w.policy(TABLET).await?, w.access(TABLET).await?);
        let (laptop, laptop_a) = (w.policy(LAPTOP).await?, w.access(LAPTOP).await?);
        let owner = person("alice");
        let both = [
            (person("bob"), Reading::Now),
            (person("carol"), Reading::Now),
        ];
        let bob_only = [(person("bob"), Reading::Now)];

        let one = listed(&*root, &*root_a, "one", &[person("carol")], &both).await?;
        let two = listed(&*root, &*root_a, "two", &[], &bob_only).await?;
        for p in [&tablet, &laptop] {
            hand_over(w, &*root_a, &**p, &owner).await?;
            take(w, &**p, &one).await?;
            take(w, &**p, &two).await?;
            // Heads admitted up to now may be merged (A2's gate).
            p.refresh().await?;
        }
        // The tablet changes the first list; the root takes it and seals under it.
        let by_tablet = tablet_a
            .change_list(&one, &both)
            .await
            .map_err(at("the tablet"))?;
        hand_over(w, &*tablet_a, &*root, &owner).await?;
        take(w, &*root, &by_tablet.policy).await?;
        root.refresh().await?;
        let history = sealed(w, &*root_a, &*root, &by_tablet.policy, &[], "history").await?;

        // The laptop, offline, changes the second list before N+1 reaches it.
        w.net().offline(LAPTOP);
        let offline = laptop_a
            .change_list(&two, &bob_only)
            .await
            .map_err(at("the offline laptop"))?;

        let run = rekey(
            w,
            ROOT,
            TABLET,
            &[one.clone(), two.clone()],
            None,
            async || Ok(()),
        )
        .await?;
        ensure!(
            !run.checkpoints.is_empty(),
            "the root's run signed no checkpoint"
        );
        ensure!(
            !run.reissued.resigned.is_empty(),
            "RK4 re-signed none of the tablet's key packets"
        );
        ensure!(
            run.lists.len() == 2,
            "RK5 re-versioned {} lists of Alice's two",
            run.lists.len()
        );
        let mut fresh = Vec::new();
        for change in &run.lists {
            let v = sealed(w, &*root_a, &*root, &change.policy, &[], "after").await?;
            fresh.push(v);
        }
        opens_nothing(w, &*tablet_a, &*tablet, &*root_a, &fresh[0]).await?;

        w.net().online(LAPTOP);
        hand_over(w, &*root_a, &*laptop, &owner)
            .await
            .map_err(at("the laptop taking the root's lists"))?;
        laptop.refresh().await?;
        for v in &fresh {
            reads(w, &*laptop_a, &*laptop, v, "after")
                .await
                .map_err(at("the laptop reading"))?;
        }

        for d in [BOB, BOB_TABLET] {
            let (p, a) = (w.policy(d).await?, w.access(d).await?);
            hand_over(w, &*root_a, &*p, &owner)
                .await
                .map_err(at("bob's device taking the root's lists"))?;
            reads(w, &*a, &*p, &history, "history")
                .await
                .map_err(at("bob's device reading the history"))?;
        }

        // The laptop's change from before N+1 reaches the root: stale, then re-versioned.
        hand_over(w, &*laptop_a, &*root, &owner)
            .await
            .map_err(at("the root taking the laptop's lists"))?;
        take(w, &*root, &offline.policy).await?;
        root.refresh().await?;
        ensure!(
            root_a.stale(&two).await?,
            "the laptop's list wrapped to Alice's revoked key is not stale at the root"
        );
        root_a
            .change_list(&two, &bob_only)
            .await
            .map_err(at("the root re-versioning the stale list"))?;
        ensure!(
            !root_a.stale(&two).await?,
            "the root's re-versioned list is still stale"
        );
        ensure!(
            !root_a.held(&run.new_key).is_empty(),
            "the root holds no certificate of E′"
        );
        Ok(())
    })
}
