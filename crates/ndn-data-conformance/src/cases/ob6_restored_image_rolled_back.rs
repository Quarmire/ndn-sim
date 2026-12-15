//! Objects, ob6 — a device restored from an old image learns it signed beyond it.
//!
//! Alice's phone puts its policy and a version, closes cleanly, and its store is copied (a
//! backup). It goes on — killed once, then two more versions — and Bob's phone fetches the last.
//! Alice is then restored from the backup: she holds less of her stream than she signed. She
//! fetches her own latest version from Bob (a stage-2 case hands her the Name; stage 5's notices
//! do it in production): her objects raise `RolledBack` at its WSEQ, and her next put signs
//! above it. No two of her versions share a (stream, WSEQ).
//!
//! The guard: an authenticated version of her own above her reservation moves the reservation;
//! a restored device never signs a position it signed before learning of it.
//!
//! Devices: alice's phone, bob's phone.

use std::collections::BTreeSet;
use std::time::Duration;

use super::ob_kit::{draft, fetched, object_prefix, policy, stream_policy, value, wseq};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::ObjectAlert;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob6",
    title: "A restored image learns it was rolled back",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Restored from an old image, Alice fetches her later version from Bob, raises \
             RolledBack at its WSEQ and signs her next version above it; no two of her versions \
             share a (stream, WSEQ).",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let mut signed = Vec::new();

        let pol = policy(&*alice).await?;
        let v1 = alice.put(draft("diary", &pol, &[], value(1, 50))).await?;
        alice.close().await?;
        let backup = alice.image();
        alice.kill().await?;
        let v2 = alice
            .put(draft(
                "diary",
                &pol,
                std::slice::from_ref(&v1),
                value(2, 50),
            ))
            .await?;
        let v3 = alice
            .put(draft(
                "diary",
                &pol,
                std::slice::from_ref(&v2),
                value(3, 50),
            ))
            .await?;
        for v in [&pol, &v1, &v2, &v3] {
            signed.push(
                alice
                    .local(v)?
                    .ok_or_else(|| Failure::new(format!("Alice does not hold {v}")))?,
            );
        }
        fetched(w, &*bob, &v3).await?;
        bob.serve(&alice.writer()).await?;
        let v3_wire = signed[3].clone();
        let seen = wseq(&v3_wire)?;

        alice.restore(backup).await?;
        ensure!(
            alice.local(&v3)?.is_none(),
            "the restored image already holds the later version"
        );
        fetched(w, &*alice, &v3).await?;
        let alerts = alice.alerts();
        let rolled = alerts.iter().any(|a| {
            matches!(a, ObjectAlert::RolledBack { policy, lane, seen: s, .. }
                if *policy == object_prefix(&pol) && *lane == seen.0 && *s == seen.1)
        });
        ensure!(
            rolled,
            "Alice raised no RolledBack at WSEQ {seen:?} of {}: {alerts:?}",
            object_prefix(&pol)
        );

        let v4 = alice
            .put(draft(
                "diary",
                &pol,
                std::slice::from_ref(&v3),
                value(4, 50),
            ))
            .await?;
        let v4_wire = alice
            .local(&v4)?
            .ok_or_else(|| Failure::new("Alice does not hold her next version"))?;
        let next = wseq(&v4_wire)?;
        ensure!(
            next.0 == seen.0 && next.1 > seen.1,
            "after RolledBack at {seen:?} Alice signed at {next:?}"
        );
        signed.push(v4_wire);

        let mut positions = BTreeSet::new();
        for v in &signed {
            let stream = stream_policy(v)?.unwrap_or_else(|| object_prefix(&pol));
            let (lane, seq) = wseq(v)?;
            ensure!(
                positions.insert((stream.to_string(), lane, seq)),
                "two of Alice's versions share stream position ({stream}, {lane}, {seq})"
            );
        }
        Ok(())
    })
}
