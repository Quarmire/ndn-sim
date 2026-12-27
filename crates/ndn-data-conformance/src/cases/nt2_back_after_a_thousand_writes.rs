//! Notices, nt2 — a tablet comes back after a thousand writes.
//!
//! Bob's tablet holds twenty notes, then is away while his phone writes a thousand versions of
//! ten others. Back, it gets exactly those by the group alone: it asks for nothing it held, the
//! objects told as changed are the ten, and it is done in far fewer round trips than there are
//! writes, since what a notice lists is asked for side by side.
//!
//! The guard: coming back costs what was missed.
//!
//! Devices: alice's laptop (the owner), bob's phone and tablet.

use std::collections::BTreeSet;
use std::time::Duration;

use ndn_heap::Name;

use super::nt_kit::{LONG, member, names, oid_of};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt2",
    title: "Back after a thousand writes",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A device that was away fetches only what it missed, side by side, and tells exactly \
             the objects that changed.",
    budget: Duration::from_secs(1_800),
    plan,
    run,
};

const TABLET: Dev = Dev(2);
const WRITES: usize = 1_000;
const NOTES: usize = 10;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("bob", "tablet");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, phone, tablet) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, TABLET).await?,
        );
        let pv = alice.p.create("notes", &[person("bob")]).await?;
        for m in [&alice, &phone, &tablet] {
            m.follows(w, &pv).await?;
        }
        let mut old = Vec::new();
        for i in 0..20 {
            old.push(phone.writes(&pv, &format!("old{i}"), &[], "kept").await?);
        }
        tablet.gets(w, &old).await?;
        w.until("the tablet owes nothing", LONG, || async {
            Ok(tablet.n.standing(&pv)?.owed == 0)
        })
        .await?;
        tablet.n.take_changed();

        w.net().offline(TABLET);
        let mut last: Vec<Vec<Name>> = vec![Vec::new(); NOTES];
        let mut new = Vec::new();
        for i in 0..WRITES {
            let of = i % NOTES;
            let id = format!("new{of}");
            let v = phone.writes(&pv, &id, &last[of], &format!("{i}")).await?;
            last[of] = vec![v.clone()];
            new.push(v);
        }
        phone.n.announced(&pv).await?;
        // The others have them too, and are quiet.
        alice.gets(w, &new[WRITES - 1..]).await?;
        w.sleep(Duration::from_secs(120)).await;

        let tap = w.net().tap(&person("bob")).await;
        w.net().online(TABLET);
        let took = tablet.gets_within(w, &new, LONG).await?;
        w.converged(took);
        let asks = names(&tap.interests());
        for v in &old {
            ensure!(!asks.contains(v), "{v} was held and asked for again");
        }
        let changed: BTreeSet<Name> = tablet
            .n
            .take_changed()
            .ok_or_else(|| crate::Failure::new("everything may have changed"))?
            .into_iter()
            .collect();
        let expected = (last.iter())
            .map(|v| oid_of(&v[0]))
            .collect::<Result<BTreeSet<Name>, _>>()?;
        ensure!(
            changed == expected,
            "told as changed: {changed:?}, written: {expected:?}"
        );
        w.measure("time to catch up", took.as_millis() as u64, "ms");
        if w.net().faults().is_none() {
            // A round trip over two LAN links takes over 1 ms; up to a period passes unheard.
            let most = super::nt_kit::PERIOD * 9 + Duration::from_millis(WRITES as u64 / 4);
            ensure!(took < most, "it took {took:?}, over {most:?}");
        }
        Ok(())
    })
}
