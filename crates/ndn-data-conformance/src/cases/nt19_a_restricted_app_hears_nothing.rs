//! Notices, nt19 — an app that was given no names.
//!
//! On Carol's phone, which follows Alice's collection, another program has a face without rights
//! over the forwarder (R56). It may not register the collection's group, nor the prefix of all
//! of Alice's groups, and while the members write it is sent no Sync Interest.
//!
//! The guard: which collections a device follows, and when somebody writes in them, is told to
//! no other program on it.
//!
//! Devices: alice's laptop (the owner), carol's phone.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::nt_kit::{PERIOD, keyword, member, policy_of};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt19",
    title: "A restricted app hears nothing of a group",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A face without rights can't register a collection's group and is sent no Sync \
             Interest.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const CAROL: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, carol) = (member(w, Dev(0)).await?, member(w, CAROL).await?);
        let pv = alice.p.create("doc", &[person("carol")]).await?;
        alice.follows(w, &pv).await?;
        let (conn, face) = w.net().restricted_face(CAROL);
        let seen: Arc<Mutex<usize>> = Arc::default();
        let into = Arc::clone(&seen);
        tokio::spawn(async move {
            while conn.recv().await.is_some() {
                *into.lock().expect("the count's lock") += 1;
            }
        });
        carol.follows(w, &pv).await?;
        let all = person("alice").append_component(keyword(b"sync"));
        for name in [ndn_notice::group_of(&policy_of(&pv)?), all] {
            ensure!(
                !w.net().may_register(CAROL, face, &name),
                "a face without rights may register {name}"
            );
        }
        let tap = w.net().tap(&ndn_notice::group_of(&policy_of(&pv)?)).await;
        let v = alice.writes(&pv, "a", &[], "one").await?;
        let u = carol.writes(&pv, "c", &[], "two").await?;
        carol.gets(w, &[v]).await?;
        alice.gets(w, &[u]).await?;
        w.sleep(PERIOD * 4).await;
        ensure!(!tap.interests().is_empty(), "the group was silent");
        let n = *seen.lock().expect("the count's lock");
        ensure!(n == 0, "the restricted app was sent {n} packets");
        Ok(())
    })
}
