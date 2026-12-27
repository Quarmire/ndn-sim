//! Notices, nt16 — a writer names this host's management.
//!
//! Bob is a writer. Everywhere one of his packets can carry a Name he puts one under
//! `/localhost/nfd`, where a forwarder takes commands: as a device in a vector, in a notice, and
//! as the policy a version of his is under. A program on every device answers there, and nothing
//! ever arrives. Bob's genuine write does.
//!
//! The guard: no Name from the network is asked for on this host.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ndn_heap::Name;

use super::nt_kit::{Hand, absent, keyword, member, policy_of, shout};
use super::ob_kit::{digest, signed_object, version_name};
use super::po_kit::person;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt16",
    title: "No Name from the network reaches management",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "A writer that names /localhost/nfd wherever a Name fits sends nobody's forwarder a \
             command.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, BOB).await?,
            member(w, Dev(2)).await?,
        );
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let first = bob.writes(&pv, "a", &[], "one").await?;
        carol.gets(w, &[first]).await?;

        let nfd: Name = "/localhost/nfd"
            .parse()
            .map_err(|e| Failure::new(format!("{e:?}")))?;
        let commands: Arc<Mutex<Vec<bytes::Bytes>>> = Arc::default();
        for d in 0..3 {
            let conn = w.net().app_face(Dev(d));
            conn.register_prefix(&nfd)
                .await
                .map_err(|e| Failure::new(format!("{nfd}: {e}")))?;
            let into = Arc::clone(&commands);
            tokio::spawn(async move {
                while let Some(wire) = conn.recv().await {
                    into.lock().expect("the commands' lock").push(wire);
                }
            });
        }

        let p = policy_of(&pv)?;
        let last = carol.n.log(&pv, &bob.n.device())?.last().cloned();
        let mut hand = Hand::new(w, BOB, &pv, last).await?;
        let register = nfd.clone().append("rib").append("register");
        // A version of his own under a policy that is the forwarder's.
        let there = absent(&nfd, b"pol", 1);
        let there = Name::from_components(there.components()[..there.len() - 1].iter().cloned());
        let content = signed_object(
            bob.p.key_digest(),
            ndn_object::KIND_DATA_MIN,
            &[],
            Some(&there),
            0,
            90,
            None,
            b"x",
        );
        let prefix = person("bob")
            .append_component(keyword(b"obj"))
            .append([9u8; 16])
            .append("odd");
        let name = version_name(&prefix, &content);
        let odd = bob
            .p
            .copied_key_signs(ndn_packet::encode::DataBuilder::new(name.clone(), &content))
            .await?;
        bob.p.admit(odd.clone()).await.ok();
        hand.serve(&name, &odd);
        hand.notice(vec![name.append_implicit_digest(digest(&odd))], |c| c)
            .await?;
        hand.tell().await?;
        w.sleep(Duration::from_secs(30)).await;
        hand.notice(
            vec![absent(&nfd, b"obj", 1), absent(&register, b"pol", 2)],
            |c| c,
        )
        .await?;
        for _ in 0..5 {
            shout(
                &hand.conn,
                &p,
                &[
                    (bob.n.device(), hand.seq),
                    (register.clone(), 9),
                    (nfd.clone(), 1),
                ],
            )
            .await?;
            for m in [&alice, &carol] {
                m.n.want(&pv, &[register.clone(), there.clone()])?;
            }
            w.sleep(Duration::from_secs(20)).await;
        }
        drop(hand);
        let genuine = bob.writes(&pv, "a", &[], "two").await?;
        carol.gets(w, &[genuine]).await?;
        let n = commands.lock().expect("the commands' lock").len();
        ensure!(n == 0, "management received {n} packets");
        Ok(())
    })
}
