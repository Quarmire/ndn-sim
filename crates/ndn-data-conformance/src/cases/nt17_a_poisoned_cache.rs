//! Notices, nt17 — the relay's cache is full of forgeries.
//!
//! Before Bob's next notice and Alice's next policy version are announced, the relay between all
//! devices already holds something at both names: Mallory's key signed it as theirs, the policy
//! version's true content as if by a device of Alice's that nobody knows. Carol ends with the
//! genuine ones all the same.
//!
//! The guard: a cache can cost an ask, not a packet. That a copy which must wait ends no round
//! isn't shown here: Carol's own forwarder drops what no certificate it has vouches for, so such a
//! copy reaches no app (ndn-notice's nf6 shows it without a forwarder).
//!
//! Devices: alice's laptop (the owner), bob's, carol's and mallory's phones.

use std::time::Duration;

use ndn_notice::{Notice, wire::gid_of};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, SignatureType};
use ndn_security::Signer as _;

use super::nt_kit::{absent, member, policy_of};
use super::po_kit::{changed, person};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt17",
    title: "Forgeries in the relay's cache",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "Forgeries cached at the next notice's and a policy version's names delay the \
             genuine ones and no more.",
    budget: Duration::from_secs(1_800),
    plan,
    run,
};

const ALICE: Dev = Dev(0);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, ALICE).await?,
            member(w, Dev(1)).await?,
            member(w, Dev(2)).await?,
        );
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let mut all = vec![bob.writes(&pv, "a", &[], "one").await?];
        for m in [&alice, &carol] {
            m.gets(w, &all).await?;
        }
        let mallory = w.policy(Dev(3)).await?;
        let p = policy_of(&pv)?;
        let last = bob.numbers(&pv, &bob.n.device())?.len() as u64;
        for seq in last + 1..last + 4 {
            let n = Notice {
                device: bob.n.device(),
                gid: gid_of(&p),
                seq,
                prev: Some([7; 32]),
                names: vec![absent(&person("bob"), b"obj", 1)],
            };
            let forged = DataBuilder::new(n.name(), &n.content());
            let forged = mallory.copied_key_signs(forged).await?;
            w.net().poison(&n.name(), forged).await;
        }
        w.net().offline(ALICE);
        let next = changed(&*alice.p, &pv, vec![Edit::Add(person("dave"))]).await?;
        let wire = (alice.p.wire(&next)?).ok_or_else(|| Failure::new("Alice lost her change"))?;
        let content = (Data::decode(wire).ok())
            .and_then(|d| d.content().cloned())
            .ok_or_else(|| Failure::new("her change has no content"))?;
        let nobody = person("alice")
            .append("admin")
            .append("nobody")
            .append("KEY")
            .append("1");
        let key = ndn_security::Ed25519Signer::from_seed(&[0x5a; 32], nobody.clone());
        let forged = DataBuilder::new(next.clone(), &content).sign_sync(
            SignatureType::SignatureEd25519,
            Some(&nobody),
            |region| key.sign_sync(region).expect("Ed25519 signs"),
        );
        w.net().poison(&next, forged).await;
        w.net().online(ALICE);

        for i in 0..3 {
            all.push(bob.writes(&pv, &format!("b{i}"), &[], "genuine").await?);
            bob.n.announced(&pv).await?;
        }
        all.push(next.clone());
        carol.gets(w, &all).await?;
        let m = carol.p.members(&pv).await?;
        ensure!(
            m.writers.contains(&person("dave")),
            "to Carol the members are {m:?}"
        );
        Ok(())
    })
}
