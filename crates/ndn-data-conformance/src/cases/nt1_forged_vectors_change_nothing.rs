//! Notices, nt1 — a stranger floods the group.
//!
//! Mallory is no member. She sends Sync Interests that number Bob's phone at 2^40, invent fifty
//! devices of Bob's at a time and name her own device, and she serves notices of her own that
//! list a policy version nobody has. Nothing anybody decided changes: the same versions count,
//! the policy has the same head. Nobody asks for anything under her name, the invented devices
//! cost a bounded number of asks, and Bob's next write arrives.
//!
//! The guard: a vector is only a reason to look.
//!
//! Devices: alice's laptop (the owner), bob's and carol's phones, mallory's phone.

use std::time::Duration;

use ndn_heap::Name;

use super::nt_kit::{Hand, absent, asked, member, policy_of, shout};
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "nt1",
    title: "Forged vectors and a stranger's notices change nothing",
    slice: 9,
    needs: &[Feature::Notices],
    model: &["M2"],
    guards: "Verdicts and heads stay under a flood, nothing of a stranger is asked for, and the \
             next genuine write arrives.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.policies();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

/// How long the flood goes on, a vector a second.
const FLOOD: u32 = 120;

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            member(w, Dev(0)).await?,
            member(w, Dev(1)).await?,
            member(w, Dev(2)).await?,
        );
        let pv = alice.p.create("doc", &[person("bob")]).await?;
        for m in [&alice, &bob, &carol] {
            m.follows(w, &pv).await?;
        }
        let first = bob.writes(&pv, "a", &[], "one").await?;
        carol.gets(w, std::slice::from_ref(&first)).await?;
        let heads = carol.p.policy_heads(&pv).await?;

        let tap = w.net().tap(&Name::root()).await;
        let p = policy_of(&pv)?;
        let mut mallory = Hand::new(w, Dev(3), &pv, None).await?;
        mallory
            .notice(vec![absent(&person("alice"), b"pol", 1)], |c| c)
            .await?;
        let mut second = None;
        for i in 0..FLOOD {
            let mut entries = vec![(bob.n.device(), 1 << 40), (w.net().spec(Dev(3)).name(), 1)];
            for k in 0..50 {
                let x = person("bob").append("member").append(format!("x{i}-{k}"));
                entries.push((x, 3));
            }
            shout(&mallory.conn, &p, &entries).await?;
            if i == FLOOD / 2 {
                second = Some(
                    bob.writes(&pv, "a", std::slice::from_ref(&first), "two")
                        .await?,
                );
            }
            w.sleep(Duration::from_secs(1)).await;
        }
        let second = second.expect("written half way");
        alice.gets(w, std::slice::from_ref(&second)).await?;
        carol.gets(w, std::slice::from_ref(&second)).await?;

        ensure!(
            carol.counts(&first).await,
            "the first write stopped counting"
        );
        let now = carol.p.policy_heads(&pv).await?;
        ensure!(
            now == heads,
            "the policy's heads moved from {heads:?} to {now:?}"
        );
        let seen = tap.interests();
        let of = |under: &Name| {
            (seen.iter().filter_map(asked))
                .filter(|(n, _)| n.has_prefix(under))
                .count()
        };
        let hers = of(&person("mallory"));
        ensure!(hers == 0, "{hers} asks for something of Mallory's");
        let invented = (seen.iter().filter_map(asked))
            .filter(|(n, _)| n.to_string().contains("/x"))
            .count();
        // Three devices, each at most four looks of three asks, an ask waiting two seconds.
        let most = 3 * 4 * 3 * (FLOOD as usize + 60) / 2;
        ensure!(
            invented <= most,
            "{invented} asks for invented devices, over {most}"
        );
        Ok(())
    })
}
