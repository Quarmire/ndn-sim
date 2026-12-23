//! Access, ac10 (§2.3 a10; ak2) — a relabelled key packet is refused on every device.
//!
//! Alice lists Bob and Carol, then makes a second list version. A hostile program on Alice's
//! laptop signs two relabelled packets with her device key: Bob's `WRAPPED` from the first
//! version placed at Bob's tag under the second (another `<A vd>`), and Bob's `WRAPPED` placed
//! at Carol's tag under the second (another `<B>`). Both are in force — Alice's key signed them
//! under her in-force policy.
//!
//! The guard: the wrap is bound to its packet's Name (D4.4's AAD), so the first is refused
//! `unwrap-tampered` (`FixRequest` 15) on both of Bob's devices and the second on Carol's.
//!
//! Devices: alice's laptop (the owner), bob's laptop and phone, carol's phone.

use std::time::Duration;

use super::ac_kit::{hand_over, held, listed, own_packet, prefix_of, under};
use super::po_kit::{fetched, person, settled};
use crate::access::Reading;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac10",
    title: "A relabelled key packet is refused",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "A WRAPPED signed again by the owner's key at another list version or another tag \
             is refused unwrap-tampered (15) on every reader device its tag reaches.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB_LAPTOP: Dev = Dev(1);
const BOB_PHONE: Dev = Dev(2);
const CAROL: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB_LAPTOP).await?, w.access(BOB_LAPTOP).await?);
        let (carol, carol_a) = (w.policy(CAROL).await?, w.access(CAROL).await?);
        let owner = person("alice");
        let readers = [
            (person("bob"), Reading::Now),
            (person("carol"), Reading::Now),
        ];
        let pv = listed(&*alice, &*alice_a, "doc", &[], &readers).await?;
        let first = held(&*alice_a, &under(&owner, b"acl"));
        let [old] = <[_; 1]>::try_from(first)
            .map_err(|l| Failure::new(format!("Alice holds list versions {l:?}")))?;
        let changed = alice_a.change_list(&pv, &readers).await?;
        let (new, head) = (changed.version, changed.policy);
        hand_over(w, &*alice_a, &*bob, &owner).await?;
        hand_over(w, &*alice_a, &*carol, &owner).await?;
        let bob_old = own_packet(&*bob_a, &old).await?;
        let bob_new = own_packet(&*bob_a, &new).await?;
        let carol_new = own_packet(&*carol_a, &new).await?;

        let other_version = alice_a
            .relabel(&bob_old, &prefix_of(&bob_new), &head)
            .await?;
        let other_tag = alice_a
            .relabel(&bob_old, &prefix_of(&carol_new), &head)
            .await?;
        for (d, k) in [
            (BOB_LAPTOP, &other_version),
            (BOB_PHONE, &other_version),
            (CAROL, &other_tag),
        ] {
            let (p, a) = (w.policy(d).await?, w.access(d).await?);
            hand_over(w, &*alice_a, &*p, &owner).await?;
            fetched(w, &*p, k).await?;
            settled(w, &*p, k).await?;
            let u = a.unwrap(k).await;
            ensure!(
                matches!(&u, Err(f) if f.kind_is("Tampered")),
                "{} unwrapping the relabelled {k}: {u:?}, not unwrap-tampered",
                p.key()
            );
        }
        Ok(())
    })
}
