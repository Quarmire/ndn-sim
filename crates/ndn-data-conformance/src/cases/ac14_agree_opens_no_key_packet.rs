//! Access, ac14 (§2.3 a14; the label rule) — `agree` opens no key packet.
//!
//! As in ac12: Alice's document lists Bob, Bob revokes his phone (rotating his person key),
//! and Alice re-versions the list. Bob's laptop then feeds every key packet of both list
//! versions to `agree` with its person key, as an app holding the `agree` verb would: the
//! packet's ephemeral and the list version's tag key as the point; an empty, an all-zero and a
//! random salt; and as info nothing, the KEK and tag labels, the KEK and tag infos, and their
//! suffixes after octet 13.
//!
//! The guard: `agree` derives only under its own label (R47 A6), so no output opens a
//! packet's `WRAPPED` or equals its tag.
//!
//! Devices: alice's laptop (the owner), bob's laptop (his root device) and phone.

use std::time::Duration;

use super::ac_kit::{hand_over, held, listed, under};
use super::po_kit::person;
use crate::access::Reading;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ac14",
    title: "agree opens no key packet",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "Fed any key packet's ephemeral or its list's tag key with empty, zero or random \
             salts and the KEK or tag labels and infos, agree yields nothing that opens the \
             packet or equals its tag.",
    budget: Duration::from_secs(900),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB_LAPTOP: Dev = Dev(1);
const BOB_PHONE: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "laptop");
    p.member("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (laptop, laptop_a) = (w.policy(BOB_LAPTOP).await?, w.access(BOB_LAPTOP).await?);
        let owner = person("alice");
        let readers = [(person("bob"), Reading::Now)];

        let pv = listed(&*alice, &*alice_a, "doc", &[], &readers).await?;
        w.revoke_listing(BOB_LAPTOP, BOB_PHONE, &[]).await?;
        alice_a.change_list(&pv, &readers).await?;
        hand_over(w, &*alice_a, &*laptop, &owner).await?;

        let packets = held(&*laptop_a, &under(&owner, b"key"));
        ensure!(
            packets.len() == 4,
            "Bob's laptop holds {} key packets (two list versions, Bob's and Alice's each)",
            packets.len()
        );
        for k in &packets {
            let opened = laptop_a.agree_opens(k).await?;
            ensure!(opened == 0, "{opened} outputs of agree open or tag {k}");
        }
        Ok(())
    })
}
