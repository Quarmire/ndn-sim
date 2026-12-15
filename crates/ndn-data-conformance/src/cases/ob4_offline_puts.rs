//! Objects, ob4 — puts never touch the network.
//!
//! Alice's phone is offline and puts five versions, one of them a 20,000-octet value in pieces:
//! every put returns, and no Interest leaves her node meanwhile. Back online, Bob's phone fetches
//! each version and reads each value; they are what Alice put.
//!
//! The guard: `put` holds no network; a device writes offline, and what it wrote reaches others
//! once it is back.
//!
//! Devices: alice's phone, bob's phone.

use std::time::Duration;

use super::ob_kit::{draft, fetched, policy, value, valued};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob4",
    title: "Offline puts, fetched once online",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Five puts on an offline device return and send no Interest; online, another device \
             fetches every version and reads every value as put.",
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

        w.net().offline(ALICE);
        let before = w.net().device_wire(ALICE);
        let pol = policy(&*alice).await?;
        let mut put = Vec::new();
        let mut parents = Vec::new();
        for i in 0..5u8 {
            let octets = value(10 + i, if i == 2 { 20_000 } else { 64 + usize::from(i) });
            let v = alice
                .put(draft("notes", &pol, &parents, octets.clone()))
                .await?;
            parents = vec![v.clone()];
            put.push((v, octets));
        }
        let sent = (w.net().device_wire(ALICE) - before).interests;
        ensure!(
            sent == 0,
            "{sent} Interests left Alice's node while she put offline"
        );
        w.measure("Interests sent during five offline puts", sent, "interests");

        w.net().online(ALICE);
        for (v, octets) in &put {
            fetched(w, &*bob, v).await?;
            let got = valued(w, &*bob, v).await?;
            ensure!(got == *octets, "Bob read another value for {v}");
        }
        Ok(())
    })
}
