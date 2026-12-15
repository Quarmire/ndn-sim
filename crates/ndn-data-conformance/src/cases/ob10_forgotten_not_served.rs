//! Objects, ob10 — a version forgotten wholly is said forgotten and served by others only.
//!
//! Alice's phone puts a version; Carol's phone fetches it. Alice forgets the version wholly: her
//! store answers `Forgotten` (retry later, elsewhere) for it, not "never held". With Carol
//! offline and every cache emptied, Bob's phone asks for it: nothing answers, so Alice serves
//! nothing she forgot. Carol back, serving Alice's name, Bob fetches the version from her: the
//! octets Alice put.
//!
//! The guard: forgetting is local and stated — the device says so when asked locally, answers
//! no Interest for it, and the version stays reachable from another holder.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::{draft, fetched, policy, unanswered, value};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::ForgetHow;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob10",
    title: "Forgotten here, fetched from another holder",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A version Alice forgot wholly is Forgotten locally, answered by no Interest of hers, \
             and fetched by Bob from Carol, the octets Alice put.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p.device("carol", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let carol = w.objects(CAROL).await?;

        let pol = policy(&*alice).await?;
        let v = alice.put(draft("old", &pol, &[], value(4, 500))).await?;
        let put = alice
            .local(&v)?
            .ok_or_else(|| Failure::new("Alice does not hold her version"))?;
        fetched(w, &*carol, &v).await?;

        alice.forget(&v, ForgetHow::Whole)?;
        let local = alice
            .local(&v)
            .err()
            .ok_or_else(|| Failure::new("Alice's store still gives the forgotten version"))?;
        ensure!(
            local.retry_later() && local.kind_is("Forgotten"),
            "Alice's store answers the forgotten version otherwise: {local}"
        );

        w.net().offline(CAROL);
        w.net().forget_cached(&alice.writer()).await;
        ensure!(
            unanswered(&*bob, &v, None).await?,
            "someone answered for the version Alice forgot, with only Alice online"
        );

        w.net().online(CAROL);
        carol.serve(&alice.writer()).await?;
        fetched(w, &*bob, &v).await?;
        ensure!(
            bob.local(&v)? == Some(put),
            "Bob fetched other octets than Alice put"
        );
        Ok(())
    })
}
