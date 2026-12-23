//! file-ng, fng4r — clause 4 with the race: forgetting while fetches and a re-arrival race.
//!
//! As in fng4, Alice's phone makes a file-ng version and Bob's and Carol's phones take it by
//! its full name. Then, 200 times over, three threads race on Bob's store: one asks for the
//! version locally again and again, one forgets it, one stores the same octets again (a
//! re-arrival). After each race Bob's store is in a state some serial order of the three gives:
//! it returns the octets and lists the version, or says `Forgotten` and lists nothing. Last,
//! Bob forgets it; with Alice and Carol away and the caches emptied nobody answers for it, Bob
//! included.
//!
//! The guard (D4.10, store rule 4 amended): no local answer is ever "never held" (`Ok(None)`)
//! or a local fault while a forget races a read or a re-arrival; while forgotten Bob serves
//! nothing.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use bytes::Bytes;

use super::ob_kit::{asked, digest, fng_item, fng_version, fng_versions, unanswered};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::{ForgetHow, Objects};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "fng4r",
    title: "Forgetting races fetches and a re-arrival",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A forget racing local fetches and a re-arrival of the same octets never makes the \
             store answer 'never held' or a fault; each race ends in a serial state; while \
             forgotten nothing is served.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const RACES: usize = 200;
const READS: usize = 50;

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p.device("carol", "phone");
    p
}

/// What one local read came to, unless it is the octets or `Forgotten`.
fn odd(got: Result<Option<Bytes>, Failure>, version: &Bytes) -> Option<String> {
    match got {
        Ok(Some(b)) if b == *version => None,
        Err(f) if f.retry_later() && f.kind_is("Forgotten") => None,
        other => Some(format!("{other:?}")),
    }
}

/// One race on `bob`'s store: reads, a forget and a re-arrival at once.
fn race(bob: &dyn Objects, full: &ndn_heap::Name, version: &Bytes) -> Result<(), Failure> {
    let (reads, forgot, stored) = std::thread::scope(|s| {
        let reads = s.spawn(|| {
            (0..READS)
                .filter_map(|_| odd(bob.local(full), version))
                .collect::<Vec<_>>()
        });
        let forgot = s.spawn(|| bob.forget(full, ForgetHow::Whole));
        let stored = s.spawn(|| bob.insert(version.clone()));
        (
            reads.join().expect("the reading thread"),
            forgot.join().expect("the forgetting thread"),
            stored.join().expect("the storing thread"),
        )
    });
    ensure!(reads.is_empty(), "racing reads answered {reads:?}");
    forgot?;
    stored?;
    let now = bob.local(full);
    if let Some(what) = odd(now.clone(), version) {
        return Err(Failure::new(format!(
            "after a race Bob's store answers {what}"
        )));
    }
    let name = ndn_heap::Name::from_components(full.components()[..full.len() - 1].iter().cloned());
    let listed = bob.held(&name).contains(full);
    ensure!(
        listed == matches!(now, Ok(Some(_))),
        "after a race Bob's store answers {now:?} and lists the version: {listed}"
    );
    Ok(())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let carol = w.objects(CAROL).await?;
        let item = fng_item(&alice.writer(), "r4c3f0rg3t1x");
        let acl = fng_item(&alice.writer(), "k2ac9vlq0d7m");
        let version = alice
            .copied_key_signs(fng_version(&item, &[], &acl, b"the racing list"))
            .await?;
        alice.insert(version.clone())?;
        let name = fng_versions(&item);
        let d = digest(&version);
        let full = name.clone().append_implicit_digest(d);
        for holder in [&bob, &carol] {
            let got = asked(w, &**holder, &name, Some(d)).await?;
            holder.insert(got)?;
        }
        bob.serve(&alice.writer()).await?;

        for _ in 0..RACES {
            race(&*bob, &full, &version)?;
        }

        bob.forget(&full, ForgetHow::Whole)?;
        w.net().offline(ALICE);
        w.net().offline(CAROL);
        w.net().forget_cached(&alice.writer()).await;
        ensure!(
            unanswered(&*bob, &name, Some(d)).await?,
            "with Alice and Carol away, someone (Bob?) answered for what Bob forgot"
        );
        Ok(())
    })
}
