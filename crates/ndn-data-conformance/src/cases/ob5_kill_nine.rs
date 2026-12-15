//! Objects, ob5 — `kill -9` after a put returned loses nothing of it.
//!
//! Alice's phone puts a version, then, with its store's flush held (nothing written since is
//! durable), a second one whose 9,000-octet value is in pieces. The put returns; the process is
//! killed (no close) and starts again on what its store accepted. The version and every piece of
//! it are there: its value reads whole with no network. Its next put on the stream takes a WSEQ
//! above the killed one's, and carries no `O_WPREV`: after an unclean stop the store cannot know
//! that nothing it signed was lost, so it states the gap rather than name a predecessor.
//!
//! The guard: `Ok` from `put` means handed to the store, which survives a process kill; the
//! stream never goes back, and an unclean reopen never claims an unbroken chain.
//!
//! Devices: alice's phone.

use std::time::Duration;

use super::ob_kit::{draft, policy, value, wprev, wseq};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob5",
    title: "A killed process keeps what put returned",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A version whose put returned before a kill -9, its flush held, is there after the \
             restart with every piece; the next put takes a higher WSEQ and names no WPREV.",
    budget: Duration::from_secs(300),
    plan,
    run,
};

const ALICE: Dev = Dev(0);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        w.net().offline(ALICE);
        let pol = policy(&*alice).await?;
        let first = alice.put(draft("photo", &pol, &[], value(5, 40))).await?;

        alice.hold_flush(true);
        let octets = value(6, 9_000);
        let killed = alice
            .put(draft(
                "photo",
                &pol,
                std::slice::from_ref(&first),
                octets.clone(),
            ))
            .await?;
        let killed_wire = alice
            .local(&killed)?
            .ok_or_else(|| Failure::new("the put returned but its version is not held"))?;
        alice.kill().await?;

        ensure!(
            alice.local(&killed)? == Some(killed_wire.clone()),
            "after the kill the version is gone or changed"
        );
        let read = alice.value(&killed, false).await?;
        ensure!(read == octets, "after the kill its value reads otherwise");

        let next = alice
            .put(draft(
                "photo",
                &pol,
                std::slice::from_ref(&killed),
                value(7, 30),
            ))
            .await?;
        let next_wire = alice
            .local(&next)?
            .ok_or_else(|| Failure::new("the next version is not held"))?;
        let (was, now) = (wseq(&killed_wire)?, wseq(&next_wire)?);
        ensure!(
            now.0 == was.0 && now.1 > was.1,
            "the next WSEQ {now:?} is not above the killed version's {was:?}"
        );
        ensure!(
            wprev(&next_wire)?.is_none(),
            "after an unclean reopen the next version still names a WPREV"
        );
        Ok(())
    })
}
