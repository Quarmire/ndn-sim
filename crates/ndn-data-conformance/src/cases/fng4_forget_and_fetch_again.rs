//! file-ng, fng4 — clause 4: forget, say so, fetch again from others.
//!
//! file-ng's backend MUST "let a device forget versions it holds (local policy; it says so when
//! asked) and fetch them again from others". Alice's phone makes a file-ng version of a note;
//! Bob's and Carol's phones each take it by its full name. Bob forgets it: asked locally, his
//! store says `Forgotten` (retry later, elsewhere), and with Alice and Carol offline and every
//! cache emptied, nobody answers for it, Bob included. Carol back (Alice still away), serving
//! Alice's name, Bob fetches it again by its full name: the same octets, which his store then
//! returns again.
//!
//! Clause 4 without the race: the forgetting is not concurrent with an arrival (stage 5).
//!
//! The guard: forgetting is stated, never taken for "never held", serves nothing, and is undone
//! only by the same octets.
//!
//! Devices: alice's phone, bob's phone, carol's phone.

use std::time::Duration;

use super::ob_kit::{asked, digest, fng_item, fng_version, fng_versions, unanswered};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::{ForgetHow, Kept};
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "fng4",
    title: "Forgotten, said so, fetched again",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "Bob forgets a file-ng version: his store says Forgotten, he serves nothing for it, \
             and he fetches the same octets again from Carol, which his store then returns.",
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
        let item = fng_item(&alice.writer(), "m3x7ce91ja2d");
        let acl = fng_item(&alice.writer(), "k2ac9vlq0d7m");
        let version = alice
            .copied_key_signs(fng_version(&item, &[], &acl, b"the shopping list"))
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
        carol.serve(&alice.writer()).await?;

        bob.forget(&full, ForgetHow::Whole)?;
        let said = bob
            .local(&full)
            .err()
            .ok_or_else(|| Failure::new("Bob's store still gives what he forgot"))?;
        ensure!(
            said.retry_later() && said.kind_is("Forgotten"),
            "Bob's store answers what he forgot otherwise: {said}"
        );
        ensure!(
            !bob.held(&name).contains(&full),
            "Bob still lists what he forgot"
        );

        w.net().offline(ALICE);
        w.net().offline(CAROL);
        w.net().forget_cached(&alice.writer()).await;
        ensure!(
            unanswered(&*bob, &name, Some(d)).await?,
            "with Alice and Carol away, someone (Bob?) answered for what Bob forgot"
        );
        w.net().online(CAROL);
        let again = asked(w, &*bob, &name, Some(d)).await?;
        ensure!(again == version, "Bob fetched other octets again");
        let kept = bob.insert(again)?;
        ensure!(
            matches!(kept, Kept::New | Kept::Same),
            "Bob's store took the same octets back as {kept:?}"
        );
        ensure!(
            bob.local(&full)? == Some(version),
            "Bob's store does not return the version after taking it back"
        );
        Ok(())
    })
}
