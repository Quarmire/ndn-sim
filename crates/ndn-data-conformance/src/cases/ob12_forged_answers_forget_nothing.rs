//! Objects, ob12 (§2.1 o12; HP1–HP4) — forged hold-proof answers make no proof.
//!
//! Alice's album lists Bob and Carol as writers; Mallory is no member. Alice writes a photo
//! `V` (in pieces) and a newer one, and holds `V` under `Heads`. Bob holds `V` whole; Mallory
//! holds it whole too; Carol holds only its envelope. Alice's device then meets: an answer from
//! Mallory (a non-holder signer), one Bob's key signs with a wrong `HELD`, Bob's genuine answer
//! to an earlier ask given for a new one (an old nonce), Carol (a partial holder: no answer), a
//! hint naming a device that no one runs (as a receipt would name a fake low-ranked holder),
//! and — under a one-second proof validity — Bob's genuine answer accepted after it lapsed.
//!
//! The guard: none of them is a proof, so Alice's device forgets nothing (`RetryLater` 64)
//! and still holds `V` whole: only an answer the asked holder signs over its whole payload,
//! fresh, makes a proof.
//!
//! Devices: alice's laptop (the owner), bob's, carol's and mallory's phones.

use std::time::Duration;

use bytes::Bytes;

use super::po_kit::{changed, person, take, write};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob12",
    title: "Forged hold-proof answers forget nothing",
    slice: 9,
    needs: &[Feature::Access],
    model: &["M3"],
    guards: "An answer from a non-holder, a wrong HELD, an old nonce, a partial holder, a \
             hinted holder that never answered and an answer past its validity make no proof: \
             nothing is forgotten.",
    budget: Duration::from_secs(1800),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);
const CAROL: Dev = Dev(2);
const MALLORY: Dev = Dev(3);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("bob", "phone");
    p.member("carol", "phone");
    p.member("mallory", "phone");
    p
}

fn payload(seed: &str) -> Bytes {
    Bytes::from(
        seed.as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(8 * 1024)
            .collect::<Vec<u8>>(),
    )
}

/// `what` made no proof: the verb failed.
fn no_proof(what: &str, r: Result<(), Failure>) -> Result<(), Failure> {
    ensure!(r.is_err(), "{what} made a proof");
    Ok(())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, alice_a) = (w.policy(ALICE).await?, w.access(ALICE).await?);
        let (bob, bob_a) = (w.policy(BOB).await?, w.access(BOB).await?);
        let (carol, carol_a) = (w.policy(CAROL).await?, w.access(CAROL).await?);
        let (mallory, mallory_a) = (w.policy(MALLORY).await?, w.access(MALLORY).await?);
        let owner = person("alice");
        alice_a.keep_heads()?;

        let pv = alice
            .create("album", &[person("bob"), person("carol")])
            .await?;
        let mut first = write(&owner, "photo", &pv, &[], 0, "");
        first.value = payload("photo");
        let v = alice.put(first).await?;
        let mut second = write(&owner, "photo", &pv, std::slice::from_ref(&v), 0, "");
        second.value = payload("newer");
        let newer = alice.put(second).await?;
        for p in [&bob, &mallory] {
            take(w, &**p, &newer).await?;
        }
        for a in [&bob_a, &mallory_a] {
            w.retry_later(|| a.fetch_value(&v)).await?;
        }
        take(w, &*carol, &newer).await?;
        ensure!(
            !carol_a.holds_value(&v).await,
            "Carol holds the payload whole"
        );

        no_proof(
            "Mallory's answer (no holder)",
            alice_a.prove(&v, &mallory_a.device()).await,
        )?;
        let (asked, _) = alice_a.ask(&v, &bob_a.device()).await?;
        let wrong = bob
            .copied_key_signs(ndn_packet::encode::DataBuilder::new(
                asked.clone(),
                &ndn_access::wire::encode_held(&[0x5a; 32]),
            ))
            .await?;
        no_proof(
            "Bob's key over a wrong HELD",
            alice_a.accept(&asked, wrong).await,
        )?;
        let (_, ask) = alice_a.ask(&v, &bob_a.device()).await?;
        let genuine = bob_a
            .answer(ask)
            .await?
            .ok_or_else(|| Failure::new("Bob did not answer Alice's ask"))?;
        let (later, _) = alice_a.ask(&v, &bob_a.device()).await?;
        no_proof(
            "Bob's answer to an earlier ask",
            alice_a.accept(&later, genuine).await,
        )?;
        no_proof(
            "Carol, holding the envelope only",
            alice_a.prove(&v, &carol_a.device()).await,
        )?;
        let fake = owner.clone().append("member").append("ghost");
        no_proof(
            "a hinted holder no one runs",
            alice_a.prove(&v, &fake).await,
        )?;

        // Proofs last one second now: Bob's genuine answer, accepted after that.
        changed(
            &*alice,
            &pv,
            vec![Edit::Keep {
                k: 1,
                validity_s: 1,
                disposable: false,
            }],
        )
        .await?;
        let (asked, ask) = alice_a.ask(&v, &bob_a.device()).await?;
        let genuine = bob_a
            .answer(ask)
            .await?
            .ok_or_else(|| Failure::new("Bob did not answer Alice's ask"))?;
        let lapse = crate::policy::now_ms() + 1_100;
        while crate::policy::now_ms() <= lapse {
            std::thread::yield_now();
        }
        let late = alice_a.accept(&asked, genuine).await;
        ensure!(
            matches!(&late, Err(f) if f.kind_is("FewProofs")),
            "Bob's answer past the proof validity: {late:?}"
        );

        let forgot = alice_a.forget(&v).await;
        ensure!(
            matches!(&forgot, Err(f) if f.kind_is("FewProofs")),
            "Alice forgetting with only forged answers: {forgot:?}"
        );
        ensure!(
            alice_a.holds_value(&v).await,
            "Alice no longer holds the payload"
        );
        Ok(())
    })
}
