//! Joining by a code when nobody means harm (`jn1`–`jn3`, `jn6`–`jn8`, `jn11`, `ndf_5`, `ndf_8`).

use std::time::Duration;

use ndn_heap::Name;

use super::jn_kit::*;
use super::nt_kit::LONG;
use super::po_kit::{changed, loss_time};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::join::{CodeIs, CodeOffer};
use crate::policy::{Edit, Judged};
use crate::world::{Dev, World};

/// How soon somebody is in on a network that loses nothing.
const SOON: Duration = Duration::from_secs(10);

pub(super) const JN1: Case = join_case(
    "jn1",
    "Bob joins a sealed collection by a code",
    "Once `join` returned he reads what was there before him and writes, with nothing more to wait \
     for, and the inviter reads it.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    jn1,
);

fn jn1(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let (pv, before) = collection(w, &alice, "before").await?;
        let made = code(&alice, &pv).await?;
        ensure!(
            became(&alice, &made.id) == Some(CodeIs::Open),
            "the code just made is {:?}",
            became(&alice, &made.id)
        );
        let start = tokio::time::Instant::now();
        let joined = joins(w, &bob, &made.text).await?;
        ensure!(
            faulty(w) || start.elapsed() < SOON,
            "it took {:?}",
            start.elapsed()
        );
        ensure!(
            joined.write && joined.inviter == ALICE.name(),
            "Bob joined as {joined:?}"
        );
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &bob, &before, "before").await?;
        gets(w, &alice, &his, "Bob's").await?;
        let is = became(&alice, &made.id);
        ensure!(is == Some(CodeIs::Used(BOB.name())), "the code is {is:?}");
        let m = alice.m.p.members(&pv).await?;
        ensure!(m.writers.contains(&BOB.name()), "Alice's members are {m:?}");
        ensure!(bob.j.joined() == (1, 0), "Bob has {:?}", bob.j.joined());
        Ok(())
    })
}

pub(super) const JN2: Case = join_case(
    "jn2",
    "Bob joins by a code to read",
    "He reads what was there and what comes later, and nothing he writes counts anywhere.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    jn2,
);

fn jn2(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let (pv, before) = collection(w, &alice, "before").await?;
        let to_read = CodeOffer {
            write: false,
            ..CodeOffer::default()
        };
        let made = alice.j.invite(&pv, to_read).await?;
        let joined = joins(w, &bob, &made.text).await?;
        ensure!(!joined.write, "Bob joined as {joined:?}");
        gets(w, &bob, &before, "before").await?;
        let after = writes(&alice, &joined.policy, "after").await?;
        gets(w, &bob, &after, "after").await?;

        let m = alice.m.p.members(&pv).await?;
        ensure!(!m.writers.contains(&BOB.name()), "the members are {m:?}");
        if let Ok(his) = writes(&bob, &joined.policy, "Bob's").await {
            for s in [&bob, &alice] {
                let j = super::po_kit::take(w, &*s.m.p, &his).await?;
                ensure!(
                    j.refused("AskOwner", 37),
                    "{} says of a reader's version {j:?}",
                    s.j.device()
                );
            }
        }
        Ok(())
    })
}

pub(super) const JN3: Case = join_case(
    "jn3",
    "Bob and Dave use one code at the same moment",
    "One of them is in, the other is told that the code was used, and is in no list.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone"), (DAVE, "phone")]),
    jn3,
);

fn jn3(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, dave) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
        );
        let (pv, _) = collection(w, &alice, "before").await?;
        let made = code(&alice, &pv).await?;
        let (b, d) = tokio::join!(joins(w, &bob, &made.text), joins(w, &dave, &made.text));
        let (who, other, lost) = match (&b, &d) {
            (Ok(_), lost @ Err(_)) => (BOB, DAVE, lost),
            (lost @ Err(_), Ok(_)) => (DAVE, BOB, lost),
            both => return Err(Failure::new(format!("the two got {both:?}"))),
        };
        ensure!(said(lost, "AskInviter", 160), "the second got {lost:?}");
        let is = became(&alice, &made.id);
        ensure!(is == Some(CodeIs::Used(who.name())), "the code is {is:?}");
        let (writers, readers) = (
            alice.m.p.members(&pv).await?.writers,
            alice.a.readers(&pv).await?.agreed,
        );
        for of in [writers, readers] {
            ensure!(
                of.contains(&who.name()) && !of.contains(&other.name()),
                "{} is in, and there are {of:?}",
                who.name()
            );
        }
        ensure!(
            bob.j.joined().0 + dave.j.joined().0 == 1,
            "Bob lists {:?}, Dave {:?}",
            bob.j.joined(),
            dave.j.joined()
        );
        Ok(())
    })
}

pub(super) const JN6: Case = join_case(
    "jn6",
    "Alice is away when Bob types her code",
    "He is told that she doesn't answer and that the same code works later, and it does.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    jn6,
);

fn jn6(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let (pv, before) = collection(w, &alice, "before").await?;
        let made = code(&alice, &pv).await?;
        w.net().offline(Dev(0));
        for _ in 0..2 {
            let done = bob.j.join(&made.text).await;
            ensure!(said(&done, "RetryLater", 161), "Bob got {done:?}");
            ensure!(bob.j.joined().0 == 0, "Bob lists a collection already");
        }
        w.net().online(Dev(0));
        let joined = joins(w, &bob, &made.text).await?;
        gets(w, &bob, &before, "before").await?;
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await
    })
}

pub(super) const JN7: Case = join_case(
    "jn7",
    "A hold begins while Bob joins",
    "While the collection waits for its owner to restate what a revoked device changed, nobody is \
     let in, the inviter sees why, and the same code works once that is done.",
    || {
        devices(&[
            (ALICE, "laptop"),
            (ALICE, "tablet"),
            (ALICE, "desktop"),
            (BOB, "phone"),
        ])
    },
    jn7,
);

fn jn7(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (laptop, tablet, desktop, bob) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
            side(w, Dev(3)).await?,
        );
        // A collection without a list: what is restated is the policy alone.
        let pv = laptop.m.p.create("open", &[]).await?;
        for s in [&laptop, &tablet, &desktop] {
            s.m.follows(w, &pv).await?;
        }
        let theirs = changed(&*tablet.m.p, &pv, vec![Edit::Add(CAROL.name())]).await?;
        for s in [&laptop, &desktop] {
            s.m.gets(w, std::slice::from_ref(&theirs)).await?;
        }
        let made = code(&desktop, &pv).await?;

        // The tablet is lost. The desktop hears of its revocation before it has the checkpoint that
        // the revocation names.
        let (lost, key) = (loss_time(), tablet.m.p.key_digest());
        laptop.m.p.mark(&tablet.m.p.key(), lost)?;
        laptop.m.n.hold(true);
        let tops = laptop.m.p.ratify(&pv, &[(key, lost)]).await?.checkpoints;
        let mut listed = Vec::new();
        for top in &tops {
            let wire = laptop.m.p.wire(top)?;
            let wire = wire.ok_or_else(|| Failure::new(format!("the root holds no {top}")))?;
            listed.push(super::ob_kit::full(&wire)?);
        }
        // By name or as a copy, the desktop finds it nowhere yet.
        let nowhere = [
            w.net().cut_off(Dev(2), &tops[0]).await,
            w.net().cut_off(Dev(2), &laptop.j.device()).await,
        ];
        w.revoke_listing(Dev(0), Dev(1), &listed).await?;
        desktop.m.p.refresh().await?;
        let start = tokio::time::Instant::now();
        loop {
            let done = bob.j.join(&made.text).await;
            ensure!(
                matches!(&done, Err(e) if e.retry_later()),
                "on hold Bob got {done:?}"
            );
            if said(&done, "RetryLater", 162) {
                break;
            }
            ensure!(faulty(w) && start.elapsed() < LONG, "Bob got {done:?}");
        }
        let of = desktop.j.codes().into_iter().find(|c| c.id == made.id);
        ensure!(
            matches!(&of, Some(c) if matches!(&c.waiting, Some((_, _, why)) if why.contains("on hold"))),
            "Alice sees {of:?} of why nobody is in"
        );
        let m = desktop.m.p.members(&pv).await;
        ensure!(
            !matches!(&m, Ok(m) if m.writers.contains(&BOB.name())),
            "the members are {m:?}"
        );

        drop(nowhere);
        laptop.m.n.hold(false);
        desktop.m.gets(w, &tops).await?;
        joins(w, &bob, &made.text).await?;
        let m = desktop.m.p.members(&pv).await?;
        ensure!(
            m.writers.contains(&BOB.name()) && m.writers.contains(&CAROL.name()),
            "after the checkpoint the members are {m:?}"
        );
        Ok(())
    })
}

pub(super) const JN8: Case = join_case(
    "jn8",
    "Alice's laptop and tablet, apart, let in one person each",
    "Once they meet both persons are in: each reads what the other writes.",
    || {
        devices(&[
            (ALICE, "laptop"),
            (ALICE, "tablet"),
            (BOB, "phone"),
            (CAROL, "phone"),
        ])
    },
    jn8,
);

fn jn8(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (laptop, tablet, bob, carol) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
            side(w, Dev(3)).await?,
        );
        let (pv, before) = collection(w, &laptop, "before").await?;
        tablet.m.follows(w, &pv).await?;
        gets(w, &tablet, &before, "before").await?;
        let (one, two) = (code(&laptop, &pv).await?, code(&tablet, &pv).await?);

        let alone = |on: Dev, off: Dev| {
            w.net().offline(off);
            w.net().online(on);
        };
        alone(Dev(0), Dev(1));
        joins(w, &bob, &one.text).await?;
        w.net().offline(Dev(2));
        alone(Dev(1), Dev(0));
        joins(w, &carol, &two.text).await?;
        w.net().online(Dev(0));
        w.net().online(Dev(2));

        let all = [&laptop, &tablet, &bob, &carol];
        // What stands at each: the heads, and whether both persons are in.
        let stands = async || {
            let mut out = Vec::new();
            for s in all {
                let m = s.m.p.members(&pv).await?;
                // Refused while a list named is still on its way.
                let r = s.a.readers(&pv).await.map(|r| r.agreed);
                let both = [BOB, CAROL].iter().all(|x| {
                    m.writers.contains(&x.name()) && matches!(&r, Ok(r) if r.contains(&x.name()))
                });
                out.push((s.m.p.policy_heads(&pv).await?, both));
            }
            Ok::<_, Failure>(out)
        };
        let healed = w
            .until("both are in, everywhere", LONG, || async {
                let of = stands().await?;
                let one = |(h, both): &(Vec<Name>, bool)| *both && h.len() == 1 && *h == of[0].0;
                Ok(of.iter().all(one))
            })
            .await;
        if let Err(e) = healed {
            return Err(Failure::new(format!("{}: {:?}", e.detail, stands().await?)));
        }
        let hers = writes_later(w, &carol, &pv, "Carol's").await?;
        let his = writes_later(w, &bob, &pv, "Bob's").await?;
        for s in all {
            gets(w, s, &hers, "Carol's").await?;
            gets(w, s, &his, "Bob's").await?;
        }
        Ok(())
    })
}

pub(super) const JN11: Case = join_case(
    "jn11",
    "Carol, invited after Bob, and Bob, with only Alice's laptop between them",
    "Two persons who were each let in by somebody else read each other, though neither reaches a \
     device of the other.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone"), (CAROL, "phone")]),
    jn11,
);

fn jn11(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
        );
        let (pv, _) = collection(w, &alice, "before").await?;
        let _his = w.net().cut_off(Dev(1), &CAROL.name()).await;
        let _hers = w.net().cut_off(Dev(2), &BOB.name()).await;
        let b = joins(w, &bob, &code(&alice, &pv).await?.text).await?;
        let early = writes(&bob, &b.policy, "before Carol").await?;
        gets(w, &alice, &early, "before Carol").await?;
        let c = joins(w, &carol, &code(&alice, &pv).await?.text).await?;
        gets(w, &carol, &early, "before Carol").await?;
        let hers = writes(&carol, &c.policy, "Carol's").await?;
        gets(w, &bob, &hers, "Carol's").await?;
        let his = writes_later(w, &bob, &pv, "Bob's").await?;
        gets(w, &carol, &his, "Bob's").await
    })
}

pub(super) const NDF_5: Case = join_case(
    "ndf_5",
    "What a program is promised of a short code",
    "A code is always the short one; who joined writes at once; a code that can't be used says why \
     and what to do; a new code works after a closed one.",
    || {
        devices(&[
            (ALICE, "laptop"),
            (BOB, "phone"),
            (CAROL, "phone"),
            (DAVE, "phone"),
        ])
    },
    ndf_5,
);

fn ndf_5(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol, dave) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
            side(w, Dev(3)).await?,
        );
        let (pv, _) = collection(w, &alice, "before").await?;

        let closed = code(&alice, &pv).await?;
        alice.j.close_code(&closed.id).await?;
        refused(w, &bob, &closed.text, "AskInviter", 162).await?;

        let made = code(&alice, &pv).await?;
        for text in [&closed.text, &made.text] {
            let short = ndn_pair_code::ShortCode::parse(text, false)
                .map_err(|e| Failure::new(format!("{text:?} is no short code: {e}")))?;
            ensure!(
                short.contact.is_some(),
                "{text:?} says nothing of where to find Alice"
            );
        }
        let joined = joins(w, &bob, &made.text).await?;
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await?;

        refused(w, &carol, &made.text, "AskInviter", 160).await?;
        refused(w, &alice, &made.text, "FixRequest", 161).await?;
        let mut words: Vec<&str> = made.text.split_whitespace().collect();
        let last = words.len() - 1;
        words.swap(last, last - 1);
        refused(w, &carol, &words.join(" "), "FixRequest", 160).await?;

        let brief = CodeOffer {
            valid_for: Duration::from_secs(60),
            ..CodeOffer::default()
        };
        let brief = alice.j.invite(&pv, brief).await?;
        w.sleep(Duration::from_secs(61)).await;
        refused(w, &carol, &brief.text, "AskInviter", 161).await?;
        for s in [&carol, &dave] {
            let made = code(&alice, &pv).await?;
            let joined = joins(w, s, &made.text).await?;
            let v = writes(s, &joined.policy, "at once").await?;
            gets(w, &bob, &v, "at once").await?;
        }
        Ok(())
    })
}

pub(super) const NDF_8: Case = join_case(
    "ndf_8",
    "Later, and never",
    "An inviter that is off and one without an address both say to try again later, each with its \
     own reason; what no waiting mends never says so.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    ndf_8,
);

fn ndf_8(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let (pv, _) = collection(w, &alice, "before").await?;

        alice.j.has_address(false);
        let done = code(&alice, &pv).await;
        ensure!(said(&done, "RetryLater", 160), "Alice got {done:?}");
        ensure!(
            alice.j.codes().is_empty(),
            "a code nobody can use is listed: {:?}",
            alice.j.codes()
        );
        alice.j.has_address(true);

        let made = code(&alice, &pv).await?;
        w.net().offline(Dev(0));
        let done = bob.j.join(&made.text).await;
        ensure!(said(&done, "RetryLater", 161), "Bob got {done:?}");
        w.net().online(Dev(0));

        alice.j.close_code(&made.id).await?;
        // Whoever is told so on a whole network is told at once: a wait would say "later" first.
        let done = joins(w, &bob, &made.text).await;
        ensure!(
            matches!(&done, Err(e) if !e.retry_later()) && said(&done, "AskInviter", 162),
            "of a withdrawn code Bob got {done:?}"
        );
        let good = code(&alice, &pv).await?;
        joins(w, &bob, &good.text).await?;
        let j = alice.m.p.judge(&pv).await;
        ensure!(matches!(j, Judged::Valid { .. }), "the policy is {j:?}");
        Ok(())
    })
}
