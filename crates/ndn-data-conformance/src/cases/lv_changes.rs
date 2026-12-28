//! Live data while who may take part changes (`ch5`–`ch10`, `ch12`, `ch26`).

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;
use tokio::time::Instant;

use super::ac_kit::rekey;
use super::lv_kit::*;
use super::nt_kit::LONG;
use super::po_kit::{loss_time, person};
use crate::access::Reading;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::live::{How, Told};
use crate::provider::Certs;
use crate::world::World;

/// Until `s` may not send in `pv` any more: what it is told says so.
async fn silenced(w: &World, s: &Side, pv: &Name) -> Result<(), Failure> {
    w.until("it may not send", LONG, || async {
        let word = Bytes::from_static(b"still");
        let sent = s.l.emit(pv, &n("/silenced"), word, How::Latest).await;
        // Let go he is on no list either, and one that does not open says nothing of anybody.
        Ok(refused_as(&sent, "AskOwner", 128) || refused_as(&sent, "RetryLater", 128))
    })
    .await
    .map(|_| ())
}

pub(super) const CH5: Case = live_case(
    "ch5",
    "Somebody is let go in the middle",
    "Nothing sent after the sender held the removal of a writer, or of a reader, is ever given to \
     them; the others go on hearing; the writer let go can send nothing.",
    || devices(&["bob", "carol", "dave"]),
    ch5,
);

fn ch5(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut all = Vec::new();
        for d in [LAPTOP, BOB, CAROL, DAVE] {
            all.push(side(w, d).await?);
        }
        let [alice, bob, carol, dave] = &all[..] else {
            unreachable!("four devices")
        };
        let each: Vec<&Side> = all.iter().collect();
        let list = ["bob", "carol", "dave"];
        let pv = collection(w, alice, "doc", &["bob", "carol"], Some(&list), &each).await?;
        let how = How::Reliable;
        let (mut his, mut hers, mut daves) = (
            page(bob, &pv).await?,
            page(carol, &pv).await?,
            page(dave, &pv).await?,
        );
        let mut pages = [&mut his, &mut hers, &mut daves];
        heard(w, &*alice.l, &pv, "/a", "before", how, &mut pages).await?;

        let his_note = puts(bob, &pv, "/note", &[], "his").await?;
        let keep = std::slice::from_ref(&his_note);
        alice.m.gets(w, keep).await?;
        alice.a.let_go(&pv, &person("bob"), keep).await?;
        heard(
            w,
            &*alice.l,
            &pv,
            "/a",
            "without-bob",
            how,
            &mut [&mut hers],
        )
        .await?;
        silenced(w, bob, &pv).await?;
        let reads = [(person("carol"), Reading::Now)];
        let made = alice.a.change_list(&pv, &reads).await?;
        carol.m.gets(w, std::slice::from_ref(&made.policy)).await?;
        heard(
            w,
            &*alice.l,
            &pv,
            "/a",
            "without-dave",
            how,
            &mut [&mut hers],
        )
        .await?;
        w.sleep(Duration::from_secs(5)).await;
        for (page, gone) in [
            (&mut his, &["without"][..]),
            (&mut daves, &["without-dave"]),
        ] {
            page.pump();
            let after = page.live(&alice.l.device(), &n("/a"));
            let bad = |b: &&Bytes| gone.iter().any(|g| b.starts_with(g.as_bytes()));
            ensure!(!after.iter().any(|b| bad(&b)), "given after the removal");
        }
        // Whoever asks for the page now is told why there is none.
        w.until("Dave may not read", LONG, || async {
            let opened = dave.l.get(&pv, &Name::root()).await.map(|_| ());
            Ok(refused_as(&opened, "AskOwner", 129))
        })
        .await?;
        Ok(())
    })
}

pub(super) const CH6: Case = live_case(
    "ch6",
    "A removal costs the others nothing",
    "Three senders at sixty a second change their keys when somebody is let go: who stays is given \
     every message of each, in order, and is told of no gap (on a network that loses nothing).",
    || devices(&["bob", "carol", "dave"]),
    ch6,
);

fn ch6(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut all = Vec::new();
        for d in [LAPTOP, PHONE, BOB, CAROL, DAVE] {
            all.push(side(w, d).await?);
        }
        let each: Vec<&Side> = all.iter().collect();
        let list = ["bob", "carol", "dave"];
        let pv = collection(w, &all[0], "doc", &["bob"], Some(&list), &each).await?;
        let mut stays = page(&all[3], &pv).await?;
        let mut goes = page(&all[4], &pv).await?;
        let senders = &all[..3];
        for s in senders {
            let mut pages = [&mut stays, &mut goes];
            heard(w, &*s.l, &pv, "/hello", "hello", How::Reliable, &mut pages).await?;
        }
        let missed = stays.lagged();
        let path = n("/word");
        for i in 0..300u64 {
            for s in senders {
                emits(&*s.l, &pv, &path, i.to_string(), How::Reliable).await?;
            }
            if i == 60 {
                let reads = [
                    (person("bob"), Reading::Now),
                    (person("carol"), Reading::Now),
                ];
                all[0].a.change_list(&pv, &reads).await?;
            }
            w.sleep(Duration::from_micros(16_667)).await;
            stays.pump();
        }
        // Each sender's last word arrives, whatever was lost.
        for s in senders {
            heard(
                w,
                &*s.l,
                &pv,
                "/end",
                "end",
                How::Reliable,
                &mut [&mut stays],
            )
            .await?;
        }
        for s in senders {
            let got = stays.live(&s.l.device(), &path);
            let words: Vec<u64> = (got.iter())
                .filter_map(|b| std::str::from_utf8(b).ok()?.parse().ok())
                .collect();
            ensure!(
                words.windows(2).all(|w| w[0] < w[1]),
                "out of order: {words:?}"
            );
            let whole = words == (0..300).collect::<Vec<_>>() && stays.lagged() == missed;
            ensure!(
                faulty(w) || whole,
                "{} of 300 words of {}, {} told missed: {:?}",
                words.len(),
                s.l.device(),
                stays.lagged() - missed,
                stays.notes()
            );
        }
        Ok(())
    })
}

/// Until `page` was told that a channel of `device` ended because its sender no longer stands.
async fn told_ended(
    w: &World,
    from: &Side,
    pv: &Name,
    page: &mut Page,
) -> Result<Duration, Failure> {
    let (start, device) = (Instant::now(), from.l.device());
    loop {
        // A sender that knows sends nothing, which is no delivery either.
        let word = Bytes::from_static(b"during");
        let _ = from.l.emit(pv, &n("/during"), word, How::Latest).await;
        w.sleep(Duration::from_millis(10)).await;
        page.pump();
        let ends = |t: &Told| matches!(t, Told::Ended(d, ..) if *d == device);
        if page.told.iter().any(ends) {
            return Ok(start.elapsed());
        }
        ensure!(
            start.elapsed() < LONG,
            "{device}, {} of whose messages came, never ended: {:?}",
            page.count(&device),
            page.notes()
        );
    }
}

pub(super) const CH7: Case = live_case(
    "ch7",
    "A stolen phone stops being heard",
    "A listener who holds a phone's mark, or its revocation, hears nothing more of it within 100 ms \
     of its next frame; a mark is only the marker's own.",
    || devices(&["bob", "carol"]),
    ch7,
);

fn ch7(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, phone) = (side(w, LAPTOP).await?, side(w, PHONE).await?);
        let (bob, carol) = (side(w, BOB).await?, side(w, CAROL).await?);
        let all = [&alice, &phone, &bob, &carol];
        let people = ["bob", "carol"];
        let pv = collection(w, &alice, "doc", &people, None, &all).await?;
        let (mut his, mut hers) = (page(&bob, &pv).await?, page(&carol, &pv).await?);
        let how = How::Latest;
        let mut both = [&mut his, &mut hers];
        heard(w, &*phone.l, &pv, "/a", "mine", how, &mut both).await?;
        carol.m.p.mark(&phone.m.p.key(), loss_time())?;
        let took = told_ended(w, &phone, &pv, &mut hers).await?;
        ensure!(
            faulty(w) || took <= Duration::from_millis(120),
            "Carol: {took:?}"
        );
        // Bob was told nothing.
        heard(w, &*phone.l, &pv, "/a", "still", how, &mut [&mut his]).await?;
        let pvs = std::slice::from_ref(&pv);
        rekey(w, LAPTOP, PHONE, pvs, Some(&*alice.m.n), async || Ok(())).await?;
        let took = told_ended(w, &phone, &pv, &mut his).await?;
        ensure!(
            faulty(w) || took <= Duration::from_millis(120),
            "Bob: {took:?}"
        );
        heard(w, &*alice.l, &pv, "/a", "after", how, &mut [&mut his]).await?;
        Ok(())
    })
}

pub(super) const CH8: Case = live_case(
    "ch8",
    "Who certified the sender's key is revoked",
    "A session ends when the issuer of its sender's key is revoked: a chain is judged again.",
    || devices(&["bob"]),
    ch8,
);

fn ch8(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, phone) = (side(w, LAPTOP).await?, side(w, PHONE).await?);
        let bob = side(w, BOB).await?;
        // The owner first: he announces what the others wait for.
        let all = [&bob, &alice, &phone];
        // Bob's own: Alice's new root says nothing of who may write there.
        let pv = collection(w, &bob, "doc", &["alice"], None, &all).await?;
        w.recovery_kit(LAPTOP).await?;
        w.spread_all().await?;
        let mut his = page(&bob, &pv).await?;
        heard(
            w,
            &*phone.l,
            &pv,
            "/a",
            "mine",
            How::Latest,
            &mut [&mut his],
        )
        .await?;
        // Her root changes: what the old one certified stands for nothing. Only her laptop renews.
        w.recover(LAPTOP).await?;
        w.renew(LAPTOP).await?;
        w.spread_all().await?;
        told_ended(w, &phone, &pv, &mut his).await?;
        his.told.clear();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            let word = Bytes::from_static(b"late");
            let _ = phone.l.emit(&pv, &n("/late"), word, How::Latest).await;
            w.sleep(EMIT_EVERY).await;
            his.pump();
            let given = his.count(&phone.l.device());
            ensure!(given == 0, "{given} messages after the end");
        }
        Ok(())
    })
}

pub(super) const CH9: Case = live_case(
    "ch9",
    "A tablet is revoked while everyone draws",
    "The owner's whole run of a revocation goes by and live data goes on by itself, in both \
     directions.",
    || devices(&["bob"]),
    ch9,
);

fn ch9(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, tablet) = (side(w, LAPTOP).await?, side(w, PHONE).await?);
        let bob = side(w, BOB).await?;
        let all = [&alice, &tablet, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let (mut hers, mut his) = (page(&alice, &pv).await?, page(&bob, &pv).await?);
        let how = How::Latest;
        heard(w, &*alice.l, &pv, "/a", "before", how, &mut [&mut his]).await?;
        heard(w, &*bob.l, &pv, "/b", "before", how, &mut [&mut hers]).await?;
        // Something of the tablet's that must be kept, so that there is something to wait for.
        puts(&tablet, &pv, "/kept", &[], "kept").await?;
        let pvs = std::slice::from_ref(&pv);
        rekey(w, LAPTOP, PHONE, pvs, Some(&*alice.m.n), async || Ok(())).await?;
        // A collection on hold has nobody whose right is known: asking to send says to wait.
        let start = Instant::now();
        for (from, path, page) in [(&alice, "/a", &mut his), (&bob, "/b", &mut hers)] {
            loop {
                let word = Bytes::from_static(b"after");
                let sent = from.l.emit(&pv, &n(path), word, how).await;
                if sent.is_ok() {
                    break;
                }
                ensure!(refused_as(&sent, "RetryLater", 128), "{sent:?}");
                ensure!(start.elapsed() < LONG, "on hold for ever");
                w.sleep(EMIT_EVERY).await;
            }
            heard(w, &*from.l, &pv, path, "after", how, &mut [page]).await?;
        }
        Ok(())
    })
}

pub(super) const CH10: Case = live_case(
    "ch10",
    "A certificate ends and is renewed",
    "Whose certificate ended is not heard; renewed, he is again, with no restart.",
    || devices(&["bob"]),
    ch10,
);

fn ch10(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let pv = collection(w, &alice, "doc", &["bob"], None, &[&alice, &bob]).await?;
        let mut hers = page(&alice, &pv).await?;
        let how = How::Latest;
        heard(w, &*bob.l, &pv, "/b", "before", how, &mut [&mut hers]).await?;
        let kept = puts(&bob, &pv, "/note", &[], "his").await?;
        alice.m.gets(w, std::slice::from_ref(&kept)).await?;
        w.expire(BOB, Certs::All).await?;
        w.renew(BOB).await?;
        let took = heard(w, &*bob.l, &pv, "/b", "after", how, &mut [&mut hers]).await?;
        ensure!(faulty(w) || took <= Duration::from_secs(5), "{took:?}");
        ensure!(alice.m.counts(&kept).await, "what he wrote stands");
        Ok(())
    })
}

pub(super) const CH12: Case = live_case(
    "ch12",
    "Two devices change the readers at once",
    "Whom one of the two left out is given nothing, however the changes merge; whom both keep goes \
     on.",
    || devices(&["bob", "carol"]),
    ch12,
);

fn ch12(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, phone) = (side(w, LAPTOP).await?, side(w, PHONE).await?);
        let (bob, carol) = (side(w, BOB).await?, side(w, CAROL).await?);
        let all = [&alice, &phone, &bob, &carol];
        let list = ["bob", "carol"];
        let pv = collection(w, &alice, "doc", &[], Some(&list), &all).await?;
        let (mut his, mut hers) = (page(&bob, &pv).await?, page(&carol, &pv).await?);
        let how = How::Latest;
        let mut both = [&mut his, &mut hers];
        heard(w, &*alice.l, &pv, "/a", "before", how, &mut both).await?;
        phone.m.p.refresh().await?;
        w.net().offline(PHONE);
        let one = |who: &str| (person(who), Reading::Now);
        let first = alice.a.change_list(&pv, &[one("bob")]).await?;
        let second = phone
            .a
            .change_list(&pv, &[one("bob"), one("carol")])
            .await?;
        w.net().online(PHONE);
        let made = [first.policy, second.policy];
        for s in [&alice, &phone] {
            s.m.gets(w, &made).await?;
        }
        for from in [&alice, &phone] {
            let page = &mut [&mut hers];
            unheard(w, &*from.l, &pv, "after", Duration::from_secs(10), page).await?;
            heard(w, &*from.l, &pv, "/b", "after", how, &mut [&mut his]).await?;
        }
        Ok(())
    })
}

pub(super) const CH26: Case = live_case(
    "ch26",
    "Somebody reads while a tablet is revoked",
    "Nothing that is kept is shown gone while the owner's checkpoint is awaited, and what was \
     written meanwhile appears.",
    || devices(&["bob"]),
    ch26,
);

fn ch26(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, tablet) = (side(w, LAPTOP).await?, side(w, PHONE).await?);
        let bob = side(w, BOB).await?;
        let all = [&alice, &tablet, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let hers = puts(&alice, &pv, "/hers", &[], "1").await?;
        let own = puts(&bob, &pv, "/his", &[], "1").await?;
        for s in [&alice, &tablet, &bob] {
            s.m.gets(w, &[hers.clone(), own.clone()]).await?;
        }
        let mut his = page(&bob, &pv).await?;
        let both = |p: &[&mut Page]| {
            [n("/hers"), n("/his")]
                .iter()
                .all(|path| p[0].kept(path).is_some())
        };
        shown(w, "both are shown", LONG, &mut [&mut his], both).await?;
        let pvs = std::slice::from_ref(&pv);
        rekey(w, LAPTOP, PHONE, pvs, Some(&*alice.m.n), async || {
            puts(&alice, &pv, "/hers", std::slice::from_ref(&hers), "2").await?;
            Ok(())
        })
        .await?;
        let held = u64::from(bob.m.n.standing(&pv)?.on_hold);
        w.measure("the collection was on hold", held, "times");
        shown(w, "what she wrote meanwhile", LONG, &mut [&mut his], |p| {
            p[0].kept(&n("/hers")).is_some_and(|(v, _)| v == "2")
        })
        .await?;
        w.sleep(Duration::from_secs(5)).await;
        his.pump();
        let gone = |t: &&Told| matches!(t, Told::Kept { value: None, .. });
        let gone: Vec<_> = his.told.iter().filter(gone).collect();
        ensure!(gone.is_empty(), "shown gone: {gone:?}");
        Ok(())
    })
}
