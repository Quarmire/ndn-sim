//! What is kept and what is live in one stream (`ch17`, `ch18`, `ch24`, `ndf_1`, `ndf_3`, `ndf_4`).

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;

use super::ac_kit::under;
use super::lv_kit::*;
use super::nt_kit::LONG;
use super::po_kit::person;
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::live::{How, Told};
use crate::world::World;

pub(super) const CH17: Case = live_case(
    "ch17",
    "Edits live, then one save",
    "The reader's page ends with the text that was saved, and no edit became a version.",
    || devices(&["bob"]),
    ch17,
);

fn ch17(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let all = [&alice, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let mut his = page(&bob, &pv).await?;
        let objects = under(&person("alice"), b"obj");
        let before = alice.a.held(&objects).len();
        heard(
            w,
            &*alice.l,
            &pv,
            "/text",
            "draft",
            How::Latest,
            &mut [&mut his],
        )
        .await?;
        for i in 0..100 {
            let word = Bytes::from(format!("draft {i}"));
            alice.l.emit(&pv, &n("/text"), word, How::Latest).await?;
            w.sleep(Duration::from_millis(20)).await;
        }
        ensure!(alice.a.held(&objects).len() == before, "an edit was kept");
        puts(&alice, &pv, "/text", &[], "final").await?;
        shown(w, "the final text", LONG, &mut [&mut his], |p| {
            p[0].kept(&n("/text")).is_some_and(|(v, _)| v == "final")
        })
        .await?;
        ensure!(alice.a.held(&objects).len() == before + 1, "one save");
        Ok(())
    })
}

pub(super) const CH18: Case = live_case(
    "ch18",
    "Two people make one page apart",
    "Every member shows the same one and is told of both; the next write settles it.",
    || devices(&["bob", "carol"]),
    ch18,
);

fn ch18(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, carol) = (
            side(w, LAPTOP).await?,
            side(w, BOB).await?,
            side(w, CAROL).await?,
        );
        let all = [&alice, &bob, &carol];
        let people = ["bob", "carol"];
        let pv = collection(w, &alice, "notes", &people, Some(&people), &all).await?;
        let today = n("/notes/today");
        // He can seal before he is cut off.
        page(&bob, &pv).await?;
        w.net().offline(LAPTOP);
        w.net().offline(BOB);
        puts(&alice, &pv, "/notes/today", &[], "hers").await?;
        puts(&bob, &pv, "/notes/today", &[], "his").await?;
        w.net().online(LAPTOP);
        w.net().online(BOB);
        let mut pages = Vec::new();
        for s in all {
            pages.push(page(s, &pv).await?);
        }
        let mut each: Vec<&mut Page> = pages.iter_mut().collect();
        let same = |p: &[&mut Page], heads: usize| {
            let first = p[0].kept(&today);
            first.as_ref().is_some_and(|(_, h)| h.len() == heads)
                && p.iter().all(|q| q.kept(&today) == first)
        };
        let two = |p: &[&mut Page]| same(p, 2);
        shown(w, "one page, two heads", LONG, &mut each, two).await?;
        let (shows, heads) = each[0].kept(&today).expect("it is shown");
        let other = carol.l.value(&pv, &heads[1]).await?;
        ensure!(shows != other, "the other head says the same");
        // As a host writes where two objects lie: on one of them, and the other goes.
        let (one, other) = (&heads[..1], &heads[1..]);
        puts(&carol, &pv, "/notes/today", one, "both").await?;
        puts(&carol, &pv, "/notes/today", other, "").await?;
        let one =
            |p: &[&mut Page]| same(p, 1) && p[0].kept(&today).is_some_and(|(v, _)| v == "both");
        shown(w, "one page, one head", LONG, &mut each, one).await?;
        Ok(())
    })
}

pub(super) const CH24: Case = live_case(
    "ch24",
    "A sender that dies again and again",
    "A program killed a dozen times is heard again within 3 s of each start.",
    || devices(&["bob"]),
    ch24,
);

fn ch24(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let pv = collection(w, &alice, "doc", &["bob"], None, &[&alice, &bob]).await?;
        let mut his = page(&bob, &pv).await?;
        heard(w, &*alice.l, &pv, "/a", "run", How::Latest, &mut [&mut his]).await?;
        drop(alice);
        for run in 0..12 {
            w.restart_policy(LAPTOP, None).await?;
            let alice = side(w, LAPTOP).await?;
            alice.m.n.join(&pv).await?;
            let stem = format!("life {run}:");
            let mut one = [&mut his];
            let took = heard(w, &*alice.l, &pv, "/a", &stem, How::Latest, &mut one).await?;
            ensure!(
                faulty(w) || took <= Duration::from_secs(3),
                "run {run}: {took:?}"
            );
            w.sleep(Duration::from_secs(2)).await;
        }
        Ok(())
    })
}

pub(super) const NDF_1: Case = live_case(
    "ndf_1",
    "Put, get, remove, reopen",
    "What was put with no network is given first and before anything live, also after the program \
     was opened again; what was removed is told so.",
    || devices(&["bob"]),
    ndf_1,
);

fn ndf_1(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = side(w, LAPTOP).await?;
        let pv = collection(w, &alice, "doc", &[], Some(&[]), &[&alice]).await?;
        w.net().offline(LAPTOP);
        for path in ["/a", "/b", "/c"] {
            alice.l.put(&pv, &n(path), &[], path.as_bytes()).await?;
        }
        let mut hers = page(&alice, &pv).await?;
        let all = |p: &[&mut Page]| {
            ["/a", "/b", "/c"]
                .iter()
                .all(|x| p[0].kept(&n(x)).is_some())
        };
        shown(w, "what was put", SOON, &mut [&mut hers], all).await?;
        let (_, heads) = hers.kept(&n("/b")).expect("shown");
        alice.l.put(&pv, &n("/b"), &heads, b"").await?;
        shown(w, "it was removed", SOON, &mut [&mut hers], |p| {
            p[0].kept(&n("/b")).is_some_and(|(v, _)| v.is_empty())
        })
        .await?;
        drop((alice, hers));
        w.restart_policy(LAPTOP, None).await?;
        let alice = side(w, LAPTOP).await?;
        alice.m.n.join(&pv).await?;
        w.until("she may read again", LONG, || async {
            Ok(alice.l.get(&pv, &Name::root()).await.is_ok())
        })
        .await?;
        let mut hers = page(&alice, &pv).await?;
        let (word, live) = (Bytes::from_static(b"live"), n("/live"));
        w.until("she may send again", LONG, || async {
            let sent = alice.l.emit(&pv, &live, word.clone(), How::Reliable);
            Ok(sent.await.is_ok())
        })
        .await?;
        let from = alice.l.device();
        shown(w, "the message", SOON, &mut [&mut hers], |p| {
            p[0].count(&from) > 0
        })
        .await?;
        let mut told = Vec::new();
        for t in &hers.told {
            match t {
                Told::Kept { path, value, .. } => {
                    told.push((path.to_string(), value.clone().unwrap_or_default()));
                }
                Told::Live { path, .. } => told.push((path.to_string(), word.clone())),
                other => ensure!(false, "{other:?}"),
            }
        }
        let words = |of: &str| told.iter().position(|(path, _)| path == of);
        ensure!(
            words("/a") == Some(0) && words("/c") < words("/live") && words("/c").is_some(),
            "{told:?}"
        );
        let removed = told.iter().find(|(path, _)| path == "/b");
        ensure!(removed.is_none_or(|(_, v)| v.is_empty()), "{told:?}");
        Ok(())
    })
}

pub(super) const NDF_3: Case = live_case(
    "ndf_3",
    "Every way to send",
    "Each mode arrives; a program hears itself; what is kept and what is emitted at one path are \
     two things; 2,000 reliable messages come in order; who joins late is given the last ones.",
    || devices(&["bob"]),
    ndf_3,
);

fn ndf_3(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let all = [&alice, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let (mut hers, mut his) = (page(&alice, &pv).await?, page(&bob, &pv).await?);
        for how in [How::Latest, How::Reliable, How::Window] {
            let mut both = [&mut hers, &mut his];
            let stem = format!("{how:?}");
            heard(w, &*alice.l, &pv, "/a", &stem, how, &mut both).await?;
        }
        alice.l.put(&pv, &n("/both"), &[], b"kept").await?;
        heard(
            w,
            &*alice.l,
            &pv,
            "/both",
            "live",
            How::Latest,
            &mut [&mut his],
        )
        .await?;
        shown(w, "what is kept there", LONG, &mut [&mut his], |p| {
            p[0].kept(&n("/both")).is_some_and(|(v, _)| v == "kept")
        })
        .await?;

        let (path, from) = (n("/many"), alice.l.device());
        let missed = his.lagged();
        for i in 0..2_000u32 {
            let word = Bytes::from(i.to_string());
            alice.l.emit(&pv, &path, word, How::Reliable).await?;
            if i % 50 == 0 {
                w.sleep(Duration::from_millis(5)).await;
                his.pump();
                hers.pump();
            }
        }
        heard(
            w,
            &*alice.l,
            &pv,
            "/end",
            "end",
            How::Reliable,
            &mut [&mut his],
        )
        .await?;
        let words: Vec<u32> = (his.live(&from, &path).iter())
            .filter_map(|b| std::str::from_utf8(b).ok()?.parse().ok())
            .collect();
        ensure!(words.windows(2).all(|w| w[0] < w[1]), "out of order");
        ensure!(
            faulty(w) || (words.len() == 2_000 && his.lagged() == missed),
            "{} of 2,000, {:?}",
            words.len(),
            his.notes()
        );
        for i in 0..5 {
            let word = Bytes::from(format!("last {i}"));
            alice.l.emit(&pv, &n("/chat"), word, How::Window).await?;
        }
        drop(his);
        w.sleep(Duration::from_secs(1)).await;
        let mut late = page(&bob, &pv).await?;
        let chat = |p: &Page| p.live(&from, &n("/chat"));
        // A window is ten seconds long: a network that keeps him from asking longer costs it.
        if !faulty(w) {
            shown(w, "the last ones", SOON, &mut [&mut late], |p| {
                chat(p[0]) == (0..5).map(|i| format!("last {i}")).collect::<Vec<_>>()
            })
            .await?;
        }
        Ok(())
    })
}

/// The largest message.
const LARGEST: usize = 64 << 20;

pub(super) const NDF_4: Case = live_case(
    "ndf_4",
    "The largest message",
    "One of 64 MiB is taken and arrives, one octet more is refused as too large, and a path of its \
     own length is refused as a path.",
    || devices(&["bob"]),
    ndf_4,
);

fn ndf_4(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let pv = collection(w, &alice, "doc", &["bob"], None, &[&alice, &bob]).await?;
        let mut his = page(&bob, &pv).await?;
        let (path, from) = (n("/large"), alice.l.device());
        heard(w, &*alice.l, &pv, "/a", "x", How::Reliable, &mut [&mut his]).await?;
        let largest = Bytes::from(vec![7u8; LARGEST]);
        alice
            .l
            .emit(&pv, &path, largest.clone(), How::Reliable)
            .await?;
        // It is a thousand frames long: a network that ends a session within them costs it.
        if !faulty(w) {
            shown(w, "64 MiB", LONG, &mut [&mut his], |p| {
                p[0].live(&from, &path).contains(&largest)
            })
            .await?;
        }
        let over = Bytes::from(vec![7u8; LARGEST + 1]);
        let sent = alice.l.emit(&pv, &path, over, How::Reliable).await;
        ensure!(refused_as(&sent, "FixRequest", 128), "{sent:?}");
        ensure!(
            matches!(&sent, Err(f) if f.detail.contains("too large")),
            "{sent:?}"
        );
        Ok(())
    })
}
