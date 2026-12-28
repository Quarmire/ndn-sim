//! Live data: who hears whom (`ch1`–`ch4`, `ch11`, `ch13`, `ch15`, `ch16`).

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;

use super::lv_kit::*;
use super::nt_kit::LONG;
use super::po_kit::{changed, person};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::live::{How, Told};
use crate::policy::Edit;
use crate::world::{Dev, Plan, World};

pub(super) const CH1: Case = live_case(
    "ch1",
    "Two people draw together",
    "Each sees the other's cursor, by the right device, in a sealed and in a plain collection.",
    || devices(&["bob"]),
    |w| {
        Box::pin(async move {
            let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
            for (id, readers) in [("sealed", Some(&["bob"][..])), ("plain", None)] {
                let pv = collection(w, &alice, id, &["bob"], readers, &[&alice, &bob]).await?;
                let (mut hers, mut his) = (page(&alice, &pv).await?, page(&bob, &pv).await?);
                let how = How::Latest;
                heard(w, &*alice.l, &pv, "/cursor/a", "a", how, &mut [&mut his]).await?;
                heard(w, &*bob.l, &pv, "/cursor/b", "b", how, &mut [&mut hers]).await?;
            }
            Ok(())
        })
    },
);

pub(super) const CH2: Case = live_case(
    "ch2",
    "A stranger takes no part, a reader only listens",
    "Carol, a stranger, is given no message in a sealed or a plain collection and can send none; \
     Dave, who may read, listens and cannot send.",
    || devices(&["bob", "carol", "dave"]),
    ch2,
);

fn ch2(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, carol, dave) = (
            side(w, LAPTOP).await?,
            side(w, CAROL).await?,
            side(w, DAVE).await?,
        );
        let all = [&alice, &carol, &dave];
        let how = How::Latest;
        for (id, readers) in [("sealed", Some(&["bob", "dave"][..])), ("plain", None)] {
            let pv = collection(w, &alice, id, &["bob"], readers, &all).await?;
            let mut hers = page(&alice, &pv).await?;
            let stranger = page(&carol, &pv).await;
            if readers.is_some() {
                let mut his = page(&dave, &pv).await?;
                heard(w, &*alice.l, &pv, "/a", "x", how, &mut [&mut his]).await?;
                let refused = stranger.err().map_or(Ok(()), Err);
                ensure!(refused_as(&refused, "AskOwner", 129), "Carol: {refused:?}");
            } else {
                // Anybody may read what is kept in a plain collection; live data is its members'.
                let mut stranger = stranger?;
                let mut both = [&mut stranger];
                unheard(w, &*alice.l, &pv, "x", Duration::from_secs(40), &mut both).await?;
            }
            for s in [&carol, &dave] {
                let word = Bytes::from_static(b"no");
                let sent = s.l.emit(&pv, &n("/b"), word, how).await;
                // A list that does not open to her does not say who takes part.
                let unknown = readers.is_some() && refused_as(&sent, "RetryLater", 128);
                let refused = refused_as(&sent, "AskOwner", 128);
                ensure!(refused || unknown, "{sent:?}");
                hers.pump();
                ensure!(hers.count(&s.l.device()) == 0, "she heard them");
            }
        }
        Ok(())
    })
}

pub(super) const CH3: Case = live_case(
    "ch3",
    "Somebody opens the page while another draws",
    "A joiner hears who sends already within two seconds, not at the sender's next announce.",
    || devices(&["bob"]),
    |w| {
        Box::pin(async move {
            let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
            let all = [&alice, &bob];
            let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
            let how = How::Latest;
            for i in 0..100 {
                let word = Bytes::from(format!("early#{i}"));
                alice.l.emit(&pv, &n("/a"), word, how).await?;
                w.sleep(EMIT_EVERY).await;
            }
            let mut his = page(&bob, &pv).await?;
            let took = heard(w, &*alice.l, &pv, "/a", "now", how, &mut [&mut his]).await?;
            ensure!(faulty(w) || took <= SOON, "after {took:?}");
            w.measure("a joiner's wait", took.as_millis() as u64, "ms");
            Ok(())
        })
    },
);

/// The counters a page was given of `device` at `path`, in the order they came.
fn counters(p: &Page, device: &Name, path: &Name) -> Vec<u64> {
    let read = |b: Bytes| std::str::from_utf8(&b).ok()?.parse().ok();
    p.live(device, path).into_iter().filter_map(read).collect()
}

fn rises(of: &[u64]) -> bool {
    of.windows(2).all(|w| w[0] < w[1])
}

pub(super) const CH4: Case = live_case(
    "ch4",
    "Four devices at sixty a second",
    "Each is given the other three's messages, each device's in order and by its name.",
    || devices(&["bob", "carol"]),
    ch4,
);

fn ch4(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut all = Vec::new();
        for d in [LAPTOP, PHONE, BOB, CAROL] {
            all.push(side(w, d).await?);
        }
        let each: Vec<&Side> = all.iter().collect();
        let people = ["bob", "carol"];
        let pv = collection(w, &all[0], "doc", &people, Some(&people), &each).await?;
        let mut pages = Vec::new();
        for s in &all {
            pages.push(page(s, &pv).await?);
        }
        for (i, s) in all.iter().enumerate() {
            let mut others: Vec<&mut Page> = (pages.iter_mut().enumerate())
                .filter(|(j, _)| *j != i)
                .map(|(_, p)| p)
                .collect();
            heard(w, &*s.l, &pv, "/first", "hello", How::Latest, &mut others).await?;
        }
        let path = |i: usize| n(&format!("/cursor/{i}"));
        for round in 0..180u64 {
            for (i, s) in all.iter().enumerate() {
                let word = Bytes::from(round.to_string());
                s.l.emit(&pv, &path(i), word, How::Latest).await?;
            }
            w.sleep(Duration::from_micros(16_667)).await;
            pages.iter_mut().for_each(Page::pump);
        }
        w.sleep(Duration::from_secs(1)).await;
        for (j, p) in pages.iter_mut().enumerate() {
            p.pump();
            for (i, s) in all.iter().enumerate().filter(|(i, _)| *i != j) {
                let got = counters(p, &s.l.device(), &path(i));
                ensure!(rises(&got), "{i} to {j} out of order: {got:?}");
                // Where frames come up to 400 ms late most are older than one that was given.
                let enough = got.len() >= 150 && got.last() == Some(&179);
                ensure!(
                    faulty(w) || enough,
                    "{i} to {j}: {} of 180, the last {:?}",
                    got.len(),
                    got.last()
                );
            }
        }
        Ok(())
    })
}

pub(super) const CH11: Case = live_case(
    "ch11",
    "Somebody is let in while she waits",
    "A new member hears the next emissions within two seconds of holding the change.",
    || devices(&["erin"]),
    |w| {
        Box::pin(async move {
            let (alice, erin) = (side(w, LAPTOP).await?, side(w, BOB).await?);
            let pv = collection(w, &alice, "doc", &[], None, &[&alice, &erin]).await?;
            let mut hers = page(&erin, &pv).await?;
            let mut waits = [&mut hers];
            unheard(
                w,
                &*alice.l,
                &pv,
                "early",
                Duration::from_secs(5),
                &mut waits,
            )
            .await?;
            let next = changed(&*alice.m.p, &pv, vec![Edit::Add(person("erin"))]).await?;
            erin.m.gets(w, std::slice::from_ref(&next)).await?;
            let took = heard(w, &*alice.l, &pv, "/a", "now", How::Latest, &mut waits).await?;
            ensure!(faulty(w) || took <= SOON, "after {took:?}");
            Ok(())
        })
    },
);

pub(super) const CH13: Case = live_case(
    "ch13",
    "Two programs of one phone",
    "Both of Bob's programs are heard at one path, the newest of each; one hears the other.",
    || devices(&["bob"]),
    ch13,
);

fn ch13(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let pv = collection(w, &alice, "doc", &["bob"], None, &[&alice, &bob]).await?;
        let other = bob.l.program().await?;
        let (mut hers, mut his) = (page(&alice, &pv).await?, page(&bob, &pv).await?);
        let how = How::Latest;
        heard(w, &*bob.l, &pv, "/p", "one", how, &mut [&mut hers]).await?;
        let mut both = [&mut hers, &mut his];
        heard(w, &*other, &pv, "/p", "two", how, &mut both).await?;
        // The second did not take the first's place.
        heard(w, &*bob.l, &pv, "/p", "again", how, &mut [&mut hers]).await?;
        let mut channels = BTreeMap::new();
        for t in &hers.told {
            if let Told::Live { bytes, channel, .. } = t {
                let word = String::from_utf8_lossy(bytes);
                let from = if word.starts_with("two") { 2 } else { 1 };
                channels.entry(from).or_insert(*channel);
            }
        }
        ensure!(
            channels.len() == 2 && channels[&1] != channels[&2],
            "{channels:?}"
        );
        Ok(())
    })
}

/// A person with a name about as long as one may be.
const LONG_PERSON: &str = "a-person-whose-name-is-as-long-as-a-name-people-really-type-can-get";

pub(super) const CH15: Case = live_case(
    "ch15",
    "The longest names",
    "A message at a path of 255 octets, in a collection of a person with a long name, arrives \
     whole; one octet more is refused, with what to do.",
    || {
        let mut p = Plan::new();
        p.access();
        p.member(LONG_PERSON, "laptop");
        p.member("bob", "phone");
        p
    },
    ch15,
);

fn ch15(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let all = [&alice, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let mut his = page(&bob, &pv).await?;
        // Each component has two octets of type and length.
        let longest = format!("/{}/{}", "x".repeat(126), "y".repeat(125));
        for how in [How::Latest, How::Reliable] {
            heard(w, &*alice.l, &pv, &longest, "whole", how, &mut [&mut his]).await?;
        }
        let over = n(&format!("{longest}z"));
        let sent = alice.l.emit(&pv, &over, Bytes::new(), How::Latest).await;
        ensure!(refused_as(&sent, "FixRequest", 128), "{sent:?}");
        Ok(())
    })
}

pub(super) const CH16: Case = live_case(
    "ch16",
    "A network that loses, repeats and reorders",
    "No older cursor is ever given after a newer one, and the last one arrives.",
    || {
        let mut p = devices(&["bob"]);
        let faults = ndn_sim::Faults::parse("drop=0.2,dup=0.2,delay=60,reorder=0.3");
        p.faults(faults.expect("a profile").with_seed(16));
        p
    },
    ch16,
);

fn ch16(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let pv = collection(w, &alice, "doc", &["bob"], None, &[&alice, &bob]).await?;
        let mut his = page(&bob, &pv).await?;
        heard(w, &*alice.l, &pv, "/a", "x", How::Latest, &mut [&mut his]).await?;
        let (path, device) = (n("/cursor"), alice.l.device());
        for i in 0..600u64 {
            let word = Bytes::from(i.to_string());
            alice.l.emit(&pv, &path, word, How::Latest).await?;
            w.sleep(Duration::from_millis(5)).await;
            his.pump();
        }
        let start = tokio::time::Instant::now();
        for i in 600u64.. {
            let word = Bytes::from(i.to_string());
            alice.l.emit(&pv, &path, word, How::Latest).await?;
            w.sleep(Duration::from_millis(500)).await;
            his.pump();
            let got = counters(&his, &device, &path);
            ensure!(rises(&got), "an old cursor after a new one: {got:?}");
            if got.last() == Some(&i) {
                return Ok(());
            }
            if start.elapsed() > LONG {
                break;
            }
        }
        Err(Failure::new("the last cursor never came"))
    })
}
