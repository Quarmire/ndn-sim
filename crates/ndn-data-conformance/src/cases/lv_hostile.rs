//! Live data among those who mean harm, and what the network between sees (`ch14`, `ch19`–`ch23`,
//! `ch25`).

use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;
use ndn_packet::Interest;
use tokio::time::Instant;

use super::frame_tap::{FrameTap, moved};
use super::lv_kit::*;
use super::nt_kit::keyword;
use super::po_kit::person;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::live::{How, PROVEN_WITHIN, Told, frame_at};
use crate::world::{Fwd, World};

/// The last sequence a page was given of `channel`.
fn last_seq(p: &Page, channel: u64) -> u64 {
    let of = |t: &Told| match t {
        Told::Live {
            channel: c, seq, ..
        } if *c == channel => Some(*seq),
        _ => None,
    };
    p.told.iter().filter_map(of).max().unwrap_or(0)
}

/// Whether `page` was told that `seq` of `device` is not proven.
fn retracted(p: &Page, device: &Name, seq: u64) -> bool {
    p.told.iter().any(|t| {
        matches!(t, Told::Retracted { device: d, from, to, .. }
            if d == device && (*from..=*to).contains(&seq))
    })
}

/// Carol, who passes Alice's frames on to Bob, seals `word` as Alice's, `ahead` sequences above what
/// Bob has; returns its sequence once Bob was given it, and when.
async fn forged(
    w: &World,
    (from, carol): (&Side, &Side),
    pv: &Name,
    his: &mut Page,
    ahead: u64,
    word: &str,
) -> Result<(u64, Instant), Failure> {
    let (path, alice) = (n("/forged"), &from.l.device());
    let (start, mut tries) = (Instant::now(), 0);
    loop {
        ensure!(
            start.elapsed() < Duration::from_secs(3_600),
            "Bob never took a forged frame: {:?}",
            his.notes()
        );
        if barred(w) {
            // One he held back was found out before he was given it.
            w.sleep(Duration::from_secs(1)).await;
            continue;
        }
        let Some(holder) = carol.l.holder(pv, alice, How::Latest) else {
            // It ended, and she asks again.
            w.sleep(EMIT_EVERY).await;
            continue;
        };
        his.pump();
        // Each time further ahead: the proofs may have gone on past what he was given.
        let seq = last_seq(his, holder.channel()) + ahead + tries;
        tries += 1;
        let frame = holder.message(seq, &path, word.as_bytes());
        w.net().relay_inject(BOB, frame, false).await?;
        for _ in 0..20 {
            w.sleep(Duration::from_millis(1)).await;
            his.pump();
            // One sent before may come only now.
            let given = |t: &Told| match t {
                Told::Live { bytes, seq, .. } if bytes == word => Some(*seq),
                _ => None,
            };
            if let Some(seq) = his.told.iter().find_map(given) {
                return Ok((seq, Instant::now()));
            }
        }
        // On a network that ended his session he has none to take it in.
        emits(&*from.l, pv, &n("/a"), "true", How::Latest).await?;
        w.sleep(EMIT_EVERY).await;
    }
}

/// Whether Bob's forwarder takes no channel frames of his link now.
fn barred(w: &World) -> bool {
    let faces = w.net().side_barred(Fwd::Device(BOB));
    faces.contains(&w.net().link_face(BOB))
}

/// What Carol can forge of Alice's channel, once she holds a session of it.
async fn holder_of(
    w: &World,
    carol: &Side,
    pv: &Name,
    alice: &Name,
) -> Result<Box<dyn crate::live::Forger>, Failure> {
    for _ in 0..3_000 {
        if let Some(holder) = carol.l.holder(pv, alice, How::Latest) {
            return Ok(holder);
        }
        w.sleep(EMIT_EVERY).await;
    }
    Err(Failure::new("Carol holds no session"))
}

/// Alice's laptop sends, Bob and Carol listen, and Carol holds her key like anybody who listens.
async fn listening(w: &World) -> Result<([Side; 3], Name, Page, Page), Failure> {
    let (alice, bob, carol) = (
        side(w, LAPTOP).await?,
        side(w, BOB).await?,
        side(w, CAROL).await?,
    );
    let all = [&alice, &bob, &carol];
    let list = ["bob", "carol"];
    let pv = collection(w, &alice, "doc", &["bob"], Some(&list), &all).await?;
    let (mut his, mut hers) = (page(&bob, &pv).await?, page(&carol, &pv).await?);
    let mut both = [&mut his, &mut hers];
    heard(w, &*alice.l, &pv, "/a", "true", How::Latest, &mut both).await?;
    Ok(([alice, bob, carol], pv, his, hers))
}

pub(super) const CH14: Case = live_case(
    "ch14",
    "A reader writes as somebody else",
    "A frame a member forged is taken back once the sender's next checkpoint reaches it, and its \
     link is barred; a checkpoint and a session she makes in the sender's name are refused.",
    || devices(&["bob", "carol"]),
    ch14,
);

fn ch14(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let ([alice, bob, carol], pv, mut his, _hers) = listening(w).await?;
        let from = alice.l.device();
        let (seq, at) = forged(w, (&alice, &carol), &pv, &mut his, 3, "forged").await?;
        // She goes on drawing: her checkpoints reach the forged sequence.
        while !retracted(&his, &from, seq) {
            let word = Bytes::from_static(b"on");
            alice.l.emit(&pv, &n("/a"), word, How::Latest).await?;
            w.sleep(Duration::from_millis(5)).await;
            his.pump();
            ensure!(at.elapsed() < Duration::from_secs(60), "never taken back");
        }
        let stood = at.elapsed();
        let most = PROVEN_WITHIN + Duration::from_millis(60);
        ensure!(faulty(w) || stood <= most, "it stood {stood:?}");
        ensure!(faulty(w) || barred(w), "its link is not barred");

        // The bar is lifted by itself.
        drop(his);
        let start = Instant::now();
        while barred(w) {
            w.sleep(Duration::from_secs(1)).await;
            ensure!(
                start.elapsed() < Duration::from_secs(900),
                "barred for ever"
            );
        }
        // A checkpoint she signs herself: it ends the session at once.
        let mut his = page(&bob, &pv).await?;
        heard(
            w,
            &*alice.l,
            &pv,
            "/a",
            "again",
            How::Latest,
            &mut [&mut his],
        )
        .await?;
        let ends = |t: &Told| matches!(t, Told::Ended(d, ..) if *d == from);
        let (told, start) = (his.told.len(), Instant::now());
        let mut holder = holder_of(w, &carol, &pv, &from).await?;
        while !his.told[told..].iter().any(ends) && !barred(w) {
            holder = holder_of(w, &carol, &pv, &from).await?;
            // Above what the proofs reached while nobody spoke.
            let next = last_seq(&his, holder.channel()) + 1_000;
            let frame = holder.checkpoint(next, 1, next, &[]);
            w.net().relay_inject(BOB, frame, true).await?;
            w.sleep(EMIT_EVERY).await;
            his.pump();
            ensure!(
                start.elapsed() <= SOON || faulty(w),
                "her checkpoint is taken"
            );
            // His session may have ended before, and an ask of his be lost.
            ensure!(start.elapsed() < Duration::from_secs(900), "it never ends");
        }
        // An answer in the sender's name, signed with her own key, under the name Bob asked.
        let tap = w.net().tap(&holder.sender()).await;
        let mut again = page(&bob, &pv).await?;
        w.sleep(SOON).await;
        for ask in tap.interests() {
            let of = Interest::decode(ask.clone()).map_err(|e| Failure::new(e.to_string()))?;
            let content = holder.session(&ask)?;
            let data = ndn_packet::encode::DataBuilder::new((*of.name).clone(), &content);
            let wire = carol.m.p.copied_key_signs(data).await?;
            w.net().poison(&of.name, wire).await;
        }
        again.pump();
        let of = |t: &&Told| matches!(t, Told::Live { bytes, .. } if bytes == "forged");
        ensure!(!again.told.iter().any(|t| of(&t)), "a forgery is shown");
        Ok(())
    })
}

pub(super) const CH19: Case = live_case(
    "ch19",
    "What a relay sees",
    "No path and no word of a message is in what crosses the relay; which devices ask is.",
    || devices(&["bob"]),
    ch19,
);

fn ch19(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let all = [&alice, &bob];
        let asks = w.net().tap(&person("alice")).await;
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let mut his = page(&bob, &pv).await?;
        let how = How::Latest;
        heard(
            w,
            &*alice.l,
            &pv,
            "/secretpath",
            "secretword",
            how,
            &mut [&mut his],
        )
        .await?;
        let tap = loop {
            let channel = his.told.iter().rev().find_map(|t| match t {
                Told::Live { channel, .. } => Some(*channel),
                _ => None,
            });
            // A session that ended left no route: the next one does.
            match FrameTap::on(w, channel.unwrap_or_default()) {
                Ok(tap) => break tap,
                Err(e) if !faulty(w) => return Err(e),
                Err(_) => {
                    his.told.clear();
                    let one = &mut [&mut his];
                    heard(w, &*alice.l, &pv, "/secretpath", "secretword", how, one).await?;
                }
            }
        };
        heard(
            w,
            &*alice.l,
            &pv,
            "/secretpath",
            "secretword2",
            how,
            &mut [&mut his],
        )
        .await?;
        let mut seen = tap.frames();
        ensure!(!seen.is_empty(), "the relay carried nothing");
        seen.extend(asks.interests());
        for wire in &seen {
            for secret in [&b"secretpath"[..], b"secretword"] {
                let shows = wire.windows(secret.len()).any(|at| at == secret);
                ensure!(!shows, "a relay reads {secret:?}");
            }
        }
        // Its components, as every name below it has them.
        let device = bob.l.device().encode_to_tlv().slice(2..);
        let names = |wire: &Bytes| wire.windows(device.len()).any(|at| at == device);
        let asked = (asks.interests().iter()).any(|i| {
            names(i)
                && Interest::decode(i.clone())
                    .is_ok_and(|i| i.name.components().contains(&keyword(b"chan")))
        });
        ensure!(asked, "an ask names its device; this one was not seen");
        Ok(())
    })
}

pub(super) const CH20: Case = live_case(
    "ch20",
    "Live data stays nowhere",
    "No content store and no device keeps a session or a message.",
    || devices(&["bob"]),
    ch20,
);

fn ch20(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, LAPTOP).await?, side(w, BOB).await?);
        let all = [&alice, &bob];
        let pv = collection(w, &alice, "doc", &["bob"], Some(&["bob"]), &all).await?;
        let mut his = page(&bob, &pv).await?;
        for how in [How::Latest, How::Reliable, How::Window] {
            heard(w, &*alice.l, &pv, "/a", "word", how, &mut [&mut his]).await?;
        }
        let mut names = w.net().cached().await;
        for s in all {
            names.extend(s.a.held(&Name::root()));
        }
        let live = |name: &&Name| name.components().contains(&keyword(b"chan"));
        let kept: Vec<_> = names.iter().filter(live).collect();
        ensure!(kept.is_empty(), "{kept:?}");
        Ok(())
    })
}

pub(super) const CH21: Case = live_case(
    "ch21",
    "Junk and frames sent again",
    "A frame that comes again is given once; a flood that does not open, and frames at the largest \
     sequences, silence nobody.",
    || devices(&["bob", "carol"]),
    ch21,
);

fn ch21(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let ([alice, _bob, carol], pv, mut his, _hers) = listening(w).await?;
        let (from, how) = (alice.l.device(), How::Latest);
        let holder = holder_of(w, &carol, &pv, &from).await?;
        let tap = FrameTap::on(w, holder.channel())?;
        heard(w, &*alice.l, &pv, "/a", "once", how, &mut [&mut his]).await?;
        let frames = tap.data();
        let frame = frames.last().ok_or_else(|| Failure::new("no frame"))?;
        for i in 0..2_000u64 {
            w.net().relay_inject(BOB, frame.clone(), false).await?;
            w.net()
                .relay_inject(BOB, moved(frame, 1 + i), false)
                .await?;
            if i % 100 == 0 {
                w.sleep(Duration::from_millis(1)).await;
            }
        }
        let largest = holder.message((1 << 62) - 2, &n("/far"), b"far");
        w.net().relay_inject(BOB, largest, false).await?;
        w.sleep(Duration::from_millis(100)).await;
        his.pump();
        let mut given = std::collections::HashSet::new();
        for t in &his.told {
            if let Told::Live { channel, seq, .. } = t {
                ensure!(given.insert((*channel, *seq)), "{seq} was given twice");
            }
        }
        ensure!(
            his.live(&from, &n("/far")).is_empty(),
            "the far one is given"
        );
        ensure!(frame_at(frame).is_some(), "the tap gives channel frames");
        let took = heard(w, &*alice.l, &pv, "/a", "after", how, &mut [&mut his]).await?;
        ensure!(faulty(w) || took <= SOON, "silenced for {took:?}");
        Ok(())
    })
}

pub(super) const CH22: Case = live_case(
    "ch22",
    "Two listeners behind one relay",
    "The sender's link carries each message once, however many listen.",
    || devices(&["bob", "carol"]),
    ch22,
);

fn ch22(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let ([alice, ..], pv, mut his, mut hers) = listening(w).await?;
        let out = |at| w.net().side_counts(at).frames_out;
        let before = (out(Fwd::Device(LAPTOP)), out(Fwd::Hub));
        for i in 0..200 {
            let word = Bytes::from(format!("{i}"));
            alice.l.emit(&pv, &n("/a"), word, How::Latest).await?;
            w.sleep(Duration::from_millis(20)).await;
        }
        w.sleep(Duration::from_secs(1)).await;
        his.pump();
        hers.pump();
        let sent = out(Fwd::Device(LAPTOP)) - before.0;
        let spread = out(Fwd::Hub) - before.1;
        // One frame a message and a checkpoint a period: not once for each listener.
        let once = (200..=460).contains(&sent) && spread * 10 >= sent * 18;
        ensure!(faulty(w) || once, "{sent} in, {spread} out");
        ensure!(sent <= 460, "her link carried {sent}");
        w.measure("frames on the sender's link", sent, "frames");
        Ok(())
    })
}

pub(super) const CH23: Case = live_case(
    "ch23",
    "A member who asks without pause",
    "Whoever asks for a channel again and again does not keep another from being answered.",
    || devices(&["bob", "mallory"]),
    ch23,
);

fn ch23(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, mallory) = (
            side(w, LAPTOP).await?,
            side(w, BOB).await?,
            side(w, CAROL).await?,
        );
        let all = [&alice, &bob, &mallory];
        let people = ["bob", "mallory"];
        let pv = collection(w, &alice, "doc", &people, None, &all).await?;
        let word = Bytes::from_static(b"x");
        alice.l.emit(&pv, &n("/a"), word, How::Latest).await?;
        let mut open = Vec::new();
        for _ in 0..200 {
            // Each page of a program that has none asks anew.
            open.clear();
            for _ in 0..5 {
                open.push(page(&mallory, &pv).await?);
            }
            w.sleep(Duration::from_millis(20)).await;
        }
        let mut his = page(&bob, &pv).await?;
        let took = heard(w, &*alice.l, &pv, "/a", "bob", How::Latest, &mut [&mut his]).await?;
        ensure!(faulty(w) || took <= SOON, "after {took:?}");
        Ok(())
    })
}

pub(super) const CH25: Case = live_case(
    "ch25",
    "Somebody holds back what would show her forgery",
    "A forged message above everything the sender's checkpoints reach is taken back after 3 s at \
     most, and the page never shows it afterwards.",
    || devices(&["bob", "carol"]),
    ch25,
);

fn ch25(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let ([alice, _bob, carol], pv, mut his, _hers) = listening(w).await?;
        let from = alice.l.device();
        // No checkpoint that comes covers it: as if each that would were held back.
        let (seq, at) = forged(w, (&alice, &carol), &pv, &mut his, 1_000, "forged").await?;
        while !retracted(&his, &from, seq) {
            w.sleep(Duration::from_millis(5)).await;
            his.pump();
            ensure!(at.elapsed() < Duration::from_secs(60), "never taken back");
        }
        let stood = at.elapsed();
        ensure!(stood <= Duration::from_millis(3_100), "it stood {stood:?}");
        let told = his.told.len();
        heard(
            w,
            &*alice.l,
            &pv,
            "/a",
            "after",
            How::Latest,
            &mut [&mut his],
        )
        .await?;
        // Another of her tries may land later: it has a sequence of its own.
        let again = |t: &Told| matches!(t, Told::Live { bytes, seq: s, .. } if bytes == "forged" && *s == seq);
        ensure!(!his.told[told..].iter().any(again), "shown again");
        Ok(())
    })
}
