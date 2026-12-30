//! What the live cases share (stage 6): devices with all of the data core and their live data, a
//! collection they follow, a page that keeps what its stream told, and a sender that emits until
//! those who listen have it.
//!
//! A `Latest` message is lost on a faulty network, by contract: a case never waits for one, it emits
//! again, a new value, as a host does that wants to be seen.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_heap::Name;
use tokio::time::Instant;

use super::nt_kit::{LONG, Member, member};
use super::po_kit::person;
use crate::access::{Access, Reading};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::live::{How, Live, LiveItems, Told};
use crate::world::{Dev, Plan, World};

/// How often a sender emits again.
pub(super) const EMIT_EVERY: Duration = Duration::from_millis(100);

/// How long a listener on a network that loses nothing waits for a sender it can hear.
pub(super) const SOON: Duration = Duration::from_secs(2);

/// A device of the case with everything it runs.
#[derive(Clone)]
pub(super) struct Side {
    pub m: Member,
    pub a: Arc<dyn Access>,
    pub l: Arc<dyn Live>,
}

pub(super) async fn side(w: &World, d: Dev) -> Result<Side, Failure> {
    Ok(Side {
        a: w.access(d).await?,
        m: member(w, d).await?,
        l: w.live(d).await?,
    })
}

pub(super) fn n(path: &str) -> Name {
    path.parse().expect("a path of the case")
}

/// Whether this run's network loses, repeats or reorders packets.
pub(super) fn faulty(w: &World) -> bool {
    w.net().faults().is_some()
}

/// `owner`'s collection `id` with `writers`, and `readers` if it is sealed; everyone of `all` follows
/// it until its policy is in force there. Returns the policy version.
pub(super) async fn collection(
    w: &World,
    owner: &Side,
    id: &str,
    writers: &[&str],
    readers: Option<&[&str]>,
    all: &[&Side],
) -> Result<Name, Failure> {
    let writers: Vec<Name> = writers.iter().map(|p| person(p)).collect();
    let mut pv = match readers {
        Some(_) => owner.m.p.create_shared(id, &writers).await?,
        None => owner.m.p.create(id, &writers).await?,
    };
    owner.m.p.refresh().await?;
    if let Some(readers) = readers {
        let readers: Vec<_> = (readers.iter())
            .map(|p| (person(p), Reading::Now))
            .collect();
        let made = owner.a.create_list(&pv, &readers).await?;
        ensure!(made.pending.is_empty(), "no key for {:?}", made.pending);
        pv = made.policy;
    }
    for s in all {
        s.m.follows(w, &pv).await?;
    }
    Ok(pv)
}

/// Somebody's stream of a whole collection, and what it told so far.
pub(super) struct Page {
    items: Box<dyn LiveItems>,
    pub told: Vec<Told>,
}

pub(super) async fn page(s: &Side, pv: &Name) -> Result<Page, Failure> {
    page_of(&*s.l, pv).await
}

/// As a host opens a page: again while it is not known yet whether this person may read.
pub(super) async fn page_of(l: &dyn Live, pv: &Name) -> Result<Page, Failure> {
    let items = later(async || l.get(pv, &Name::root()).await).await?;
    Ok(Page {
        items,
        told: Vec::new(),
    })
}

/// What `act` comes to, made again every 100 ms while the answer is to try later, or the key to the
/// list is on its way.
async fn later<T>(act: impl AsyncFn() -> Result<T, Failure>) -> Result<T, Failure> {
    let start = Instant::now();
    loop {
        match act().await {
            Err(e)
                if (e.next == Some("RetryLater") || e.kind_is("SealNotAReader"))
                    && start.elapsed() < LONG =>
            {
                tokio::time::sleep(EMIT_EVERY).await;
            }
            done => return done,
        }
    }
}

/// `s` keeps `value` at `path`, once it can.
pub(super) async fn puts(
    s: &Side,
    pv: &Name,
    path: &str,
    parents: &[Name],
    value: &str,
) -> Result<Name, Failure> {
    let path = n(path);
    later(async || s.l.put(pv, &path, parents, value.as_bytes()).await).await
}

/// `l` emits `word` at `path`, once it can.
pub(super) async fn emits(
    l: &dyn Live,
    pv: &Name,
    path: &Name,
    word: impl Into<Bytes>,
    how: How,
) -> Result<(), Failure> {
    let word = word.into();
    later(async || l.emit(pv, path, word.clone(), how).await).await
}

impl Page {
    pub(super) fn pump(&mut self) {
        self.told.extend(self.items.drain());
    }

    /// The messages of `device` at `path`, in order.
    pub(super) fn live(&self, device: &Name, path: &Name) -> Vec<Bytes> {
        let of = |t: &Told| match t {
            Told::Live {
                path: p,
                bytes,
                device: d,
                ..
            } if p == path && d == device => Some(bytes.clone()),
            _ => None,
        };
        self.told.iter().filter_map(of).collect()
    }

    /// How many messages of `device` came, anywhere.
    pub(super) fn count(&self, device: &Name) -> usize {
        let of = |t: &&Told| matches!(t, Told::Live { device: d, .. } if d == device);
        self.told.iter().filter(of).count()
    }

    /// What stands at `path` as this page shows it, with its heads.
    pub(super) fn kept(&self, path: &Name) -> Option<(Bytes, Vec<Name>)> {
        let mut last = None;
        for t in &self.told {
            if let Told::Kept {
                path: p,
                value,
                heads,
                ..
            } = t
                && p == path
            {
                last = value.clone().map(|v| (v, heads.clone()));
            }
        }
        last
    }

    /// How many messages the page was told it missed.
    pub(super) fn lagged(&self) -> u64 {
        let of = |t: &Told| match t {
            Told::Lagged(n) => *n,
            _ => 0,
        };
        self.told.iter().map(of).sum()
    }

    /// What it was told, without the messages: for a failure to say.
    pub(super) fn notes(&self) -> Vec<&Told> {
        let note = |t: &&Told| !matches!(t, Told::Live { .. } | Told::Kept { .. });
        self.told.iter().filter(note).collect()
    }
}

/// Wait until `done` says so of `pages`, read again every 10 ms, for at most `limit`. How long it
/// took.
pub(super) async fn shown(
    w: &World,
    what: &str,
    limit: Duration,
    pages: &mut [&mut Page],
    mut done: impl FnMut(&[&mut Page]) -> bool,
) -> Result<Duration, Failure> {
    let start = Instant::now();
    loop {
        pages.iter_mut().for_each(|p| p.pump());
        if done(pages) {
            return Ok(start.elapsed());
        }
        if start.elapsed() >= limit {
            let notes: Vec<_> = pages.iter().map(|p| p.notes()).collect();
            return Err(Failure::new(format!(
                "not within {limit:?}: {what}; the pages were told {notes:?}"
            )));
        }
        w.sleep(Duration::from_millis(10)).await;
    }
}

/// `from` emits at `path` a new value of `stem` every [`EMIT_EVERY`] until each of `pages` was given
/// one that was emitted since the call. How long it took.
pub(super) async fn heard(
    w: &World,
    from: &dyn Live,
    pv: &Name,
    path: &str,
    stem: &str,
    how: How,
    pages: &mut [&mut Page],
) -> Result<Duration, Failure> {
    let (start, path, device) = (Instant::now(), n(path), from.device());
    let mut round = 0;
    loop {
        emits(from, pv, &path, format!("{stem}#{round}"), how).await?;
        round += 1;
        w.sleep(EMIT_EVERY).await;
        pages.iter_mut().for_each(|p| p.pump());
        let has = |p: &&mut Page| {
            let live = p.live(&device, &path);
            live.iter().any(|b| b.starts_with(stem.as_bytes()))
        };
        if pages.iter().all(has) {
            return Ok(start.elapsed());
        }
        ensure!(
            start.elapsed() < LONG,
            "after {round} emissions of {device} at {path} not every page had {stem:?}: {:?}",
            pages.iter().map(|p| p.notes()).collect::<Vec<_>>()
        );
    }
}

/// For `long` `from` goes on emitting `stem`, and none of `pages` is given a word of it.
pub(super) async fn unheard(
    w: &World,
    from: &dyn Live,
    pv: &Name,
    stem: &str,
    long: Duration,
    pages: &mut [&mut Page],
) -> Result<(), Failure> {
    let (start, path) = (Instant::now(), n("/unheard"));
    while start.elapsed() < long {
        emits(from, pv, &path, stem.to_owned(), How::Latest).await?;
        w.sleep(EMIT_EVERY).await;
        for p in pages.iter_mut() {
            p.pump();
            let given = p.live(&from.device(), &path);
            ensure!(given.is_empty(), "a page was given {given:?}");
        }
    }
    Ok(())
}

/// Whether `done` was refused with this next step and number.
pub(super) fn refused_as<T: std::fmt::Debug>(
    done: &Result<T, Failure>,
    next: &str,
    number: u8,
) -> bool {
    let says = format!("refused {next} {number}:");
    matches!(done, Err(f) if f.detail.contains(&says))
}

/// A case of live data as its row in the table.
pub(super) const fn live_case(
    id: &'static str,
    title: &'static str,
    guards: &'static str,
    plan: fn() -> Plan,
    run: fn(&World) -> CaseFuture<'_>,
) -> Case {
    Case {
        id,
        title,
        slice: 9,
        needs: &[Feature::Live],
        model: &["M5"],
        guards,
        budget: Duration::from_secs(7_200),
        plan,
        run,
    }
}

/// Alice's laptop and phone, and one phone each for `others`: every person with a key to read with.
pub(super) fn devices(others: &[&str]) -> Plan {
    let mut p = Plan::new();
    p.access();
    p.member("alice", "laptop");
    p.member("alice", "phone");
    for who in others {
        p.member(who, "phone");
    }
    p
}

pub(super) const LAPTOP: Dev = Dev(0);
pub(super) const PHONE: Dev = Dev(1);
/// The first of the others.
pub(super) const BOB: Dev = Dev(2);
pub(super) const CAROL: Dev = Dev(3);
pub(super) const DAVE: Dev = Dev(4);
