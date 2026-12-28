//! Joining by a code with devices that die, a store from the past, and somebody who means harm
//! (`jn4`, `jn5`, `jn9`, `jn10`, `jn12`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Connection, EngineAppExt};
use ndn_heap::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Interest};
use tokio::time::Instant;

use super::jn_kit::*;
use super::nt_kit::{LONG, keyword};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::join::{CodeIs, CodeOffer};
use crate::world::{Dev, World};

const HER: Dev = Dev(0);
const HIS: Dev = Dev(1);

/// How many times a device dies during one join.
const KILLS: u32 = 6;

/// Somewhere between the first packet of a join and its end.
fn somewhen() -> Duration {
    Duration::from_micros(fastrand::u64(0..400_000))
}

/// `f`, given up after `most`.
async fn within<T>(most: Duration, f: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(most, f).await.ok()
}

/// Bob is a writer and a reader of the collection, once, and the code is his.
async fn in_once(alice: &Side, pv: &Name, id: &[u8; 16]) -> Result<(), Failure> {
    let m = alice.m.p.members(pv).await?;
    let him = m.writers.iter().filter(|x| **x == BOB.name()).count();
    ensure!(him == 1 && m.writers.len() <= 2, "the members are {m:?}");
    let r = alice.a.readers(pv).await?;
    ensure!(r.agreed.contains(&BOB.name()), "the readers are {r:?}");
    let is = became(alice, id);
    ensure!(is == Some(CodeIs::Used(BOB.name())), "the code is {is:?}");
    Ok(())
}

pub(super) const JN4: Case = join_case(
    "jn4",
    "Alice's laptop dies while Bob joins",
    "However often it dies, by a kill or a power cut, the same code lets him in, and once.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    jn4,
);

fn jn4(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (mut alice, bob) = (side(w, HER).await?, side(w, HIS).await?);
        let (pv, before) = collection(w, &alice, "before").await?;
        w.sleep(Duration::from_secs(1)).await;
        let made = code(&alice, &pv).await?;
        let mut done = None;
        for kill in 0..KILLS {
            let (bobs, killed) = tokio::join!(
                within(Duration::from_secs(5), bob.j.join(&made.text)),
                async {
                    w.sleep(somewhen()).await;
                    restarted(w, HER, kill % 2 == 1, Some(&pv)).await
                }
            );
            alice = killed?;
            match bobs {
                Some(Err(e)) if !e.retry_later() => return Err(e),
                Some(Ok(j)) => done = Some(j),
                _ => {}
            }
        }
        let joined = match done {
            Some(j) => j,
            None => patient(w, &bob, &made.text).await?,
        };
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await?;
        gets(w, &bob, &before, "before").await?;
        in_once(&alice, &pv, &made.id).await
    })
}

/// `s` joins by `text`, and does as told as often as it is told "later".
async fn patient(w: &World, s: &Side, text: &str) -> Result<crate::join::JoinedRead, Failure> {
    let start = Instant::now();
    loop {
        match s.j.join(text).await {
            Err(e) if e.retry_later() && start.elapsed() < LONG => {
                w.sleep(Duration::from_secs(1)).await;
            }
            done => return done,
        }
    }
}

pub(super) const JN5: Case = join_case(
    "jn5",
    "Bob's phone dies while he joins",
    "However often it dies, by a kill or a power cut, the same code lets him in, and once.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone")]),
    jn5,
);

fn jn5(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, mut bob) = (side(w, HER).await?, side(w, HIS).await?);
        let (pv, before) = collection(w, &alice, "before").await?;
        let made = code(&alice, &pv).await?;
        for kill in 0..KILLS {
            // The answer of a dead process reaches nobody.
            let _ = within(somewhen(), bob.j.join(&made.text)).await;
            bob = restarted(w, HIS, kill % 2 == 1, None).await?;
        }
        let joined = patient(w, &bob, &made.text).await?;
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await?;
        gets(w, &bob, &before, "before").await?;
        in_once(&alice, &pv, &made.id).await?;

        // It knows after a restart what it was let into, with no code and nobody telling it.
        let bob = restarted(w, HIS, true, None).await?;
        ensure!(
            bob.j.joined().0 == 1,
            "after a power cut Bob has {:?}",
            bob.j.joined()
        );
        let later = writes(&alice, &joined.policy, "later").await?;
        bob.m.n.join(&joined.policy).await?;
        gets(w, &bob, &later, "later").await
    })
}

pub(super) const JN9: Case = join_case(
    "jn9",
    "Mallory was let go and has a code",
    "An ordinary code never lets back in somebody let go, and both sides are told so; a code made \
     for her does, and for nobody else.",
    || devices(&[(ALICE, "laptop"), (MALLORY, "phone"), (BOB, "phone")]),
    jn9,
);

fn jn9(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, mallory, bob) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
        );
        let (pv, _) = collection(w, &alice, "before").await?;
        let joined = joins(w, &mallory, &code(&alice, &pv).await?.text).await?;
        let hers = writes(&mallory, &joined.policy, "hers").await?;
        gets(w, &alice, &hers, "hers").await?;
        alice.m.p.refresh().await?;
        let gone = alice.a.let_go(&pv, &MALLORY.name(), &[hers]).await?;
        mallory.m.gets(w, std::slice::from_ref(&gone)).await?;

        let made = code(&alice, &pv).await?;
        refused(w, &mallory, &made.text, "AskInviter", 165).await?;
        let of = alice.j.codes().into_iter().find(|c| c.id == made.id);
        let of = of.ok_or_else(|| Failure::new("the code is gone"))?;
        ensure!(
            of.is == CodeIs::Open && matches!(of.waiting, Some(("AskInviter", 165, _))),
            "Alice sees {of:?}"
        );
        let m = alice.m.p.members(&pv).await?;
        ensure!(!m.writers.contains(&MALLORY.name()), "she is in: {m:?}");

        let back = CodeOffer {
            readmit: Some(MALLORY.name()),
            ..CodeOffer::default()
        };
        let back = alice.j.invite(&pv, back).await?;
        refused(w, &bob, &back.text, "AskInviter", 166).await?;
        let joined = joins(w, &mallory, &back.text).await?;
        let hers = writes(&mallory, &joined.policy, "again").await?;
        gets(w, &alice, &hers, "again").await?;
        // The ordinary one is still good for somebody else.
        joins(w, &bob, &made.text).await.map(|_| ())
    })
}

/// Whether `needle` lies anywhere in `hay`.
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|x| x == needle)
}

/// What Mallory does with the asks and answers she sees.
struct Hostile {
    /// Every ask she saw, whole.
    asks: Arc<Mutex<Vec<Bytes>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Hostile {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `ask` with one octet of what it carries changed at `at`, under the name such an ask has.
fn altered(ask: &Interest, at: usize) -> Option<Bytes> {
    let mut params = ask.app_parameters()?.to_vec();
    let at = at % params.len();
    params[at] ^= 1;
    let c = ask.name.components();
    let prefix = Name::from_components(c[..c.len() - 1].iter().cloned());
    Some(InterestBuilder::new(prefix).app_parameters(params).build())
}

pub(super) const JN10: Case = join_case(
    "jn10",
    "Mallory on the path records, repeats and changes everything",
    "Without the code she is never in, she learns neither who joins nor the secret, and what she \
     puts in the way costs time alone.",
    || devices(&[(ALICE, "laptop"), (BOB, "phone"), (MALLORY, "phone")]),
    jn10,
);

fn jn10(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob) = (side(w, Dev(0)).await?, side(w, Dev(1)).await?);
        let (pv, _) = collection(w, &alice, "before").await?;
        let made = code(&alice, &pv).await?;
        let intro = alice.j.device().append_component(keyword(b"intro"));

        // She hears each ask at the relay, and sends it on changed before Alice may answer it.
        let hub = w.net().fabric().engine_of(ndn_sim::NodeId(0));
        let hub = hub.ok_or_else(|| Failure::new("no relay"))?;
        let tap = w.net().tap(&intro).await;
        let hers = w.net().app_face(Dev(2));
        let asks: Arc<Mutex<Vec<Bytes>>> = Arc::default();
        let (seen, from) = (Arc::clone(&asks), Arc::clone(&hers));
        let hostile = Hostile {
            task: tokio::spawn(async move {
                let mut done = 0;
                let mut own = std::collections::HashSet::new();
                loop {
                    let all = tap.interests();
                    for wire in &all[done..] {
                        let Ok(ask) = Interest::decode(wire.clone()) else {
                            continue;
                        };
                        if own.contains(&*ask.name) {
                            continue;
                        }
                        seen.lock().expect("her lock").push(wire.clone());
                        for _ in 0..3 {
                            if let Some(other) = altered(&ask, fastrand::usize(..)) {
                                let name =
                                    Interest::decode(other.clone()).map(|i| (*i.name).clone());
                                own.extend(name);
                                let _ = from.send(other).await;
                            }
                        }
                    }
                    done = all.len();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }),
            asks,
        };

        // First Alice is out of reach, and what answers is Mallory: a packet of her own, and one
        // of Alice's for another ask.
        w.net().offline(Dev(0));
        let forger = hub.app_face(tokio_util::sync::CancellationToken::new());
        let forger: Arc<dyn Connection> = forger.connection;
        forger
            .register_prefix(&intro)
            .await
            .map_err(|e| Failure::new(format!("the relay took no route: {e}")))?;
        let answering = tokio::spawn(async move {
            while let Some(wire) = forger.recv().await {
                if let Ok(ask) = Interest::decode(wire) {
                    let forged =
                        ndn_packet::encode::DataBuilder::new((*ask.name).clone(), &[7u8; 300]);
                    let _ = forger.send(forged.sign_digest_sha256()).await;
                }
            }
        });
        let done = bob.j.join(&made.text).await;
        answering.abort();
        ensure!(
            matches!(&done, Err(e) if e.retry_later() || said(&done, "AskInviter", 163)),
            "from Mallory's answers Bob got {done:?}"
        );
        ensure!(bob.j.joined().0 == 0, "Bob thinks he is in");
        let first = hostile.asks.lock().expect("her lock").len();
        ensure!(first > 0, "she saw no ask");

        // Alice is back: the asks from before, and changed ones, reach her first.
        w.net().online(Dev(0));
        let before = hostile.asks.lock().expect("her lock").clone();
        for ask in &before {
            let _ = hers.send(ask.clone()).await;
        }
        w.sleep(Duration::from_secs(1)).await;
        let m = alice.m.p.members(&pv).await?;
        ensure!(!m.writers.contains(&MALLORY.name()), "Mallory is in: {m:?}");
        let joined = patient(w, &bob, &made.text).await?;
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await?;

        // Repeated once the code is used, they change nothing; an answer she gets says nothing.
        w.net().forget_cached(&intro).await;
        let asks = hostile.asks.lock().expect("her lock").clone();
        let mut answers = Vec::new();
        for ask in &asks {
            let _ = hers.send(ask.clone()).await;
        }
        let until = Instant::now() + Duration::from_secs(10);
        while let Ok(Some(wire)) = tokio::time::timeout_at(until, hers.recv()).await {
            if Data::decode(wire.clone()).is_ok() {
                answers.push(wire);
            }
        }
        let secret = ndn_pair_code::ShortCode::parse(&made.text, false)
            .map_err(|e| Failure::new(format!("no short code: {e}")))?
            .secret;
        let bobs = BOB.name();
        let hash = bobs.components().last().expect("a name").value.clone();
        for wire in asks.iter().chain(&answers) {
            ensure!(
                !holds(wire, &hash) && !holds(wire, &secret[..]),
                "a packet on the path names Bob, or holds the secret: {wire:?}"
            );
        }
        in_once(&alice, &pv, &made.id).await?;
        ensure!(
            alice.j.codes().len() == 1,
            "Alice has {:?}",
            alice.j.codes()
        );
        Ok(())
    })
}

pub(super) const JN12: Case = join_case(
    "jn12",
    "A used code, and a laptop put back to before",
    "A device restored from a backup can't know its code was used, so a second person gets in by it: \
     the owner sees them by name, among the codes and among the members, and lets them go.",
    || {
        devices(&[
            (ALICE, "laptop"),
            (BOB, "phone"),
            (DAVE, "phone"),
            (CAROL, "phone"),
        ])
    },
    jn12,
);

fn jn12(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let (alice, bob, dave, carol) = (
            side(w, Dev(0)).await?,
            side(w, Dev(1)).await?,
            side(w, Dev(2)).await?,
            side(w, Dev(3)).await?,
        );
        let (pv, _) = collection(w, &alice, "before").await?;
        // Somebody the backup knows: whom to ask for what came after it.
        let joined = joins(w, &carol, &code(&alice, &pv).await?.text).await?;
        let hers = writes(&carol, &joined.policy, "Carol's").await?;
        gets(w, &alice, &hers, "Carol's").await?;
        let made = code(&alice, &pv).await?;
        alice.m.n.announced(&pv).await?;
        let old = w.policy_image(Dev(0)).await?;
        let joined = joins(w, &bob, &made.text).await?;
        let his = writes(&bob, &joined.policy, "Bob's").await?;
        gets(w, &alice, &his, "Bob's").await?;
        alice.m.n.announced(&pv).await?;
        let device = alice.j.device();
        let hers = alice.m.numbers(&pv, &device)?;
        w.until("Carol has every notice of hers", LONG, || async {
            Ok(carol.m.numbers(&pv, &device)? == hers)
        })
        .await?;

        w.restart_policy(Dev(0), Some(old)).await?;
        let alice = side(w, Dev(0)).await?;
        alice.m.follows(w, &pv).await?;
        ensure!(
            became(&alice, &made.id) == Some(CodeIs::Open),
            "the restored laptop says the code is {:?}",
            became(&alice, &made.id)
        );
        // The others give it back what it had written since; the code stays open.
        carol.m.gets(w, std::slice::from_ref(&his)).await?;
        alice.m.gets(w, &[joined.policy.clone(), his]).await?;
        ensure!(
            became(&alice, &made.id) == Some(CodeIs::Open),
            "the restored laptop says the code is {:?}",
            became(&alice, &made.id)
        );
        let second = joins(w, &dave, &made.text).await?;
        let theirs = writes(&dave, &second.policy, "Dave's").await?;
        gets(w, &alice, &theirs, "Dave's").await?;

        let is = became(&alice, &made.id);
        ensure!(is == Some(CodeIs::Used(DAVE.name())), "the code is {is:?}");
        let m = alice.m.p.members(&pv).await?;
        ensure!(
            [BOB, DAVE].iter().all(|x| m.writers.contains(&x.name())),
            "Alice's members are {m:?}"
        );
        alice.m.p.refresh().await?;
        let gone = alice.a.let_go(&pv, &DAVE.name(), &[theirs]).await?;
        for s in [&bob, &dave] {
            s.m.gets(w, std::slice::from_ref(&gone)).await?;
        }
        let m = bob.m.p.members(&pv).await?;
        ensure!(
            m.writers.contains(&BOB.name()) && m.removed.contains(&DAVE.name()),
            "to Bob the members are {m:?}"
        );
        Ok(())
    })
}
