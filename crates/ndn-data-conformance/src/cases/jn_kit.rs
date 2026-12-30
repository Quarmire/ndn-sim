//! What the join cases share (stage 6): persons who begin knowing nobody but themselves, a sealed
//! collection of Alice's, and joining by a code on a network that may lose what is sent.

use std::sync::Arc;
use std::time::Duration;

use ndn_heap::Name;
use tokio::time::Instant;

use super::ac_kit::sealed;
use super::nt_kit::{LONG, Member, member};
use crate::access::{Access, OpenRead, SealedWrite};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::join::{CodeIs, CodeMade, CodeOffer, JoinedRead, Joining};
use crate::world::{Dev, Plan, World, self_certifying_person};

/// A person of the cases, by the secret of the key that names them.
#[derive(Clone, Copy)]
pub(super) struct Who(u8);

pub(super) const ALICE: Who = Who(1);
pub(super) const BOB: Who = Who(2);
pub(super) const CAROL: Who = Who(3);
pub(super) const DAVE: Who = Who(4);
pub(super) const MALLORY: Who = Who(5);

impl Who {
    pub(super) fn name(self) -> Name {
        self_certifying_person(&[self.0; 32])
    }
}

/// A member device of each, in this order. Each device's node knows its own person alone.
pub(super) fn devices(of: &[(Who, &str)]) -> Plan {
    let mut p = Plan::new();
    p.service();
    p.strangers();
    for (who, device) in of {
        p.self_certifying_member([who.0; 32], device);
    }
    p
}

/// A device of the case with what joining takes.
#[derive(Clone)]
pub(super) struct Side {
    pub m: Member,
    pub a: Arc<dyn Access>,
    pub j: Arc<dyn Joining>,
}

pub(super) async fn side(w: &World, d: Dev) -> Result<Side, Failure> {
    Ok(Side {
        a: w.access(d).await?,
        m: member(w, d).await?,
        j: w.joins(d).await?,
    })
}

/// `d`'s process is killed, on what every write that returned left or, with `power`, on what was
/// synced, and starts again; it follows `known` again once it is up, as a host does that kept a
/// list of its collections.
pub(super) async fn restarted(
    w: &World,
    d: Dev,
    power: bool,
    known: Option<&Name>,
) -> Result<Side, Failure> {
    let image = match power {
        true => Some(w.policy_image(d).await?),
        false => None,
    };
    w.restart_policy(d, image).await?;
    let s = side(w, d).await?;
    if let Some(pv) = known {
        s.m.n.join(pv).await?;
    }
    Ok(s)
}

/// Alice's sealed collection, which nobody else is in, with one value in it: the policy version and
/// the value's.
pub(super) async fn collection(
    w: &World,
    alice: &Side,
    text: &str,
) -> Result<(Name, Name), Failure> {
    let pv = alice.m.p.create_shared("doc", &[]).await?;
    alice.m.p.refresh().await?;
    let pv = alice.a.create_list(&pv, &[]).await?.policy;
    alice.m.follows(w, &pv).await?;
    let v = sealed(w, &*alice.a, &*alice.m.p, &pv, &[], text).await?;
    alice.m.gets(w, std::slice::from_ref(&v)).await?;
    Ok((pv, v))
}

/// Whether this run's network loses, repeats or reorders packets.
pub(super) fn faulty(w: &World) -> bool {
    w.net().faults().is_some()
}

/// `s` makes a code to write, for a day.
pub(super) async fn code(s: &Side, pv: &Name) -> Result<CodeMade, Failure> {
    s.j.invite(pv, CodeOffer::default()).await
}

/// `s` joins by `text`. On a network that loses packets "later" is an answer too, and the same code
/// is given again, as it says.
pub(super) async fn joins(w: &World, s: &Side, text: &str) -> Result<JoinedRead, Failure> {
    let start = Instant::now();
    loop {
        match s.j.join(text).await {
            Err(e) if e.retry_later() && faulty(w) && start.elapsed() < LONG => {
                w.sleep(Duration::from_secs(1)).await;
            }
            done => return done,
        }
    }
}

/// `s` joins by `text` and gets what tells of the code itself: a refusal that isn't a wait.
pub(super) async fn refused(
    w: &World,
    s: &Side,
    text: &str,
    next: &str,
    n: u8,
) -> Result<(), Failure> {
    let done = joins(w, s, text).await;
    ensure!(
        said(&done, next, n),
        "{} joining by a code was to be told {next} {n}, and got {done:?}",
        s.j.device()
    );
    Ok(())
}

/// Whether `done` was refused with this next step and number.
pub(super) fn said<T>(done: &Result<T, Failure>, next: &str, n: u8) -> bool {
    let says = format!("refused {next} {n}:");
    matches!(done, Err(f) if f.detail.contains(&says))
}

/// `s` writes `text` in the collection, at once: nothing is waited for.
pub(super) async fn writes(s: &Side, pv: &Name, text: &str) -> Result<Name, Failure> {
    match s.a.put_sealed(pv, &[], 0, text.as_bytes()).await? {
        SealedWrite::Written(v) => Ok(v),
        SealedWrite::Unproven(want) => Err(Failure::new(format!(
            "{} can't write yet, for want of {want:?}",
            s.j.device()
        ))),
    }
}

/// `s` writes `text` under what is in force there, once it can: what others changed may be on its
/// way.
pub(super) async fn writes_later(
    w: &World,
    s: &Side,
    of: &Name,
    text: &str,
) -> Result<Name, Failure> {
    let start = Instant::now();
    loop {
        let heads = s.m.p.policy_heads(of).await?;
        let pv = heads.first().unwrap_or(of);
        match s.a.put_sealed(pv, &[], 0, text.as_bytes()).await {
            Ok(SealedWrite::Written(v)) => return Ok(v),
            Ok(SealedWrite::Unproven(want)) => {
                for n in &want {
                    // What fails now is wanted again the next time.
                    let _ = s.m.p.fetch(n).await;
                }
            }
            Err(e) if e.retry_later() || e.kind_is("SealNotAReader") => {}
            Err(e) => return Err(e),
        }
        ensure!(
            start.elapsed() < LONG,
            "{} can't write after {LONG:?}",
            s.j.device()
        );
        w.sleep(Duration::from_millis(100)).await;
    }
}

/// `s` gets `v`, by the collection alone, and reads it as `text`: what it is sealed with may come
/// after it.
pub(super) async fn gets(w: &World, s: &Side, v: &Name, text: &str) -> Result<(), Failure> {
    s.m.gets(w, std::slice::from_ref(v)).await?;
    let what = format!("{} reads {v}", s.j.device());
    w.until(&what, LONG, || async {
        match s.a.open(v).await? {
            OpenRead::Value(got) if got.as_ref() == text.as_bytes() => Ok(true),
            OpenRead::Value(got) => Err(Failure::new(format!("{v} reads {got:?}, not {text:?}"))),
            OpenRead::Unproven(_) => Ok(false),
        }
    })
    .await
    .map(|_| ())
}

/// What became of the code `id`, as the device that made it says.
pub(super) fn became(s: &Side, id: &[u8; 16]) -> Option<CodeIs> {
    s.j.codes().into_iter().find(|c| c.id == *id).map(|c| c.is)
}

/// A case of joining as its row in the table.
pub(super) const fn join_case(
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
        needs: &[Feature::Join],
        model: &["M4"],
        guards,
        budget: Duration::from_secs(7_200),
        plan,
        run,
    }
}
