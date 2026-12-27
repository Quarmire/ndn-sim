//! What the notice cases share (SHAPES-DATA-CORE §13.5): devices that follow a collection,
//! waiting for what they hold to count, what a relay saw asked, and a device moved by hand.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Connection;
use ndn_heap::Name;
use ndn_notice::{Notice, wire::gid_of};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Interest, NameComponent};
use ndn_policy::PolicyId;
use ndn_sync::{StateEntry, WireDialect};

use super::po_kit::write;
use crate::case::Failure;
use crate::notices::Notices;
use crate::policy::{Judged, Policy};
use crate::world::{Dev, World};

/// As long as a case waits for something to arrive, on the faulty network too: a version's asks
/// pause up to 64 s apart.
pub(super) const LONG: Duration = Duration::from_secs(900);

/// The base period of the groups' Sync Interests here (`SvsConfig::wan`).
pub(super) const PERIOD: Duration = Duration::from_secs(15);

/// A device of the case with its policy and its notices.
#[derive(Clone)]
pub(super) struct Member {
    pub p: Arc<dyn Policy>,
    pub n: Arc<dyn Notices>,
}

pub(super) async fn member(w: &World, d: Dev) -> Result<Member, Failure> {
    Ok(Member {
        p: w.policy(d).await?,
        n: w.notices(d).await?,
    })
}

impl Member {
    /// Whether `v` counts here.
    pub(super) async fn counts(&self, v: &Name) -> bool {
        matches!(self.p.judge(v).await, Judged::Valid { .. })
    }

    /// Follow the collection of `pv`, until that version is in force here.
    pub(super) async fn follows(&self, w: &World, pv: &Name) -> Result<(), Failure> {
        self.n.join(pv).await?;
        self.gets(w, std::slice::from_ref(pv)).await
    }

    /// Wait until every one of `vs` counts here, by the group alone.
    pub(super) async fn gets(&self, w: &World, vs: &[Name]) -> Result<(), Failure> {
        self.gets_within(w, vs, LONG).await.map(|_| ())
    }

    pub(super) async fn gets_within(
        &self,
        w: &World,
        vs: &[Name],
        limit: Duration,
    ) -> Result<Duration, Failure> {
        let what = format!("{} gets {} versions", self.n.device(), vs.len());
        let took = w
            .until(&what, limit, || async {
                for v in vs {
                    if !self.counts(v).await {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .await;
        match took {
            Ok(t) => Ok(t),
            Err(e) => {
                let mut left = String::new();
                for v in vs {
                    let j = self.p.judge(v).await;
                    if !matches!(j, Judged::Valid { .. }) {
                        left += &format!("; {v}: {j:?}");
                    }
                }
                Err(Failure::new(format!("{}{left}", e.detail)))
            }
        }
    }

    /// Write `value` in this person's object `id`, continuing `parents`.
    pub(super) async fn writes(
        &self,
        pv: &Name,
        id: &str,
        parents: &[Name],
        value: &str,
    ) -> Result<Name, Failure> {
        self.p
            .put(write(&self.p.person(), id, pv, parents, 0, value))
            .await
    }

    /// The numbers of `of`'s notices held here.
    pub(super) fn numbers(&self, pv: &Name, of: &Name) -> Result<Vec<u64>, Failure> {
        Ok(self.n.log(pv, of)?.into_iter().map(|(n, _)| n).collect())
    }
}

/// `m` seals `text` under `pv` once its key packet is here: a policy version may count before the
/// packets of its list came.
pub(super) async fn seals(
    w: &World,
    m: &Member,
    a: &dyn crate::access::Access,
    pv: &Name,
    text: &str,
) -> Result<Name, Failure> {
    let start = tokio::time::Instant::now();
    loop {
        match super::ac_kit::sealed(w, a, &*m.p, pv, &[], text).await {
            Err(e) if e.kind_is("SealNotAReader") && start.elapsed() < LONG => {
                w.sleep(Duration::from_millis(100)).await;
            }
            done => return done,
        }
    }
}

/// The policy `pv` is a version of.
pub(super) fn policy_of(pv: &Name) -> Result<PolicyId, Failure> {
    let v = ndn_object::VersionName::parse(pv.clone())
        .map_err(|e| Failure::new(format!("{pv}: {}", e.why)))?;
    Ok(PolicyId::of(&v))
}

/// The object identifier of the version `v`.
pub(super) fn oid_of(v: &Name) -> Result<Name, Failure> {
    ndn_object::VersionName::parse(v.clone())
        .map(|v| v.pid())
        .map_err(|e| Failure::new(format!("{v}: {}", e.why)))
}

pub(super) fn keyword(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

/// What the Interest `wire` asks for: a Name without its digest, itself or as a held copy, and
/// then of whom.
pub(super) fn asked(wire: &Bytes) -> Option<(Name, Option<Name>)> {
    let i = Interest::decode(wire.clone()).ok()?;
    let c = i.name.components();
    let bare =
        |n: &Name| Name::from_components(n.components().iter().filter(|c| c.typ != 1).cloned());
    let Some(at) = c.iter().position(|x| *x == keyword(b"held")) else {
        return Some((bare(&i.name), None));
    };
    let of = Name::from_components(c[..at].iter().cloned());
    let wanted = Name::decode_from_tlv(c.last()?.value.clone()).ok()?;
    Some((bare(&wanted), Some(of)))
}

/// What the Sync Interests among `seen` say of each device.
pub(super) fn entries(seen: &[Bytes]) -> Vec<StateEntry> {
    (seen.iter())
        .filter_map(|w| Interest::decode(w.clone()).ok())
        .filter_map(|i| WireDialect::V2.decode_state_vector(i.app_parameters()?))
        .flatten()
        .collect()
}

/// The distinct names asked in `seen`.
pub(super) fn names(seen: &[Bytes]) -> BTreeSet<Name> {
    seen.iter().filter_map(asked).map(|(n, _)| n).collect()
}

/// Every device's cache and the relay's are empty: only a device that holds a packet gives it.
pub(super) async fn flush(w: &World) {
    w.net().forget_cached(&Name::root()).await;
}

/// `d`'s network sends the Sync Interest `entries` to the collection's group, as anybody may.
pub(super) async fn shout(
    conn: &Arc<dyn Connection>,
    p: &PolicyId,
    entries: &[(Name, u64)],
) -> Result<(), Failure> {
    let all: Vec<StateEntry> = (entries.iter())
        .map(|(name, seq)| StateEntry {
            name: name.clone(),
            boot: 0,
            seq: *seq,
        })
        .collect();
    let v2 = WireDialect::V2;
    let name = ndn_notice::group_of(p).append_version(v2.sync_version());
    let wire = InterestBuilder::new(name)
        .app_parameters(v2.encode_state_vector(&all))
        .build();
    conn.send(wire)
        .await
        .map_err(|e| Failure::new(format!("the face took no Sync Interest: {e}")))
}

/// A device whose owner writes its notices by hand, over a face of its own.
pub(super) struct Hand {
    p: Arc<dyn Policy>,
    device: Name,
    pub conn: Arc<dyn Connection>,
    policy: PolicyId,
    pub seq: u64,
    prev: Option<[u8; 32]>,
    served: Arc<Mutex<HashMap<Name, Bytes>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Hand {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Hand {
    /// `d`'s key signs for the collection of `pv`, its next notice following `last` when given.
    pub(super) async fn new(
        w: &World,
        d: Dev,
        pv: &Name,
        last: Option<(u64, Bytes)>,
    ) -> Result<Hand, Failure> {
        let device = w.net().spec(d).name();
        let conn = w.net().app_face(d);
        let prefix = device.clone().append_component(keyword(b"ntc"));
        conn.register_prefix(&prefix)
            .await
            .map_err(|e| Failure::new(format!("{prefix} was not registered: {e}")))?;
        let served: Arc<Mutex<HashMap<Name, Bytes>>> = Arc::default();
        let (from, to) = (Arc::clone(&served), Arc::clone(&conn));
        let task = tokio::spawn(async move {
            while let Some(wire) = to.recv().await {
                let Ok(i) = Interest::decode(wire) else {
                    continue;
                };
                let answer = from.lock().expect("the hand's lock").get(&*i.name).cloned();
                if let Some(a) = answer {
                    let _ = to.send(a).await;
                }
            }
        });
        Ok(Hand {
            p: w.policy(d).await?,
            device,
            conn,
            policy: policy_of(pv)?,
            seq: last.as_ref().map_or(0, |(n, _)| *n),
            prev: last.map(|(_, wire)| super::ob_kit::digest(&wire)),
            served,
            task,
        })
    }

    /// Give `wire` at `name` and at its full name.
    pub(super) fn serve(&self, name: &Name, wire: &Bytes) {
        let full = (name.clone()).append_implicit_digest(super::ob_kit::digest(wire));
        let mut served = self.served.lock().expect("the hand's lock");
        served.insert(name.clone(), wire.clone());
        served.insert(full, wire.clone());
    }

    /// The next notice, listing `names`, signed and served; `alter` changes its content first.
    pub(super) async fn notice(
        &mut self,
        names: Vec<Name>,
        alter: impl FnOnce(Bytes) -> Bytes,
    ) -> Result<Name, Failure> {
        self.seq += 1;
        let n = Notice {
            device: self.device.clone(),
            gid: gid_of(&self.policy),
            seq: self.seq,
            prev: self.prev,
            names,
        };
        let content = alter(n.content());
        let wire = self
            .p
            .copied_key_signs(DataBuilder::new(n.name(), &content))
            .await?;
        self.prev = Some(super::ob_kit::digest(&wire));
        self.serve(&n.name(), &wire);
        Ok(n.name())
    }

    /// Tell the group of the number reached.
    pub(super) async fn tell(&self) -> Result<(), Failure> {
        shout(&self.conn, &self.policy, &[(self.device.clone(), self.seq)]).await
    }
}

/// The full name of a version nobody has: the `i`-th of `writer`, of the kind `word`.
pub(super) fn absent(writer: &Name, word: &'static [u8], i: u32) -> Name {
    let mut root = [0u8; 16];
    root[..4].copy_from_slice(&i.to_be_bytes());
    let digest = super::ob_kit::digest(&Bytes::copy_from_slice(&root));
    writer
        .clone()
        .append_component(keyword(word))
        .append(root)
        .append(format!("n{i}"))
        .append_component(NameComponent::new(
            super::ob_kit::VERSION_DIGEST,
            Bytes::copy_from_slice(&digest),
        ))
        .append_implicit_digest(digest)
}
