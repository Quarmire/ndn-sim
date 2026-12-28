//! [`Live`] over `ndn-channel`: one device's channels on an app face of its own, over the data core
//! its writer authority, access and notices make (`ndn-channel`'s `LocalCore`), signing with the
//! device's own key.

use std::sync::Arc;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_access::Sealed;
use ndn_channel::test_kit::Holder;
use ndn_channel::{Channels, Core, Got, Items, LocalCore, Mode, Notice, Select};
use ndn_heap::Name;
use ndn_object::{Draft, KIND_DATA_MIN, ObjectRoot, Oid, Value, VersionName};
use ndn_packet::Interest;
use ndn_policy::PolicyId;

use crate::case::Failure;
use crate::live::{Forger, How, Live, LiveItems, Told};
use crate::new_access::NewAccess;
use crate::new_notices::NewNotices;
use crate::new_policy::{NewPolicy, next_text, refused, version};
use crate::policy::now_ms;

/// One program's channels over `ndn-channel`.
pub(crate) struct NewLive {
    policy: Arc<NewPolicy>,
    access: Arc<NewAccess>,
    core: Arc<LocalCore>,
    channels: Arc<Channels>,
    device: Name,
}

fn mode(how: How) -> Mode {
    match how {
        How::Latest => Mode::Latest,
        How::Reliable => Mode::Reliable,
        How::Window => Mode::Window(256),
    }
}

impl NewLive {
    /// `ndn-channel` over what `device`, whose key is `key`, runs. Nothing else may read what its
    /// notices say changed.
    pub(crate) async fn attach(
        policy: Arc<NewPolicy>,
        access: Arc<NewAccess>,
        notices: Arc<NewNotices>,
        device: Name,
        key: Name,
    ) -> anyhow::Result<Arc<NewLive>> {
        let core = LocalCore::new(
            Arc::clone(policy.authority()),
            Arc::clone(access.inner()),
            Arc::clone(policy.objects()),
            Arc::clone(notices.inner()),
            Arc::clone(policy.validator()),
            key,
        );
        Self::over(policy, access, core, device)
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.detail))
    }

    async fn over(
        policy: Arc<NewPolicy>,
        access: Arc<NewAccess>,
        core: Arc<LocalCore>,
        device: Name,
    ) -> Result<Arc<NewLive>, Failure> {
        let channels = Channels::open(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::clone(policy.signer()),
            policy.app_face(),
            device.clone(),
            now_ms,
        )
        .await
        .map_err(refused("open the channels"))?;
        Ok(Arc::new(NewLive {
            policy,
            access,
            core,
            channels,
            device,
        }))
    }

    fn at(&self, policy: &Name) -> Result<(PolicyId, ndn_channel::Live), Failure> {
        let p = NewPolicy::policy_of(policy)?;
        let live = self.channels.at(&p);
        Ok((p, live))
    }

    /// The value and the path as they are signed in a sealed collection, for a new object at `root`.
    async fn sealed(
        &self,
        pv: &VersionName,
        root: ObjectRoot,
        path: &Name,
        value: &[u8],
    ) -> Result<(Value, Option<Bytes>), Failure> {
        let access = self.access.inner();
        match access
            .seal(pv, root, value)
            .await
            .map_err(refused("seal"))?
        {
            Sealed::Value(value) => {
                let path = access
                    .seal_path(&value, root, path)
                    .await
                    .map_err(refused("seal the path"))?;
                Ok((value, Some(path)))
            }
            Sealed::Unproven { want } => Err(Failure::answered(
                format!("the seal wants {want:?} first"),
                "RetryLater",
                "Other",
            )),
        }
    }
}

/// A stream of `ndn-channel` as the neutral one.
struct NewItems(Items);

impl LiveItems for NewItems {
    fn drain(&mut self) -> Vec<Told> {
        let mut told = Vec::new();
        while let Some(Some(next)) = self.0.next().now_or_never() {
            told.push(match next {
                Ok(Got::Live(m)) => Told::Live {
                    path: m.path,
                    bytes: m.bytes,
                    device: m.device,
                    channel: m.channel,
                    seq: m.seq,
                },
                Ok(Got::Kept(k)) => Told::Kept {
                    path: k.path,
                    value: k.value,
                    device: k.device,
                    heads: k.heads.iter().map(|v| v.name().clone()).collect(),
                },
                Err(Notice::Lagged { missed }) => Told::Lagged(missed),
                Err(Notice::Retracted {
                    device,
                    channel,
                    from,
                    to,
                }) => Told::Retracted {
                    device,
                    channel,
                    from,
                    to,
                },
                Err(Notice::SenderEnded { device, why }) => Told::Ended(
                    device,
                    next_text(why.reason.next()),
                    why.reason.n(),
                    why.why,
                ),
                Err(Notice::KeptEnded { why }) => {
                    Told::KeptEnded(next_text(why.reason.next()), why.reason.n(), why.why)
                }
                other => unreachable!("a stream tells nothing else: {other:?}"),
            });
        }
        told
    }
}

impl Forger for Holder {
    fn channel(&self) -> u64 {
        self.channel
    }

    fn sender(&self) -> Name {
        self.sender.clone()
    }

    fn message(&self, seq: u64, path: &Name, bytes: &[u8]) -> Bytes {
        Holder::message(self, seq, path, bytes)
    }

    fn checkpoint(&self, seq: u64, lo: u64, hi: u64, frames: &[Bytes]) -> Bytes {
        Holder::checkpoint(self, seq, lo, hi, frames)
    }

    fn session(&self, ask: &Bytes) -> Result<Bytes, Failure> {
        let ask = Interest::decode(ask.clone())
            .map_err(|e| Failure::new(format!("no ask to answer: {e}")))?;
        Ok(Holder::session(self, &ask))
    }
}

#[async_trait::async_trait]
impl Live for NewLive {
    fn device(&self) -> Name {
        self.device.clone()
    }

    async fn emit(
        &self,
        policy: &Name,
        path: &Name,
        bytes: Bytes,
        how: How,
    ) -> Result<(), Failure> {
        let (_, live) = self.at(policy)?;
        live.emit(path, bytes, mode(how))
            .await
            .map_err(refused("emit"))
    }

    async fn get(&self, policy: &Name, prefix: &Name) -> Result<Box<dyn LiveItems>, Failure> {
        let (_, live) = self.at(policy)?;
        let items = live.get(Select::Prefix(prefix.clone())).await;
        Ok(Box::new(NewItems(items.map_err(refused("get"))?)))
    }

    async fn value(&self, policy: &Name, v: &Name) -> Result<Bytes, Failure> {
        let (_, live) = self.at(policy)?;
        live.value(&version(v)?)
            .await
            .map_err(refused("read a value"))
    }

    async fn put(
        &self,
        policy: &Name,
        path: &Name,
        parents: &[Name],
        value: &[u8],
    ) -> Result<Name, Failure> {
        let authority = self.policy.authority();
        let p = NewPolicy::policy_of(policy)?;
        let heads = authority.policy_heads(&p).await;
        let heads = heads.map_err(refused("read the policy"))?;
        let pv = heads
            .first()
            .cloned()
            .ok_or_else(|| Failure::new(format!("no version of {} is in force", p.pid)))?;
        let body = authority.body(&pv).await.map_err(refused("the policy"))?;
        let parents: Vec<VersionName> = parents.iter().map(version).collect::<Result<_, _>>()?;
        let oid = match parents.first() {
            Some(parent) => {
                let c = parent.pid();
                Oid {
                    root: parent.root(),
                    readable: c.components()[1..].to_vec(),
                }
            }
            None if body.acl.is_some() => {
                let objects = self.policy.objects();
                let root = objects.reserve_sealed_root();
                Oid {
                    root: root.map_err(refused("reserve a root"))?,
                    readable: Vec::new(),
                }
            }
            // A plain object lies below its collection's id.
            None => {
                let c = p.pid.components();
                let root = c[0].value[..].try_into();
                Oid {
                    root: ObjectRoot(root.map_err(|_| Failure::new("a policy's root"))?),
                    readable: c[1..].iter().chain(path.components()).cloned().collect(),
                }
            }
        };
        let (value, path) = if body.acl.is_some() {
            self.sealed(&pv, oid.root, path, value).await?
        } else {
            (Value::Plain(Bytes::copy_from_slice(value)), None)
        };
        let claim = self.policy.claim(&pv.pid(), 0).await?;
        let objects = self.policy.objects();
        let v = objects
            .put(Draft {
                oid: Some(oid),
                kind: KIND_DATA_MIN,
                parents,
                policy: Some(pv),
                path,
                claim,
                value,
            })
            .await
            .map_err(refused("put"))?;
        let wire = objects
            .store()
            .fetch(v.name())
            .map_err(refused("read back"))?
            .ok_or_else(|| Failure::new("a put version is not held"))?;
        authority.admit(wire).await.map_err(refused("admit"))?;
        Ok(v.name().clone())
    }

    async fn close(&self) {
        self.channels.close().await;
    }

    fn holder(&self, policy: &Name, sender: &Name, how: How) -> Option<Box<dyn Forger>> {
        let p = NewPolicy::policy_of(policy).ok()?;
        let holder = self.channels.holder(&p, sender, mode(how))?;
        Some(Box::new(holder))
    }

    async fn program(&self) -> Result<Arc<dyn Live>, Failure> {
        let other = Self::over(
            Arc::clone(&self.policy),
            Arc::clone(&self.access),
            Arc::clone(&self.core),
            self.device.clone(),
        );
        Ok(other.await?)
    }
}
