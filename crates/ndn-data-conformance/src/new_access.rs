//! [`Access`] over `ndn-access` (SHAPES-DATA-CORE §13.4): one device's access lists, sealed
//! values and re-key steps over its writer authority (`new_policy`'s `ndn-policy` and
//! `ndn-object`), its person keys ([`EncKeys`] over the device's own PIB) opened only through
//! `ndn-access`'s [`LocalOpener`], and readers' keys resolved from the contexts its node holds
//! and the code-3 certificates its store holds ([`ValidatorPersonKeys`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ndn_access::{
    Changed, HeldPersonKeys, LocalOpener, Opened, Reader, Sealed, ValidatorPersonKeys,
    wire::{KeyName, ListName},
};
use ndn_data_service::LetGo;
use ndn_heap::Name;
use ndn_object::{
    Draft, Forget, KIND_DATA_MIN, KIND_KEY, KeepPolicy, Oid, Value, VersionName, envelope,
};
use ndn_policy::{CutBound, PolicyId};
use ndn_refusal::Refused;
use ndn_security::{
    AgreeKey, Certificate, ContentKey, EncHistory, EncKeys, KeyId, PersonEncKey, RecordBound,
};
use ndn_signer::{BoxFuture, KeyOpener, Unwrapped};

use crate::access::{
    Access, ListChange, OpenRead, ReadersRead, Reading, ReissuedRead, SealedWrite, UnwrapRead,
};
use crate::case::Failure;
use crate::new_policy::{NewPolicy, next_text, refused, version};
use crate::policy::now_ms;

/// The KEK label of a key packet's wrap (`ndn-security`'s `X25519_KEK_LABEL`, crate-private
/// there): `a14` feeds it to `agree` as an outsider would.
const KEK_LABEL: &[u8] = b"ndn-security/confidentiality/x25519-kek/1";
/// The reader-tag label (D4.5), likewise.
const TAG_LABEL: &[u8] = b"ndn-access/reader-tag/1";

/// The device's [`LocalOpener`], counting the unwraps it is asked for (V3).
struct Counting {
    inner: LocalOpener,
    unwraps: AtomicU64,
}

impl KeyOpener for Counting {
    fn unwrap<'a>(&'a self, key_packet: &'a Bytes) -> BoxFuture<'a, Result<Unwrapped, Refused>> {
        self.unwraps.fetch_add(1, Ordering::Relaxed);
        self.inner.unwrap(key_packet)
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.inner.tags(t_pub)
    }
}

/// One device's access over `ndn-access`.
pub(crate) struct NewAccess {
    policy: Arc<NewPolicy>,
    access: Arc<ndn_access::Access>,
    opener: Arc<Counting>,
    enc: Arc<EncKeys>,
    /// The device's Name.
    device: Name,
    /// Asks sent and not answered yet, by Name ([`Access::ask`]).
    pending: Mutex<HashMap<Name, ndn_access::Pending>>,
    /// The application node answering hold-proof asks to the device, while it runs.
    answering: Mutex<Option<(ndn_app::Node, ndn_app::ServeGuard)>>,
}

impl NewAccess {
    /// `ndn-access` over `policy`'s device `device`, its person keys `enc`, its key Name
    /// `device_key`; it answers hold-proof asks to the device (`/<device>/32=held`, HP3).
    pub(crate) async fn attach(
        policy: Arc<NewPolicy>,
        enc: Arc<EncKeys>,
        device: Name,
        device_key: Name,
    ) -> anyhow::Result<Arc<NewAccess>> {
        let objects = Arc::clone(policy.objects());
        let keys = Arc::new(ValidatorPersonKeys::new(
            Arc::clone(policy.validator()),
            Arc::clone(&objects),
            now_ms,
        ));
        let held = HeldPersonKeys::new(
            Arc::clone(&enc),
            Arc::clone(policy.validator().keyring()),
            objects.writer().clone(),
            device_key,
        );
        let opener = Arc::new(Counting {
            inner: LocalOpener::new(
                Arc::clone(policy.authority()),
                Arc::clone(&objects),
                Arc::new(held),
            ),
            unwraps: AtomicU64::new(0),
        });
        let access = ndn_access::Access::open(
            Arc::clone(policy.authority()),
            objects,
            Arc::clone(policy.signer()),
            keys,
            Arc::clone(&opener) as Arc<dyn KeyOpener>,
            *b"conformance list",
        );
        let started = Arc::new(NewAccess {
            policy,
            access: Arc::new(access),
            opener,
            enc,
            device: device.clone(),
            pending: Mutex::new(HashMap::new()),
            answering: Mutex::new(None),
        });
        let app = started.policy.app_node();
        let me = Arc::downgrade(&started);
        let prefix = device.append_component(ndn_packet::NameComponent::keyword(
            Bytes::from_static(b"held"),
        ));
        let guard = app
            .serve(prefix, move |interest, responder| {
                let me = me.clone();
                async move {
                    let Some(me) = me.upgrade() else { return };
                    // One incoming face: the device's link.
                    if let Ok(Some(answer)) = me.access.answer(interest.raw(), 0).await {
                        let _ = responder.respond_bytes(answer).await;
                    }
                }
            })
            .await?;
        *started.answering.lock().expect("the answering lock") = Some((app, guard));
        Ok(started)
    }

    /// The access of `policy`'s device, which the real service runs; the person's keys there are
    /// `enc`.
    pub(crate) fn serviced(
        policy: Arc<NewPolicy>,
        enc: Arc<EncKeys>,
        device: Name,
    ) -> anyhow::Result<Arc<NewAccess>> {
        let service = policy
            .service()
            .ok_or_else(|| anyhow::anyhow!("no service"))?;
        let access = service.service.kit().access;
        let held = HeldPersonKeys::new(
            Arc::clone(&enc),
            Arc::clone(policy.validator().keyring()),
            policy.objects().writer().clone(),
            crate::policy::Policy::key(&*policy),
        );
        let opener = Arc::new(Counting {
            inner: LocalOpener::new(
                Arc::clone(policy.authority()),
                Arc::clone(policy.objects()),
                Arc::new(held),
            ),
            unwraps: AtomicU64::new(0),
        });
        Ok(Arc::new(NewAccess {
            policy,
            access,
            opener,
            enc,
            device,
            pending: Mutex::default(),
            answering: Mutex::default(),
        }))
    }

    /// `text` at a path of its own, written as a program of the person's has it written; `None`
    /// where the collection isn't one the service keeps.
    async fn saved(&self, p: &PolicyId, text: &[u8]) -> Option<Result<Name, Failure>> {
        let service = &self.policy.service()?.service;
        if !service.collections().iter().any(|c| c.id == *p) {
            return None;
        }
        let mut id = [0; 16];
        id.iter_mut().for_each(|b| *b = fastrand::u8(..));
        let path = Name::root().append(id);
        let value = Bytes::copy_from_slice(text);
        let done = service.put(p, &path, &value, &id, false).await;
        Some(match done.map_err(refused("put")) {
            Ok(Some(v)) => Ok(v.name().clone()),
            Ok(None) => Err(Failure::new("nothing was written")),
            Err(e) => Err(e),
        })
    }

    /// The device's `ndn-access`.
    pub(crate) fn inner(&self) -> &Arc<ndn_access::Access> {
        &self.access
    }

    fn policy_of(policy: &Name) -> Result<PolicyId, Failure> {
        Ok(PolicyId::of(&version(policy)?))
    }

    /// The held copy at `name`.
    fn wire(&self, name: &Name) -> Result<Bytes, Failure> {
        self.policy
            .objects()
            .store()
            .fetch(name)
            .map_err(refused("read the store"))?
            .ok_or_else(|| Failure::new(format!("{name} is not held")))
    }

    /// Where a sealed write goes: a reserved root for a new object (named by the draft), or
    /// the parents' root for a continuation.
    fn sealed_target(
        &self,
        parents: &[Name],
    ) -> Result<(ndn_object::ObjectRoot, Option<Oid>, Vec<VersionName>), Failure> {
        let parents = parents
            .iter()
            .map(version)
            .collect::<Result<Vec<VersionName>, _>>()?;
        Ok(match parents.first() {
            Some(p) => (p.root(), None, parents),
            None => {
                let root = self
                    .policy
                    .objects()
                    .reserve_sealed_root()
                    .map_err(refused("reserve_sealed_root"))?;
                (
                    root,
                    Some(Oid {
                        root,
                        readable: Vec::new(),
                    }),
                    parents,
                )
            }
        })
    }

    /// Sign and store one data version of the device's person, admitted as any other.
    async fn write(
        &self,
        pv: VersionName,
        oid: Option<Oid>,
        parents: Vec<VersionName>,
        lane: u16,
        value: Value,
    ) -> Result<Name, Failure> {
        let claim = self.policy.claim(&pv.pid(), lane).await?;
        let v = self
            .policy
            .objects()
            .put(Draft {
                oid,
                kind: KIND_DATA_MIN,
                parents,
                policy: Some(pv),
                path: None,
                claim,
                value,
            })
            .await
            .map_err(refused("put"))?;
        self.admit_own(v.name()).await?;
        Ok(v.name().clone())
    }

    /// Its own versions are judged like any other: index the stored copy.
    async fn admit_own(&self, v: &Name) -> Result<(), Failure> {
        let wire = self.wire(v)?;
        self.policy
            .authority()
            .admit(wire)
            .await
            .map(|_| ())
            .map_err(refused("admit"))
    }

    /// The `ACL` of the held list version `list`, as its value carries it.
    async fn acl(&self, list: &Name) -> Result<ndn_access::Acl, Failure> {
        match self
            .policy
            .objects()
            .value(&version(list)?, None)
            .await
            .map_err(refused("read the list version"))?
        {
            Value::Plain(b) => ndn_access::Acl::decode(&b).map_err(refused("read the ACL")),
            Value::Sealed { .. } => Err(Failure::new(format!("{list} is sealed"))),
        }
    }

    /// The code-3 key `key` as its newest certificate held here gives it (not yet listed, as
    /// RK5 takes `E′`).
    fn certified(&self, key: &Name) -> Result<PersonEncKey, Failure> {
        let newest = self
            .policy
            .objects()
            .store()
            .held(key)
            .into_iter()
            .filter(|n| n.len() == key.len() + 2 || n.len() == key.len() + 3)
            .max()
            .ok_or_else(|| Failure::new(format!("no certificate of {key} is held")))?;
        let data = ndn_packet::Data::decode(self.wire(&newest)?)
            .map_err(|e| Failure::new(format!("{newest}: not a Data: {e}")))?;
        let public = data
            .content()
            .and_then(|c| ndn_security::unwrap_x25519(c))
            .ok_or_else(|| Failure::new(format!("{newest} carries no X25519 key")))?;
        let cert = Certificate::decode(&data)
            .map_err(|e| Failure::new(format!("{newest}: not a certificate: {e}")))?;
        Ok(PersonEncKey {
            key: key.clone(),
            cert: (*data.name).clone(),
            public,
            id: KeyId::of(&public),
            not_after_ms: cert.valid_until / 1_000_000,
        })
    }
}

fn readers(rs: &[(Name, Reading)]) -> Vec<Reader> {
    rs.iter()
        .map(|(person, r)| Reader {
            person: person.clone(),
            from: match r {
                Reading::Now => ndn_access::From::Now,
                Reading::Current => ndn_access::From::Current,
                Reading::History => ndn_access::From::History,
            },
        })
        .collect()
}

fn change(c: Changed) -> ListChange {
    ListChange {
        version: c.version.name().clone(),
        policy: c.policy.name().clone(),
        pending: c
            .pending
            .into_iter()
            .map(|(p, r)| (p, next_text(r.reason.next()), r.reason.n()))
            .collect(),
        history_pending: c.history_pending,
    }
}

#[async_trait::async_trait]
impl Access for NewAccess {
    fn person(&self) -> Name {
        self.policy.objects().writer().clone()
    }

    async fn create_list(
        &self,
        policy: &Name,
        rs: &[(Name, Reading)],
    ) -> Result<ListChange, Failure> {
        let p = Self::policy_of(policy)?;
        self.access
            .create_list(&p, readers(rs))
            .await
            .map(change)
            .map_err(refused("create_list"))
    }

    async fn change_list(
        &self,
        policy: &Name,
        rs: &[(Name, Reading)],
    ) -> Result<ListChange, Failure> {
        let p = Self::policy_of(policy)?;
        self.access
            .change_list(&p, readers(rs))
            .await
            .map(change)
            .map_err(refused("change_list"))
    }

    async fn let_go(&self, policy: &Name, person: &Name, keep: &[Name]) -> Result<Name, Failure> {
        let p = Self::policy_of(policy)?;
        if let Some(s) = self.policy.service() {
            let go = async |agreed| {
                let done = s.service.let_go(&p, person, None, agreed).await;
                done.map_err(refused("let_go"))
            };
            if let LetGo::WouldLose { lost, .. } = go(None).await?
                && let LetGo::WouldLose { count, .. } = go(Some(lost)).await?
            {
                return Err(Failure::new(format!(
                    "letting go would lose {count} things"
                )));
            }
            let heads = crate::policy::Policy::policy_heads(&*self.policy, policy).await?;
            return (heads.into_iter().next())
                .ok_or_else(|| Failure::new("no rules are in force after a removal"));
        }
        let mut upto = Vec::with_capacity(keep.len());
        for v in keep {
            upto.push(self.policy.position(&p, v)?);
        }
        self.access
            .let_go(
                &p,
                person,
                CutBound {
                    held_before_ms: None,
                    upto,
                },
                &[],
            )
            .await
            .map(|g| g.policy().name().clone())
            .map_err(refused("let_go"))
    }

    async fn wrap_pending(&self, policy: &Name) -> Result<ListChange, Failure> {
        let p = Self::policy_of(policy)?;
        // L3: wrap only to keys of contexts refreshed first (fetched MustBeFresh, adopted).
        let r = self.access.readers(&p).await.map_err(refused("readers"))?;
        for person in r.agreed.iter().chain(&r.confirm).map(|r| &r.person) {
            if let Some(s) = self.policy.service() {
                (s.service.refresh(person).await).map_err(refused("refresh"))?;
                continue;
            }
            let (began, version) = self.policy.refresh_context(person).await?;
            self.access.refreshed(person, &began, version);
        }
        self.access
            .wrap_pending(&p)
            .await
            .map(change)
            .map_err(refused("wrap_pending"))
    }

    async fn readers(&self, policy: &Name) -> Result<ReadersRead, Failure> {
        let p = Self::policy_of(policy)?;
        let r = self.access.readers(&p).await.map_err(refused("readers"))?;
        Ok(ReadersRead {
            agreed: r.agreed.into_iter().map(|r| r.person).collect(),
            confirm: r.confirm.into_iter().map(|r| r.person).collect(),
        })
    }

    async fn stale(&self, policy: &Name) -> Result<bool, Failure> {
        let p = Self::policy_of(policy)?;
        self.access.stale(&p).await.map_err(refused("stale"))
    }

    async fn serve_prefixes(&self) -> Result<Vec<Name>, Failure> {
        self.access
            .serve_prefixes()
            .await
            .map_err(refused("serve_prefixes"))
    }

    async fn put_sealed(
        &self,
        policy: &Name,
        parents: &[Name],
        lane: u16,
        plaintext: &[u8],
    ) -> Result<SealedWrite, Failure> {
        let pv = version(policy)?;
        if parents.is_empty()
            && lane == 0
            && let Some(saved) = self.saved(&PolicyId::of(&pv), plaintext).await
        {
            return saved.map(SealedWrite::Written);
        }
        let (root, oid, parents) = self.sealed_target(parents)?;
        let value = match self
            .access
            .seal(&pv, root, plaintext)
            .await
            .map_err(refused("seal"))?
        {
            Sealed::Value(v) => v,
            Sealed::Unproven { want } => return Ok(SealedWrite::Unproven(want)),
        };
        Ok(SealedWrite::Written(
            self.write(pv, oid, parents, lane, value).await?,
        ))
    }

    async fn open(&self, v: &Name) -> Result<OpenRead, Failure> {
        let v = version(v)?;
        match self
            .access
            .open_value(&v)
            .await
            .map_err(refused("open_value"))?
        {
            Opened::Value(b) => Ok(OpenRead::Value(b)),
            Opened::Unproven { want } => Ok(OpenRead::Unproven(want)),
        }
    }

    async fn unwrap(&self, key_packet: &Name) -> Result<UnwrapRead, Failure> {
        let wire = self.wire(key_packet)?;
        match self.opener.unwrap(&wire).await.map_err(refused("unwrap"))? {
            Unwrapped::Key(_) => Ok(UnwrapRead::Opened),
            Unwrapped::Unproven { want } => Ok(UnwrapRead::Unproven(want)),
        }
    }

    fn held(&self, prefix: &Name) -> Vec<Name> {
        self.policy.objects().store().held(prefix)
    }

    fn unwraps(&self) -> u64 {
        let of_agent = self.policy.service().map_or(0, |s| s.agent.unwraps());
        self.opener.unwraps.load(Ordering::Relaxed) + of_agent
    }

    async fn sealed_parts(&self, v: &Name) -> Result<(Name, Bytes), Failure> {
        match self
            .policy
            .objects()
            .value(&version(v)?, None)
            .await
            .map_err(refused("read the value"))?
        {
            Value::Sealed { acl, ct } => Ok((acl, ct)),
            Value::Plain(_) => Err(Failure::new(format!("{v} is not sealed"))),
        }
    }

    async fn put_sealed_as(
        &self,
        policy: &Name,
        parents: &[Name],
        lane: u16,
        acl: &Name,
        ct: Bytes,
    ) -> Result<Name, Failure> {
        let pv = version(policy)?;
        let (_, oid, parents) = self.sealed_target(parents)?;
        self.write(
            pv,
            oid,
            parents,
            lane,
            Value::Sealed {
                acl: acl.clone(),
                ct,
            },
        )
        .await
    }

    async fn relabel(&self, key_packet: &Name, to: &Name, policy: &Name) -> Result<Name, Failure> {
        let env = envelope(&self.wire(key_packet)?).map_err(refused("read the key packet"))?;
        let inline = env
            .inline
            .ok_or_else(|| Failure::new(format!("{key_packet} carries no inline value")))?;
        let c = to.components();
        let at = c
            .len()
            .checked_sub(3)
            .ok_or_else(|| Failure::new(format!("{to} is no key-packet prefix")))?;
        let root: [u8; 16] = c[at]
            .value
            .as_ref()
            .try_into()
            .map_err(|_| Failure::new(format!("{to} names no 16-octet lid")))?;
        let pv = version(policy)?;
        let claim = self.policy.claim(&pv.pid(), 0).await?;
        let v = self
            .policy
            .objects()
            .put(Draft {
                oid: Some(Oid {
                    root: ndn_object::ObjectRoot(root),
                    readable: c[at + 1..].to_vec(),
                }),
                kind: KIND_KEY,
                parents: Vec::new(),
                policy: Some(pv),
                path: None,
                claim,
                value: Value::Plain(inline),
            })
            .await
            .map_err(refused("put"))?;
        self.admit_own(v.name()).await?;
        Ok(v.name().clone())
    }

    async fn open_with_list(&self, v: &Name, list: &Name) -> Result<Bytes, Failure> {
        let a = ListName::parse(list).map_err(refused("a list version Name"))?;
        let acl = self.acl(list).await?;
        let tags = self
            .opener
            .tags(&acl.tag_key)
            .await
            .map_err(refused("tags"))?;
        let store = self.policy.objects().store();
        let packet = tags
            .iter()
            .flat_map(|t| store.held(&a.key_prefix(t)))
            .next()
            .ok_or_else(|| Failure::new(format!("no key packet of this person under {list}")))?;
        let ck = match self
            .opener
            .unwrap(&self.wire(&packet)?)
            .await
            .map_err(refused("unwrap"))?
        {
            Unwrapped::Key(k) => k,
            Unwrapped::Unproven { want } => {
                return Err(Failure::new(format!(
                    "{packet} is unproven, wanting {want:?}"
                )));
            }
        };
        let (acl_ref, ct) = self.sealed_parts(v).await?;
        let vn = version(v)?;
        let prefix = vn
            .writer()
            .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
                b"obj",
            )))
            .append_component(ndn_packet::NameComponent::generic(Bytes::copy_from_slice(
                &vn.root().0,
            )));
        let mut aad = prefix.encode_to_tlv().to_vec();
        aad.extend_from_slice(&acl_ref.encode_to_tlv());
        ck.open(&ct, &aad)
            .map(Bytes::from)
            .map_err(refused("open with the old content key"))
    }

    fn device(&self) -> Name {
        self.device.clone()
    }

    fn keep_heads(&self) -> Result<(), Failure> {
        self.policy
            .objects()
            .store()
            .set_retention(KeepPolicy::Heads)
            .map_err(refused("set_retention"))
    }

    async fn prove(&self, v: &Name, holder: &Name) -> Result<(), Failure> {
        self.access
            .prove(self.policy.net(), &version(v)?, holder)
            .await
            .map(|_| ())
            .map_err(refused("prove"))
    }

    async fn ask(&self, v: &Name, holder: &Name) -> Result<(Name, Bytes), Failure> {
        let (wire, pending) = self
            .access
            .ask(&version(v)?, holder)
            .await
            .map_err(refused("ask"))?;
        let name = pending.name().clone();
        self.pending
            .lock()
            .expect("the pending lock")
            .insert(name.clone(), pending);
        Ok((name, wire))
    }

    async fn accept(&self, ask: &Name, answer: Bytes) -> Result<(), Failure> {
        let pending = self
            .pending
            .lock()
            .expect("the pending lock")
            .remove(ask)
            .ok_or_else(|| Failure::new(format!("no ask {ask} is pending here")))?;
        self.access
            .accept(pending, &answer)
            .await
            .map(|_| ())
            .map_err(refused("accept"))
    }

    async fn answer(&self, ask: Bytes) -> Result<Option<Bytes>, Failure> {
        self.access.answer(&ask, 0).await.map_err(refused("answer"))
    }

    async fn forget(&self, v: &Name) -> Result<(), Failure> {
        self.access
            .forget(&version(v)?)
            .await
            .map_err(refused("forget"))
    }

    async fn forgettable(&self, policy: &Name) -> Result<Vec<Name>, Failure> {
        let p = Self::policy_of(policy)?;
        Ok(self
            .access
            .forgettable(&p)
            .await
            .map_err(refused("forgettable"))?
            .into_iter()
            .map(|v| v.name().clone())
            .collect())
    }

    fn discard(&self, v: &Name) -> Result<(), Failure> {
        self.policy
            .objects()
            .store()
            .forget(v, Forget::Value)
            .map_err(refused("forget by hand"))
    }

    async fn holds_value(&self, v: &Name) -> bool {
        match version(v) {
            Ok(v) => self.policy.objects().value(&v, None).await.is_ok(),
            Err(_) => false,
        }
    }

    async fn fetch_value(&self, v: &Name) -> Result<(), Failure> {
        self.policy
            .objects()
            .value(&version(v)?, Some(self.policy.net()))
            .await
            .map(|_| ())
            .map_err(refused("fetch the value"))
    }

    async fn reissue(&self, keys: &[([u8; 32], u64)]) -> Result<ReissuedRead, Failure> {
        let revoking: Vec<([u8; 32], RecordBound)> = keys
            .iter()
            .map(|(k, ms)| {
                (
                    *k,
                    RecordBound {
                        held_before_ms: Some(*ms),
                    },
                )
            })
            .collect();
        let r = self
            .access
            .reissue(&revoking)
            .await
            .map_err(refused("reissue"))?;
        Ok(ReissuedRead {
            resigned: r.resigned,
            not_adopted: r.not_adopted,
        })
    }

    fn readmits(
        &self,
        keys: &[([u8; 32], u64)],
        checkpoints: &[Name],
    ) -> Result<Vec<Name>, Failure> {
        let revoking: Vec<([u8; 32], RecordBound)> = keys
            .iter()
            .map(|(k, ms)| {
                (
                    *k,
                    RecordBound {
                        held_before_ms: Some(*ms),
                    },
                )
            })
            .collect();
        self.access
            .readmits(&revoking, checkpoints)
            .map_err(refused("readmits"))
    }

    async fn reversion(
        &self,
        new_own: &Name,
        revoking: &[[u8; 32]],
    ) -> Result<Vec<ListChange>, Failure> {
        let key = self.certified(new_own)?;
        Ok(self
            .access
            .reversion(&key, revoking)
            .await
            .map_err(refused("reversion"))?
            .into_iter()
            .map(change)
            .collect())
    }

    async fn agree_opens(&self, key_packet: &Name) -> Result<u32, Failure> {
        let wire = self.wire(key_packet)?;
        let env = envelope(&wire).map_err(refused("read the key packet"))?;
        let k = KeyName::parse(env.name.name()).map_err(refused("a key packet Name"))?;
        let wrapped = ndn_access::wire::decode_wrapped(
            env.inline
                .as_ref()
                .ok_or_else(|| Failure::new(format!("{key_packet} carries no inline value")))?,
        )
        .map_err(refused("read WRAPPED"))?;
        let acl = self.acl(&k.list.name()).await?;
        let ctx = self
            .policy
            .validator()
            .keyring()
            .held(&self.person())
            .ok_or_else(|| Failure::new("the device holds no context of its own person"))?;
        let history = EncHistory::from_contexts(std::slice::from_ref(&*ctx));
        let eph: [u8; 32] = wrapped[..32].try_into().expect("92 octets");
        let sealed = ndn_security::Sealed::from_bytes(&wrapped[32..])
            .map_err(|e| Failure::new(format!("WRAPPED's sealed part: {e:?}")))?;
        let aad = k.prefix().encode_to_tlv();
        let agree = |point: &[u8; 32], salt: &[u8], info: &[u8]| {
            self.enc
                .agree(AgreeKey::Current, &history, point, salt, info)
                .map_err(refused("agree"))
        };
        let (reader, _) = agree(&eph, &[], &[])?;
        let mut random = [0u8; 32];
        random.iter_mut().for_each(|b| *b = fastrand::u8(..));
        let salts: [&[u8]; 3] = [&[], &[0u8; 32], &random];
        let mut opened = 0;
        for point in [eph, acl.tag_key] {
            let kek_info = [KEK_LABEL, &point, &reader].concat();
            let tag_info = [TAG_LABEL, &point, &reader].concat();
            let mut infos: Vec<&[u8]> = vec![&[], KEK_LABEL, TAG_LABEL, &kek_info, &tag_info];
            infos.extend([
                &KEK_LABEL[13..],
                &TAG_LABEL[13..],
                &kek_info[13..],
                &tag_info[13..],
            ]);
            for salt in salts {
                for info in &infos {
                    let (_, okm) = agree(&point, salt, info)?;
                    let opens =
                        ndn_security::unwrap_ck(&ContentKey::from_bytes(*okm), &sealed, &aad)
                            .is_ok();
                    if opens || okm[..16] == k.tag {
                        opened += 1;
                    }
                }
            }
        }
        Ok(opened)
    }
}
