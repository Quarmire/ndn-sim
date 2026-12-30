//! [`Policy`] over `ndn-policy` (SHAPES-DATA-CORE §13.3): one device's `ndn-object` store with
//! `ndn-policy` as its only admission path, signing with the device's own key as its person
//! (`W` = the person's namespace), authenticating through its node's validator — the trust
//! contexts and certificates the case's world gives every forwarder, and every trust-context
//! version the world spreads later — with stage 1c's suspect marks attached, and both
//! revocation sources (the marks, `K2`; the trust context, `K4`).
//!
//! It serves its person's name over an app face of its node, with the multicast strategy and a
//! route over its link, as `new_objects` serves a device's name: an Interest from the network
//! reaches it, and one it sends under its person's name reaches the other devices too.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use ndn_app::{EngineAppExt, ForwarderEngine};
use ndn_data_service::{Changes, Me, Service};
use ndn_heap::Name;
use ndn_link::{EngineFaces, FaceSink, Route};
use ndn_object::{
    Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Oid, Store, Value, VersionName, envelope,
};
use ndn_packet::NameComponent;
use ndn_packet::encode::DataBuilder;
use ndn_policy::{
    Admitted, ContextRevocations, CutBound, FromPos, MarkRevocations, PolicyBody, PolicyId,
    Readmit, Removal, RevocationSource, Trust, ValidatorTrust, Verdict,
};
use ndn_refusal::{NextStep, Refused};
use ndn_security::{
    Certificate, MemorySuspectStore, RecordBound, Signer, SuspectMarks, SuspectStore, Validator,
};
use ndn_signer::StreamKey;
use ndn_signer::{Claim, LocalSigner, PacketSigner, StreamLedger};
use ndn_sim::{Fabric, NodeId};
use ndn_sync::DataStore;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::case::Failure;
use crate::crash_store::CrashStore;
use crate::new_service::{Host, SimAgent};
use crate::policy::{
    Admission, Edit, HeadsRead, Judged, MembersRead, Policy, REASONS, RatifyRead, Write, now_ms,
};
use crate::provider::DeviceSpec;
use crate::world_common::Newest;

/// How long one ask over the network waits for its answer.
const LIFETIME: Duration = Duration::from_secs(2);

/// The device's key as `ndn-signer` takes it: the key store hands it out as a trait object.
struct DeviceKey(Arc<dyn Signer>);

impl Signer for DeviceKey {
    fn sig_type(&self) -> ndn_packet::SignatureType {
        self.0.sig_type()
    }

    fn key_name(&self) -> &Name {
        self.0.key_name()
    }

    fn cert_name(&self) -> Option<&Name> {
        self.0.cert_name()
    }

    fn public_key(&self) -> Option<Bytes> {
        self.0.public_key()
    }

    fn sign<'a>(
        &'a self,
        region: &'a [u8],
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Bytes, ndn_security::TrustError>> + Send + 'a>>
    {
        self.0.sign(region)
    }

    fn sign_sync(&self, region: &[u8]) -> Result<Bytes, ndn_security::TrustError> {
        self.0.sign_sync(region)
    }
}

/// What a device keeps through a restart: its objects, its policy's records, its notices'
/// records, its codes and joins, and its node's suspect marks once made.
#[derive(Clone, Default)]
pub(crate) struct Disks {
    pub objects: Arc<CrashStore>,
    pub policy: Arc<CrashStore>,
    pub notices: Arc<CrashStore>,
    pub joins: Arc<CrashStore>,
    marks: Option<Arc<SuspectMarks>>,
    /// The person's agent, when the device's collections are the real service's, which keeps all
    /// in `objects`.
    agent: Option<Arc<SimAgent>>,
}

/// The octets of a device's disks at one moment.
#[derive(Clone)]
pub(crate) struct DiskImage([BTreeMap<Name, Bytes>; 4]);

impl Disks {
    fn each(&self) -> [&CrashStore; 4] {
        [&self.objects, &self.policy, &self.notices, &self.joins]
    }

    /// What a power cut would leave now.
    pub(crate) fn image(&self) -> DiskImage {
        DiskImage(self.each().map(CrashStore::durable))
    }

    /// What a killed process leaves: every write that returned.
    pub(crate) fn live(&self) -> DiskImage {
        DiskImage(self.each().map(CrashStore::live))
    }

    /// The same node's disks, holding `image`.
    pub(crate) fn booted(&self, image: DiskImage) -> Disks {
        let [objects, policy, notices, joins] = image.0.map(|i| Arc::new(CrashStore::booted(i)));
        Disks {
            objects,
            policy,
            notices,
            joins,
            marks: self.marks.clone(),
            agent: self.agent.clone(),
        }
    }
}

/// One device's writer authority over `ndn-policy`.
pub(crate) struct NewPolicy {
    person: Name,
    key: Name,
    own: [u8; 32],
    engine: ForwarderEngine,
    link: ndn_transport::FaceId,
    signer: Arc<dyn PacketSigner>,
    validator: Arc<Validator>,
    objects: Arc<ndn_object::Objects>,
    policy: Arc<ndn_policy::Policy>,
    net: Arc<Net>,
    cancel: CancellationToken,
    disks: Disks,
    /// What a fresh fetch of a person's trust context answers.
    newest: Newest,
    /// The lanes it claimed, by (pid, lane).
    claims: Mutex<Vec<(Name, u16, Claim)>>,
    service: Option<Serviced>,
}

/// The real service of a device, whose parts the rest of it then is.
pub(crate) struct Serviced {
    pub service: Arc<Service>,
    pub agent: Arc<SimAgent>,
    /// What changed, for the cases.
    changes: Changes,
}

/// The node of `device`, and its link to the hub, which is node 0 of every case's fabric
/// (`world::Net::start`).
fn node(
    fabric: &Fabric,
    device: &DeviceSpec,
) -> anyhow::Result<(ForwarderEngine, ndn_transport::FaceId)> {
    let engine = fabric
        .engine_of(device.node)
        .with_context(|| format!("no engine on node {}", device.node))?;
    let link = fabric
        .face_between(device.node, NodeId(0))
        .with_context(|| format!("node {} has no link to the hub", device.node))?;
    Ok((engine, link))
}

/// The raw public key of `key`.
fn public(key: &dyn Signer) -> anyhow::Result<[u8; 32]> {
    key.public_key()
        .context("the device's key has no public key")?
        .as_ref()
        .try_into()
        .context("the device's key is not Ed25519")
}

impl Drop for NewPolicy {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl NewPolicy {
    /// Start `device`'s policy on its node, on `disks`, signing with `key`; its marks
    /// watch `persons`, and `newest` answers for a fresh fetch of a person's trust context.
    pub(crate) async fn attach(
        fabric: &Fabric,
        device: &DeviceSpec,
        key: Arc<dyn Signer>,
        persons: Vec<Name>,
        newest: Newest,
        mut disks: Disks,
    ) -> anyhow::Result<Arc<NewPolicy>> {
        let (engine, link) = node(fabric, device)?;
        let validator = engine
            .validator()
            .with_context(|| format!("node {} has no validator", device.node))?;
        let marks = match &disks.marks {
            Some(marks) => Arc::clone(marks),
            None => {
                let marks = SuspectMarks::open(
                    Arc::new(MemorySuspectStore::new()) as Arc<dyn SuspectStore>,
                    persons,
                    now_ms,
                )
                .map_err(|e| anyhow::anyhow!("suspect marks: {e}"))?;
                validator
                    .attach_suspect_marks(Arc::clone(&marks))
                    .map_err(|_| {
                        anyhow::anyhow!("node {} has suspect marks already", device.node)
                    })?;
                disks.marks = Some(Arc::clone(&marks));
                marks
            }
        };
        let own = public(&*key)?;
        let key_name = key.key_name().clone();
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(DeviceKey(key))));
        let store = Store::open(Arc::clone(&disks.objects) as Arc<dyn DataStore>)
            .map_err(|e| anyhow::anyhow!("open the store: {e}"))?;
        let ledger = LocalLedger::open(store, &[own])
            .map_err(|e| anyhow::anyhow!("open the ledger: {e}"))?;
        let objects = Arc::new(
            ndn_object::Objects::open_unreplayed(
                Arc::new(ledger),
                device.person.clone(),
                Arc::clone(&signer),
                own,
            )
            .map_err(|e| anyhow::anyhow!("open the objects: {e}"))?,
        );
        let keyring = Arc::clone(validator.keyring());
        let sources: Vec<Arc<dyn RevocationSource>> = vec![
            Arc::new(MarkRevocations::new(
                marks,
                Arc::clone(&keyring),
                Arc::clone(&objects),
            )),
            Arc::new(ContextRevocations::new(keyring)),
        ];
        let policy = ndn_policy::Policy::open(
            Arc::clone(&objects),
            Arc::clone(&disks.policy) as Arc<dyn DataStore>,
            Arc::new(ValidatorTrust::new(
                Arc::clone(&validator),
                key_name.clone(),
                now_ms,
            )) as Arc<dyn Trust>,
            sources,
        )
        .await
        .map_err(|e| anyhow::anyhow!("open the policy: {e}"))
        .map(Arc::new)?;
        let cancel = CancellationToken::new();
        let net = Arc::new(Net::new(engine.app_node(cancel.child_token()), LIFETIME));
        let started = Arc::new(NewPolicy {
            person: device.person.clone(),
            key: key_name,
            own: ndn_object::key_digest(&own),
            engine,
            link,
            signer,
            validator,
            objects,
            policy,
            net,
            cancel,
            disks,
            newest,
            claims: Mutex::new(Vec::new()),
            service: None,
        });
        started.serve_now(&device.person);
        // Let the serving task register its prefix before anything is asked.
        tokio::time::sleep(Duration::from_millis(1)).await;
        Ok(started)
    }

    /// As [`attach`](Self::attach), with the real service in place of what is put together here.
    /// `host`: what its person's agent is made of, the first time it starts.
    pub(crate) async fn serviced(
        fabric: &Fabric,
        device: &DeviceSpec,
        key: Arc<dyn Signer>,
        newest: Newest,
        host: impl FnOnce(Me, ForwarderEngine, Arc<dyn PacketSigner>) -> anyhow::Result<Host>,
        mut disks: Disks,
    ) -> anyhow::Result<Arc<NewPolicy>> {
        let (engine, link) = node(fabric, device)?;
        let public = public(&*key)?;
        let me = Me {
            person: device.person.clone(),
            device: device.name(),
            key: key.key_name().clone(),
            public,
        };
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(DeviceKey(key))));
        let agent = match &disks.agent {
            Some(agent) => Arc::clone(agent),
            None => SimAgent::new(host(me.clone(), engine.clone(), Arc::clone(&signer))?)?,
        };
        disks.agent = Some(Arc::clone(&agent));
        // What is asked under this person's name leaves for their other devices too.
        engine.strategy_table().insert(
            &device.person,
            Arc::new(ndn_strategy::MulticastStrategy::new())
                as Arc<dyn ndn_strategy::ErasedStrategy>,
        );
        // As a link's routes are laid: what the service registers beneath them keeps them.
        let routes = [Name::root(), device.person.clone()].map(|prefix| Route { prefix, cost: 0 });
        EngineFaces(engine.clone()).add_routes(link, &routes);
        let ds = Arc::clone(&disks.objects) as Arc<dyn DataStore>;
        let service = (agent.serves(ds).await)
            .map_err(|e| anyhow::anyhow!("the service of {}: {}", me.device, e.why))?;
        let kit = service.kit();
        Ok(Arc::new(NewPolicy {
            person: me.person,
            key: me.key,
            own: ndn_object::key_digest(&public),
            engine,
            link,
            signer,
            validator: kit.validator,
            objects: kit.objects,
            policy: kit.policy,
            net: Arc::new(kit.net),
            cancel: CancellationToken::new(),
            disks,
            newest,
            claims: Mutex::new(Vec::new()),
            service: Some(Serviced {
                changes: service.changes(),
                service: Arc::new(service),
                agent,
            }),
        }))
    }

    /// The real service, on a device that has it.
    pub(crate) fn service(&self) -> Option<&Serviced> {
        self.service.as_ref()
    }

    /// What changed since the last call, as whoever empties the notices' queue is told.
    pub(crate) fn changed(&self) -> Option<ndn_policy::Changed> {
        self.service.as_ref().map(|s| s.changes.take())
    }

    /// An application node on the device's forwarder, ending with the device.
    pub(crate) fn app_node(&self) -> ndn_app::Node {
        self.engine.app_node(self.cancel.child_token())
    }

    /// A connection of its own to the device's forwarder, ending with the device.
    pub(crate) fn app_face(&self) -> Arc<dyn ndn_app::Connection> {
        self.engine.app_face(self.cancel.child_token()).connection
    }

    /// What the device keeps through a restart.
    pub(crate) fn disks(&self) -> &Disks {
        &self.disks
    }

    /// The process ends: its faces and serving tasks with it.
    pub(crate) fn stop(&self) {
        self.cancel.cancel();
        if let Some(s) = &self.service {
            s.agent.kill();
            let service = Arc::clone(&s.service);
            // Of the dead process: nothing of it reaches the next one's disk, nor the network.
            tokio::spawn(async move {
                let _ = service.close().await;
            });
        }
    }

    /// Cancelled once the process ended.
    pub(crate) fn ended(&self) -> &CancellationToken {
        &self.cancel
    }

    /// The device's `ndn-object` versions and store.
    pub(crate) fn objects(&self) -> &Arc<ndn_object::Objects> {
        &self.objects
    }

    /// The device's `ndn-policy`.
    pub(crate) fn authority(&self) -> &Arc<ndn_policy::Policy> {
        &self.policy
    }

    /// The node's validator: the trust contexts and certificates it holds.
    pub(crate) fn validator(&self) -> &Arc<Validator> {
        &self.validator
    }

    /// The device's packet signer.
    pub(crate) fn signer(&self) -> &Arc<dyn PacketSigner> {
        &self.signer
    }

    /// The device's network access as `ndn-object` asks over it.
    pub(crate) fn net(&self) -> &Arc<Net> {
        &self.net
    }

    fn serve_now(&self, prefix: &Name) {
        self.engine.strategy_table().insert(
            prefix,
            Arc::new(ndn_strategy::MulticastStrategy::new())
                as Arc<dyn ndn_strategy::ErasedStrategy>,
        );
        self.engine.fib().add_nexthop(prefix, self.link, 0);
        let (net, store, cancel, prefix) = (
            Arc::clone(&self.net),
            self.objects.store().clone(),
            self.cancel.child_token(),
            prefix.clone(),
        );
        tokio::spawn(async move {
            if let Err(e) = net.serve(store, &prefix, cancel).await {
                tracing::warn!("serving {prefix} ended: {e}");
            }
        });
    }

    /// The claim on lane `lane` of `pid`'s stream: instance `i` claims lane `i`, so the lanes
    /// below are claimed first, each by its own instance (a live claim is returned unchanged).
    pub(crate) async fn claim(&self, pid: &Name, lane: u16) -> Result<Claim, Failure> {
        let held = self
            .claims
            .lock()
            .expect("the claims lock")
            .iter()
            .find(|(p, l, _)| p == pid && *l == lane)
            .map(|(_, _, c)| c.clone());
        if let Some(c) = held {
            return Ok(c);
        }
        // The first lane is the service's own.
        if let Some(s) = self.service.as_ref().filter(|_| lane == 0) {
            let p = PolicyId {
                owner: self.person.clone(),
                pid: pid.clone(),
            };
            return s.service.claim(&p).await.map_err(refused("claim"));
        }
        let ledger = self.objects.ledger();
        let mut claim = None;
        for i in 0..=lane {
            let mut instance = [0u8; 16];
            instance[..2].copy_from_slice(&i.to_be_bytes());
            claim = Some(
                ledger
                    .claim(self.own, pid, instance)
                    .await
                    .map_err(refused("claim"))?,
            );
        }
        let claim = claim.unwrap_or_else(|| unreachable!("lane 0 is always claimed"));
        if claim.stream.lane != lane {
            return Err(Failure::new(format!(
                "lane {lane} of {pid} is held by another instance (got lane {})",
                claim.stream.lane
            )));
        }
        self.claims
            .lock()
            .expect("the claims lock")
            .push((pid.clone(), lane, claim.clone()));
        Ok(claim)
    }

    /// The policy a `pol` version Name is a version of.
    pub(crate) fn policy_of(policy: &Name) -> Result<PolicyId, Failure> {
        let v = version(policy)?;
        Ok(PolicyId {
            owner: v.writer(),
            pid: v.pid(),
        })
    }

    /// The stream and position of a held version.
    pub(crate) fn position(&self, p: &PolicyId, v: &Name) -> Result<(StreamKey, u64), Failure> {
        let wire = self
            .objects
            .store()
            .fetch(v)
            .map_err(refused("read a version"))?
            .ok_or_else(|| Failure::new(format!("{v} is not held")))?;
        let env = envelope(&wire).map_err(refused("read a version"))?;
        Ok((
            StreamKey {
                key_digest: env.signer,
                pid: p.pid.clone(),
                lane: env.lane,
            },
            env.seq,
        ))
    }

    async fn edit(&self, p: &PolicyId, body: &mut PolicyBody, e: Edit) -> Result<(), Failure> {
        match e {
            Edit::Add(person) => {
                if !body.writers.contains(&person) {
                    body.writers.push(person);
                    body.writers.sort();
                }
            }
            Edit::Remove { person, keep } => {
                body.writers.retain(|w| *w != person);
                let mut upto = Vec::with_capacity(keep.len());
                for v in &keep {
                    upto.push(self.position(p, v)?);
                }
                let cut = self
                    .policy
                    .removal_cut(
                        p,
                        &person,
                        CutBound {
                            held_before_ms: None,
                            upto,
                        },
                    )
                    .await
                    .map_err(refused("removal_cut"))?;
                // The rid names the removal for ever; drawn here from what makes it unique in
                // this policy, so a run is the same every time.
                let n = body.removes.iter().filter(|r| r.person == person).count() as u64;
                let mut h = Sha256::new();
                h.update(p.pid.encode_to_tlv());
                h.update(person.encode_to_tlv());
                h.update(n.to_be_bytes());
                let rid: [u8; 16] = h.finalize()[..16].try_into().expect("16 octets");
                body.removes.push(Removal {
                    person,
                    rid,
                    cuts: cut.cuts,
                });
                body.removes
                    .sort_by(|a, b| (&a.person, a.rid).cmp(&(&b.person, b.rid)));
            }
            Edit::Readmit { person, after } => {
                let rid = body
                    .removes
                    .iter()
                    .rev()
                    .find(|r| {
                        r.person == person
                            && !body
                                .readmits
                                .iter()
                                .any(|a| a.person == person && a.rid == r.rid)
                    })
                    .map(|r| r.rid)
                    .ok_or_else(|| Failure::new(format!("{person} has no standing removal")))?;
                // FROM: just above each named version's position on its stream.
                let mut fp = Vec::with_capacity(after.len());
                for v in &after {
                    let (s, w) = self.position(p, v)?;
                    fp.push(FromPos {
                        key_digest: s.key_digest,
                        lane: s.lane,
                        wseq: w + 1,
                    });
                }
                fp.sort();
                body.readmits.push(Readmit {
                    person: person.clone(),
                    rid,
                    from: fp,
                });
                body.readmits
                    .sort_by(|a, b| (&a.person, a.rid).cmp(&(&b.person, b.rid)));
                if !body.writers.contains(&person) {
                    body.writers.push(person);
                    body.writers.sort();
                }
            }
            Edit::Keep {
                k,
                validity_s,
                disposable,
            } => {
                body.keep = Some(ndn_policy::Keep {
                    k,
                    validity_s,
                    disposable,
                });
            }
        }
        Ok(())
    }

    /// Fetch `ns`'s newest trust context past every cache and adopt it (by its name alone when
    /// none is held), then judge again. What `ndn-policy` (A2) and `ndn-access` (L3) call a
    /// context refreshed: when the fetch began, and the version it answered.
    pub(crate) async fn refresh_context(
        &self,
        ns: &Name,
    ) -> Result<(ndn_policy::Fetching, u64), Failure> {
        let keyring = self.validator.keyring();
        if keyring.held(ns).is_none() {
            let link = ndn_cert::AnchorLink::by_name(ns)
                .map_err(|e| Failure::new(format!("{ns}: no link by name: {e}")))?;
            let once = ndn_identity::Asking::once();
            ndn_identity::adopt_anchor_link_via_engine(&self.engine, keyring, &link, None, &once)
                .await
                .map_err(|e| Failure::new(format!("adopting {ns} by name: {e}")))?;
        }
        let began = self.policy.fetching();
        let answered = ndn_identity::refresh_context_via_engine(&self.engine, keyring, ns, None)
            .await
            .map_err(|e| Failure::new(format!("refreshing {ns}'s context: {e}")))?;
        let version = match answered {
            ndn_cert::ContextRefresh::Current { version } => version,
            ndn_cert::ContextRefresh::UpstreamOlder { offered, .. } => offered,
            ndn_cert::ContextRefresh::Updated(u) => u.context.version(),
        };
        self.judge_again().await?;
        self.policy.refreshed(ns, &began, version);
        Ok((began, version))
    }

    /// Whether the service's validator was given a certificate of `key` that the node holds. The
    /// world hands every node those of the persons it holds. The service gets them from whoever
    /// it follows a collection with, and a case may hand a version over without one.
    async fn node_certifies(&self, key: &Name) -> bool {
        if self.service.is_none() {
            return false;
        }
        let all = (self.engine.validator()).map_or_else(Vec::new, |v| v.cert_cache().all(key));
        let any = !all.is_empty();
        for cert in all {
            if let Some(issuer) = &cert.issuer {
                let node = self.engine.validator().expect("it gave this one");
                for of in node.cert_cache().all(issuer) {
                    self.validator.cert_cache().insert(of);
                }
            }
            self.validator.cert_cache().insert(cert);
        }
        if any {
            self.policy.fetched(key).await;
        }
        any
    }

    /// Judge again what arrivals and trust moves touched.
    async fn judge_again(&self) -> Result<(), Failure> {
        self.policy
            .refresh()
            .await
            .map(|_| ())
            .map_err(refused("refresh"))
    }
}

pub(crate) fn version(name: &Name) -> Result<VersionName, Failure> {
    VersionName::parse(name.clone()).map_err(refused("a version Name"))
}

/// The namespace `<ns>` of a trust-context Name `<ns>/32=trust-context/…` (a version, or the
/// metadata pointing to the newest); `None` for any other Name.
fn context_namespace(name: &Name) -> Option<Name> {
    let keyword = NameComponent::keyword(Bytes::from_static(
        ndn_security::trust_context::TRUST_CONTEXT_KEYWORD,
    ));
    let c = name.components();
    let at = c.iter().position(|x| *x == keyword)?;
    Some(Name::from_components(c[..at].iter().cloned()))
}

/// A refusal of `what` as a failure carrying its next step and its reason's kind (stage 3's
/// reasons, then stage 4's).
pub(crate) fn refused(what: &'static str) -> impl Fn(Refused) -> Failure {
    move |r: Refused| {
        let next = next_text(r.reason.next());
        let kind = REASONS
            .iter()
            .chain(crate::access::REASONS)
            .find(|(class, n, _)| *class == next && *n == r.reason.n())
            .map_or("Other", |(_, _, kind)| kind);
        Failure::answered(
            format!("{what}: refused {next} {}: {}", r.reason.n(), r.why),
            next,
            kind,
        )
    }
}

pub(crate) fn next_text(next: NextStep) -> &'static str {
    match next {
        NextStep::None => "None",
        NextStep::RetryLater => "RetryLater",
        NextStep::FixRequest => "FixRequest",
        NextStep::FixLocal => "FixLocal",
        NextStep::AskOwner => "AskOwner",
        NextStep::AskInviter => "AskInviter",
        NextStep::UseOtherDevice => "UseOtherDevice",
        NextStep::Enroll => "Enroll",
        NextStep::ProvideSecret => "ProvideSecret",
        NextStep::Upgrade => "Upgrade",
    }
}

fn admission(a: Admitted) -> Admission {
    match a {
        Admitted::Stored(_) => Admission::Stored,
        Admitted::Tombstoned(_) => Admission::Tombstoned,
        Admitted::Verified(_) => Admission::Verified,
        Admitted::Pending { want } => Admission::Pending { want },
    }
}

impl NewPolicy {
    async fn create_as(
        &self,
        id: &str,
        readable: &[u8],
        writers: &[Name],
    ) -> Result<Name, Failure> {
        let oid = Oid {
            root: ObjectRoot::derived(&self.person, id.as_bytes()),
            readable: vec![NameComponent::generic(Bytes::copy_from_slice(readable))],
        };
        let mut w = writers.to_vec();
        w.sort();
        w.dedup();
        let body = PolicyBody {
            scope: vec![Name::root()],
            writers: w,
            ..PolicyBody::default()
        };
        let claim = self.claim(&oid.pid(), 0).await?;
        let p = self
            .policy
            .create(&claim, oid, body)
            .await
            .map_err(refused("create"))?;
        let heads = self
            .policy
            .policy_heads(&p)
            .await
            .map_err(refused("policy_heads"))?;
        heads
            .into_iter()
            .next()
            .map(|v| v.name().clone())
            .ok_or_else(|| Failure::new("a created policy has no head"))
    }
}

#[async_trait::async_trait]
impl Policy for NewPolicy {
    fn person(&self) -> Name {
        self.person.clone()
    }

    fn key(&self) -> Name {
        self.key.clone()
    }

    fn key_digest(&self) -> [u8; 32] {
        self.own
    }

    async fn create(&self, id: &str, writers: &[Name]) -> Result<Name, Failure> {
        self.create_as(id, id.as_bytes(), writers).await
    }

    async fn create_shared(&self, id: &str, writers: &[Name]) -> Result<Name, Failure> {
        self.create_as(id, ndn_object::SHARED, writers).await
    }

    async fn change(&self, policy: &Name, edits: Vec<Edit>) -> Result<Name, Failure> {
        let p = Self::policy_of(policy)?;
        let (_, mut body) = self
            .policy
            .merge_base(&p)
            .await
            .map_err(refused("merge_base"))?;
        for e in edits {
            self.edit(&p, &mut body, e).await?;
        }
        let claim = self.claim(&p.pid, 0).await?;
        let v = self
            .policy
            .change(&claim, &p, body)
            .await
            .map_err(refused("change"))?;
        Ok(v.name().clone())
    }

    async fn put(&self, write: Write) -> Result<Name, Failure> {
        let pv = version(&write.policy)?;
        let parents = write
            .parents
            .iter()
            .map(version)
            .collect::<Result<Vec<_>, _>>()?;
        let claim = self.claim(&pv.pid(), write.lane).await?;
        let oid = Oid {
            root: ObjectRoot::derived(&write.owner, write.id.as_bytes()),
            readable: vec![NameComponent::generic(Bytes::copy_from_slice(
                write.id.as_bytes(),
            ))],
        };
        let v = self
            .objects
            .put(Draft {
                oid: Some(oid),
                kind: KIND_DATA_MIN,
                parents,
                policy: Some(pv),
                path: None,
                claim,
                value: Value::Plain(write.value),
            })
            .await
            .map_err(refused("put"))?;
        // Its own versions are judged like any other: index the stored copy.
        let wire = self
            .objects
            .store()
            .fetch(v.name())
            .map_err(refused("read back"))?
            .ok_or_else(|| Failure::new("a put version is not held"))?;
        self.policy.admit(wire).await.map_err(refused("admit"))?;
        Ok(v.name().clone())
    }

    async fn abandon(&self, policy: &Name, lane: u16, n: u8) -> Result<(), Failure> {
        let pv = version(policy)?;
        let claim = self.claim(&pv.pid(), lane).await?;
        self.objects
            .ledger()
            .reserve(&claim, n)
            .await
            .map(|_| ())
            .map_err(refused("reserve"))
    }

    async fn admit(&self, wire: Bytes) -> Result<Admission, Failure> {
        self.policy
            .admit(wire)
            .await
            .map(admission)
            .map_err(refused("admit"))
    }

    async fn fetch(&self, name: &Name) -> Result<Admission, Failure> {
        // A trust context a verdict wanted (its genesis, or the pointer to its newest version):
        // the namespace is adopted by its name alone, as a host adopts a self-certifying person
        // — the genesis checked against the name, the newest reached from it by continuity —
        // and the policy retries what waited on it.
        if let Some(ns) = context_namespace(name) {
            if self.validator.keyring().held(&ns).is_none() {
                let link = ndn_cert::AnchorLink::by_name(&ns)
                    .map_err(|e| Failure::new(format!("{name}: no link by name: {e}")))?;
                // Where the service runs, its agent takes them in and passes them on.
                let node = self.engine.validator();
                let agents = node.filter(|_| self.service.is_some());
                let holder = agents.as_ref().unwrap_or(&self.validator).keyring();
                let once = ndn_identity::Asking::once();
                ndn_identity::adopt_anchor_link_via_engine(
                    &self.engine,
                    holder,
                    &link,
                    None,
                    &once,
                )
                .await
                .map_err(|e| Failure::new(format!("adopting {ns} by name: {e}")))?;
                let arrives = async {
                    while self.validator.keyring().held(&ns).is_none() {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                tokio::time::timeout(Duration::from_secs(1), arrives)
                    .await
                    .map_err(|_| Failure::new(format!("{ns}, taken in, does not arrive")))?;
                self.judge_again().await?;
            }
            return Ok(Admission::Stored);
        }
        if self.node_certifies(name).await {
            return Ok(Admission::Stored);
        }
        let wire = self.net.fetch(name, None).await.map_err(refused("fetch"))?;
        if VersionName::parse(name.clone()).is_ok() {
            let admitted = self.admit(wire.clone()).await?;
            let mut any = false;
            if let Admission::Pending { want } = &admitted {
                for n in want {
                    any |= self.node_certifies(n).await;
                }
            }
            return match any {
                true => self.admit(wire).await,
                false => Ok(admitted),
            };
        }
        // A certificate a verdict wanted: the node's validator takes it, as its fetcher would.
        let data = ndn_packet::Data::decode(wire)
            .map_err(|e| Failure::new(format!("{name}: not a Data: {e}")))?;
        let cert = Certificate::decode(&data)
            .map_err(|e| Failure::new(format!("{name}: not a certificate: {e}")))?;
        self.validator.cert_cache().insert(cert);
        // What waited for it is judged again.
        self.policy.fetched(name).await;
        Ok(Admission::Stored)
    }

    fn wire(&self, name: &Name) -> Result<Option<Bytes>, Failure> {
        self.objects
            .store()
            .fetch(name)
            .map_err(refused("fetch from the store"))
    }

    fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Failure> {
        self.objects.store().copies(name).map_err(refused("copies"))
    }

    async fn judge(&self, name: &Name) -> Judged {
        let v = match VersionName::parse(name.clone()) {
            Ok(v) => v,
            Err(r) => {
                return Judged::Refused {
                    next: next_text(r.reason.next()),
                    n: r.reason.n(),
                };
            }
        };
        match self.policy.judge(&v).await {
            Verdict::Valid => Judged::Valid { writer: v.writer() },
            Verdict::Refused(r) => Judged::Refused {
                next: next_text(r.reason.next()),
                n: r.reason.n(),
            },
            Verdict::Unproven { want, .. } => Judged::Unproven { want },
        }
    }

    async fn policy_heads(&self, policy: &Name) -> Result<Vec<Name>, Failure> {
        let p = Self::policy_of(policy)?;
        Ok(self
            .policy
            .policy_heads(&p)
            .await
            .map_err(refused("policy_heads"))?
            .into_iter()
            .map(|v| v.name().clone())
            .collect())
    }

    async fn members(&self, policy: &Name) -> Result<MembersRead, Failure> {
        let p = Self::policy_of(policy)?;
        let m = self.policy.members(&p).await.map_err(refused("members"))?;
        Ok(MembersRead {
            writers: m.writers,
            removed: m.removed,
        })
    }

    async fn heads(&self, policy: &Name, of: &Name) -> Result<HeadsRead, Failure> {
        let p = Self::policy_of(policy)?;
        let oid = version(of)?.pid();
        let h = self
            .policy
            .heads(&p, &oid)
            .await
            .map_err(refused("heads"))?;
        Ok(HeadsRead {
            winner: h.winner.map(|v| v.name().clone()),
            all: h.all.into_iter().map(|v| v.name().clone()).collect(),
        })
    }

    fn take_changed(&self) -> Option<Vec<Name>> {
        let changed = self.changed();
        match changed.unwrap_or_else(|| self.policy.take_changed()) {
            ndn_policy::Changed::All => None,
            ndn_policy::Changed::These(those) => {
                Some(those.into_iter().map(|(_, oid)| oid).collect())
            }
        }
    }

    async fn refresh(&self) -> Result<(), Failure> {
        // This world serves no trust context by name: `World::spread` brings each new version to
        // the nodes it reaches. The newest one signed is what a fetch answers with now: where it
        // has not spread, the answer is not what the node holds, and opens nothing.
        let began = self.policy.fetching();
        let answered = (self.newest)(&self.person);
        self.judge_again().await?;
        if let Some(version) = answered {
            self.policy.refreshed(&self.person, &began, version);
        }
        if self.service.is_some() {
            // The service passes on what changed.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    }

    fn mark(&self, key: &Name, since_ms: u64) -> Result<(), Failure> {
        if let Some(s) = &self.service {
            s.agent.suspects(key, since_ms);
        }
        self.validator
            .suspect(key, since_ms)
            .map_err(refused("suspect"))
    }

    async fn ratify(&self, policy: &Name, keys: &[([u8; 32], u64)]) -> Result<RatifyRead, Failure> {
        let p = Self::policy_of(policy)?;
        let claim = self.claim(&p.pid, 0).await?;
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
            .policy
            .ratify(&claim, &p, &revoking)
            .await
            .map_err(refused("ratify"))?;
        Ok(RatifyRead {
            checkpoints: r
                .checkpoints
                .into_iter()
                .map(|v| v.name().clone())
                .collect(),
            not_adopted: r.not_adopted.into_iter().map(|n| n.version).collect(),
        })
    }

    async fn serve(&self, prefix: &Name) -> Result<(), Failure> {
        self.serve_now(prefix);
        tokio::time::sleep(Duration::from_millis(1)).await;
        Ok(())
    }

    async fn copied_key_signs(&self, data: DataBuilder) -> Result<Bytes, Failure> {
        self.signer
            .sign(data)
            .await
            .map_err(refused("the copied key"))
    }
}
