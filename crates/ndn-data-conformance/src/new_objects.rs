//! [`Objects`] over `ndn-object` (SHAPES-DATA-CORE §13.2): one `Store` on a [`CrashStore`] per
//! device, its `Objects` signing with the device's own key (the key every forwarder of the case
//! holds a certificate of, so its versions cross the fabric's validators), and its `Net` on an
//! app face of the device's node, serving the device's name and whatever else a case adds.
//!
//! A served prefix runs with the multicast strategy on the device's node and is routed both to
//! the serving app and over the device's link: an Interest from the network reaches the app, and
//! one the device itself sends under its own name (a version it lost, a restored device asking
//! for what it signed) reaches the app and the other devices alike, never only its own store.
//!
//! A kill, a power cut and a restore stop the run (its faces and serving tasks end with its
//! token; the `Objects` is dropped without `close`) and start another on the crash store's live
//! contents, its durable image, or the image given.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use ndn_app::{EngineAppExt, ForwarderEngine};
use ndn_heap::Name;
use ndn_object::{
    Admitted, Alert, Draft, Forget, Inserted, LocalLedger, Net, ObjectRoot, Oid, Store, Value,
    VersionName,
};
use ndn_packet::encode::DataBuilder;
use ndn_refusal::{NextStep, Refused};
use ndn_security::{Signer, TrustError};
use ndn_signer::{Claim, LocalSigner, PacketSigner, StreamLedger};
use ndn_sim::{Fabric, NodeId};
use ndn_sync::DataStore;
use tokio_util::sync::CancellationToken;

use crate::case::Failure;
use crate::crash_store::CrashStore;
use crate::objects::{ForgetHow, Kept, ObjectAlert, ObjectDraft, Objects, REASONS, Took};
use crate::provider::{DeviceSpec, Image};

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
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Bytes, TrustError>> + Send + 'a>> {
        self.0.sign(region)
    }

    fn sign_sync(&self, region: &[u8]) -> Result<Bytes, TrustError> {
        self.0.sign_sync(region)
    }
}

/// One run of the device's objects.
#[derive(Clone)]
struct Run {
    disk: Arc<CrashStore>,
    objects: Arc<ndn_object::Objects>,
    net: Arc<Net>,
    cancel: CancellationToken,
}

/// One device's objects over `ndn-object`.
pub(crate) struct NewObjects {
    writer: Name,
    engine: ForwarderEngine,
    /// The device's link to the hub.
    link: ndn_transport::FaceId,
    signer: Arc<dyn PacketSigner>,
    own: [u8; 32],
    /// What it serves: its own name, then what a case added.
    served: Mutex<Vec<Name>>,
    run: Mutex<Option<Run>>,
}

impl NewObjects {
    /// Start `device`'s objects on its node, on an empty store, signing with `key`.
    pub(crate) async fn attach(
        fabric: &Fabric,
        device: &DeviceSpec,
        key: Arc<dyn Signer>,
    ) -> anyhow::Result<Arc<NewObjects>> {
        let engine = fabric
            .engine_of(device.node)
            .with_context(|| format!("no engine on node {}", device.node))?;
        // The hub is node 0 of every case's fabric (`world::Net::start`).
        let link = fabric
            .face_between(device.node, NodeId(0))
            .with_context(|| format!("node {} has no link to the hub", device.node))?;
        let own: [u8; 32] = key
            .public_key()
            .context("the device's key has no public key")?
            .as_ref()
            .try_into()
            .context("the device's key is not Ed25519")?;
        let objects = Arc::new(NewObjects {
            writer: device.name(),
            engine,
            link,
            signer: Arc::new(LocalSigner::new(Arc::new(DeviceKey(key)))),
            own,
            served: Mutex::new(vec![device.name()]),
            run: Mutex::new(None),
        });
        objects.reach_out(&device.name());
        objects
            .start(Arc::new(CrashStore::default()))
            .await
            .map_err(|f| anyhow::anyhow!("{}: {f}", device.name()))?;
        Ok(objects)
    }

    /// `prefix` runs with the multicast strategy here and is routed over the device's link too.
    fn reach_out(&self, prefix: &Name) {
        self.engine.strategy_table().insert(
            prefix,
            Arc::new(ndn_strategy::MulticastStrategy::new())
                as Arc<dyn ndn_strategy::ErasedStrategy>,
        );
        self.engine.fib().add_nexthop(prefix, self.link, 0);
    }

    async fn start(&self, disk: Arc<CrashStore>) -> Result<(), Failure> {
        let store =
            Store::open(Arc::clone(&disk) as Arc<dyn DataStore>).map_err(refused("open"))?;
        let ledger = LocalLedger::open(store, &[self.own]).map_err(refused("open the ledger"))?;
        let objects = ndn_object::Objects::open(
            Arc::new(ledger),
            self.writer.clone(),
            Arc::clone(&self.signer),
            self.own,
        )
        .map_err(refused("open"))?;
        let cancel = CancellationToken::new();
        let net = Arc::new(Net::new(
            self.engine.app_node(cancel.child_token()),
            LIFETIME,
        ));
        let run = Run {
            disk,
            objects: Arc::new(objects),
            net,
            cancel,
        };
        let served = self.served.lock().expect("the served lock").clone();
        for prefix in &served {
            spawn_serve(&run, prefix);
        }
        *self.run.lock().expect("the run's lock") = Some(run);
        // Let the serving tasks register their prefixes before anything is asked.
        tokio::time::sleep(Duration::from_millis(1)).await;
        Ok(())
    }

    /// Stop the run: its serving tasks and faces end; its objects are dropped unclosed. Returns
    /// what `image` takes of its store at that instant; then a flush the dead process left held
    /// is released, so the blocking thread it waits on ends (on the dropped store).
    fn stop(
        &self,
        image: impl FnOnce(&CrashStore) -> BTreeMap<Name, Bytes>,
    ) -> Result<BTreeMap<Name, Bytes>, Failure> {
        let run = self
            .run
            .lock()
            .expect("the run's lock")
            .take()
            .ok_or_else(|| Failure::new("the device's objects are not running"))?;
        run.cancel.cancel();
        let kept = image(&run.disk);
        run.disk.hold(false);
        Ok(kept)
    }

    fn run(&self) -> Result<Run, Failure> {
        self.run
            .lock()
            .expect("the run's lock")
            .clone()
            .ok_or_else(|| Failure::new("the device's objects are not running"))
    }

    fn version(name: &Name) -> Result<VersionName, Failure> {
        VersionName::parse(name.clone()).map_err(refused("a version Name"))
    }

    /// The claim on lane `lane` of `pid`'s stream: instance `i` claims lane `i`, so the lanes
    /// below are claimed first, each by its own instance (a live claim is returned unchanged).
    async fn claim(run: &Run, pid: &Name, lane: u16) -> Result<Claim, Failure> {
        let ledger = run.objects.ledger();
        let digest = run.objects.key_digest();
        let mut claim = None;
        for i in 0..=lane {
            let mut instance = [0u8; 16];
            instance[..2].copy_from_slice(&i.to_be_bytes());
            claim = Some(
                ledger
                    .claim(digest, pid, instance)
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
        Ok(claim)
    }

    async fn draft(&self, run: &Run, d: ObjectDraft) -> Result<Draft, Failure> {
        let parents = d
            .parents
            .iter()
            .map(Self::version)
            .collect::<Result<Vec<_>, _>>()?;
        let policy = d.policy.as_ref().map(Self::version).transpose()?;
        let oid = Oid {
            root: ObjectRoot::derived(&self.writer, &d.id),
            readable: d
                .readable
                .into_iter()
                .map(|c| ndn_packet::NameComponent::generic(Bytes::from(c)))
                .collect(),
        };
        let pid = match &policy {
            Some(p) => p.pid(),
            None => oid.pid(),
        };
        Ok(Draft {
            oid: Some(oid),
            kind: d.kind,
            parents,
            policy,
            path: None,
            claim: Self::claim(run, &pid, d.lane).await?,
            value: Value::Plain(d.value),
        })
    }
}

fn spawn_serve(run: &Run, prefix: &Name) {
    let (net, store, cancel, prefix) = (
        Arc::clone(&run.net),
        run.objects.store().clone(),
        run.cancel.child_token(),
        prefix.clone(),
    );
    tokio::spawn(async move {
        if let Err(e) = net.serve(store, &prefix, cancel).await {
            tracing::warn!("serving {prefix} ended: {e}");
        }
    });
}

/// A refusal of `what` as a failure carrying its next step and its reason's kind.
fn refused(what: &'static str) -> impl Fn(Refused) -> Failure {
    move |r: Refused| {
        let next = next_text(r.reason.next());
        let kind = REASONS
            .iter()
            .find(|(class, n, _)| *class == next && *n == r.reason.n())
            .map_or("Other", |(_, _, kind)| kind);
        Failure::answered(
            format!("{what}: refused {next} {}: {}", r.reason.n(), r.why),
            next,
            kind,
        )
    }
}

fn next_text(next: NextStep) -> &'static str {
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

fn took(a: Admitted) -> Took {
    match a {
        Admitted::New(v) => Took::New(v.name().clone()),
        Admitted::Same(v) => Took::Same(v.name().clone()),
        Admitted::Equivocation(v) => Took::Equivocation(v.name().clone()),
    }
}

#[async_trait::async_trait]
impl Objects for NewObjects {
    fn writer(&self) -> Name {
        self.writer.clone()
    }

    fn insert(&self, wire: Bytes) -> Result<Kept, Failure> {
        let run = self.run()?;
        Ok(
            match run
                .objects
                .store()
                .insert(wire)
                .map_err(refused("insert"))?
            {
                Inserted::New => Kept::New,
                Inserted::Same => Kept::Same,
                Inserted::Equivocation { first } => Kept::Equivocation { first },
            },
        )
    }

    fn local(&self, name: &Name) -> Result<Option<Bytes>, Failure> {
        self.run()?
            .objects
            .store()
            .fetch(name)
            .map_err(refused("fetch from the store"))
    }

    fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Failure> {
        self.run()?
            .objects
            .store()
            .copies(name)
            .map_err(refused("copies"))
    }

    fn held(&self, prefix: &Name) -> Vec<Name> {
        self.run()
            .map(|r| r.objects.store().held(prefix))
            .unwrap_or_default()
    }

    fn forget(&self, name: &Name, how: ForgetHow) -> Result<(), Failure> {
        let how = match how {
            ForgetHow::Value => Forget::Value,
            ForgetHow::Whole => Forget::Whole,
        };
        self.run()?
            .objects
            .store()
            .forget(name, how)
            .map_err(refused("forget"))
    }

    async fn ask(&self, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Failure> {
        let run = self.run()?;
        run.net.fetch(name, digest).await.map_err(refused("ask"))
    }

    async fn put(&self, draft: ObjectDraft) -> Result<Name, Failure> {
        let run = self.run()?;
        let draft = self.draft(&run, draft).await?;
        let v = run.objects.put(draft).await.map_err(refused("put"))?;
        Ok(v.name().clone())
    }

    async fn put_many(&self, drafts: Vec<ObjectDraft>) -> Result<Vec<Name>, Failure> {
        let run = self.run()?;
        let mut ds = Vec::with_capacity(drafts.len());
        for d in drafts {
            ds.push(self.draft(&run, d).await?);
        }
        let vs = run
            .objects
            .put_many(ds)
            .await
            .map_err(refused("put_many"))?;
        Ok(vs.into_iter().map(|v| v.name().clone()).collect())
    }

    fn admit(&self, wire: Bytes) -> Result<Took, Failure> {
        self.run()?
            .objects
            .admit(wire)
            .map(took)
            .map_err(refused("admit"))
    }

    async fn fetch(&self, version: &Name) -> Result<Took, Failure> {
        let v = Self::version(version)?;
        let run = self.run()?;
        run.objects
            .fetch(&run.net, &v)
            .await
            .map(took)
            .map_err(refused("fetch"))
    }

    async fn value(&self, version: &Name, online: bool) -> Result<Bytes, Failure> {
        let v = Self::version(version)?;
        let run = self.run()?;
        let net = online.then_some(&*run.net);
        match run.objects.value(&v, net).await.map_err(refused("value"))? {
            Value::Plain(b) => Ok(b),
            Value::Sealed { .. } => Err(Failure::new(format!("{version} is sealed"))),
        }
    }

    fn alerts(&self) -> Vec<ObjectAlert> {
        let Ok(run) = self.run() else {
            return Vec::new();
        };
        run.objects
            .take_alerts()
            .into_iter()
            .map(|a| match a {
                Alert::RolledBack {
                    stream,
                    reserved,
                    seen,
                } => ObjectAlert::RolledBack {
                    pid: stream.pid,
                    lane: stream.lane,
                    reserved,
                    seen,
                },
                Alert::Equivocation { name, first, other } => {
                    ObjectAlert::Equivocation { name, first, other }
                }
            })
            .collect()
    }

    async fn serve(&self, prefix: &Name) -> Result<(), Failure> {
        let run = self.run()?;
        self.served
            .lock()
            .expect("the served lock")
            .push(prefix.clone());
        self.reach_out(prefix);
        spawn_serve(&run, prefix);
        tokio::time::sleep(Duration::from_millis(1)).await;
        Ok(())
    }

    async fn copied_key_signs(&self, data: DataBuilder) -> Result<Bytes, Failure> {
        self.signer
            .sign(data)
            .await
            .map_err(refused("the copied key"))
    }

    fn hold_flush(&self, on: bool) {
        if let Ok(run) = self.run() {
            run.disk.hold(on);
        }
    }

    async fn close(&self) -> Result<(), Failure> {
        self.run()?.objects.close().await.map_err(refused("close"))
    }

    async fn kill(&self) -> Result<(), Failure> {
        let kept = self.stop(CrashStore::live)?;
        self.start(Arc::new(CrashStore::booted(kept))).await
    }

    async fn crash(&self) -> Result<(), Failure> {
        let kept = self.stop(CrashStore::durable)?;
        self.start(Arc::new(CrashStore::booted(kept))).await
    }

    fn image(&self) -> Image {
        Image::new(self.run().map(|r| r.disk.durable()).unwrap_or_default())
    }

    async fn restore(&self, image: Image) -> Result<(), Failure> {
        let image = image
            .into_inner::<BTreeMap<Name, Bytes>>()
            .map_err(|_| Failure::new("not an image of an objects store"))?;
        self.stop(|_| BTreeMap::new())?;
        self.start(Arc::new(CrashStore::booted(image))).await
    }
}
