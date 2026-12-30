//! A device that keeps its collections with the real service (`ndn-data-service`), and the person's
//! agent as this world has one: the keys, trust contexts and certificates are those of the
//! device's node, and the relay reaches everybody by name, so there is no link to lay. What a real
//! agent changes in its forwarder (names carried, a person taken in) this one changes too.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_access::wire::WRAPPED_LEN;
use ndn_access::{HeldPersonKeys, PersonOpen};
use ndn_app::{Connection, EngineAppExt, ForwarderEngine};
use ndn_data_service::{Agent, Allowed, App, Event, Me, Right, Service, Serving};
use ndn_heap::Name;
use ndn_join::{Adoption, Anchor, Line, Stranger};
use ndn_pair_code::{HintCandidate, HintKind, LinkHint, introduction_prefixes};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{ContentKey, Keyring};
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_surface::Table;
use ndn_sync::{DataStore, SvsConfig};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::host::Listening;
use crate::new_join::Shown;
use crate::new_notices::Versions;
use crate::policy::now_ms;
use crate::world_common::{Newest, Route};

/// What a device's agent is made of.
pub(crate) struct Host {
    pub me: Me,
    pub engine: ForwarderEngine,
    pub signer: Arc<dyn PacketSigner>,
    /// The person's encryption keys on this device.
    pub enc: Arc<ndn_security::EncKeys>,
    pub versions: Versions,
    pub newest: Newest,
    pub route: Route,
    pub shown: Shown,
    pub listening: Listening,
    pub at: SocketAddr,
}

/// The person's agent on one device. It outlives the service, as the agent's process does.
pub(crate) struct SimAgent {
    host: Host,
    keys: HeldPersonKeys,
    contexts: watch::Sender<Arc<Vec<Bytes>>>,
    /// Who has the role hears of what changes here.
    role: Mutex<Option<mpsc::Sender<Event>>>,
    marks: Mutex<Vec<(Name, u64)>>,
    has_address: AtomicBool,
    /// Whom each adoption brought that nobody had before.
    adopted: Mutex<HashMap<[u8; 16], Name>>,
    void: Mutex<BTreeSet<[u8; 16]>>,
    carried: Mutex<BTreeSet<Name>>,
    /// How often each inviter was reached and not yet released.
    reached: Mutex<HashMap<Name, usize>>,
    table: Table,
    unwraps: AtomicU64,
    /// Ends the connections of the process that has the role.
    process: Mutex<CancellationToken>,
}

fn no(next: NextStep, why: impl std::fmt::Display) -> Refused {
    Refused {
        reason: Reason::new(next, 255),
        why: why.to_string(),
        retry_after_ms: None,
    }
}

/// The trust contexts `keyring` holds as an agent gives them: each person's newest, and the first
/// one of a person whose name proves their key.
fn held(keyring: &Keyring, versions: &Versions) -> Arc<Vec<Bytes>> {
    let mut all: Vec<_> = keyring.contexts();
    all.sort_by(|a, b| a.namespace().cmp(b.namespace()));
    let mut out = Vec::new();
    for ctx in all {
        let of = versions(ctx.namespace());
        let newest = usize::try_from(ctx.version()).unwrap_or(usize::MAX);
        if newest > 1 && ndn_cert::AnchorLink::by_name(ctx.namespace()).is_ok() {
            out.extend(of.first().cloned());
        }
        out.extend(newest.checked_sub(1).and_then(|at| of.get(at).cloned()));
    }
    Arc::new(out)
}

impl SimAgent {
    pub(crate) fn new(host: Host) -> anyhow::Result<Arc<SimAgent>> {
        let validator = host
            .engine
            .validator()
            .ok_or_else(|| anyhow::anyhow!("the device's node has no validator"))?;
        let keyring = Arc::clone(validator.keyring());
        let keys = HeldPersonKeys::new(
            Arc::clone(&host.enc),
            Arc::clone(&keyring),
            host.me.person.clone(),
            host.me.key.clone(),
        );
        let digest = ndn_object::key_digest(&host.me.public);
        (host.listening.lock().expect("the host's lock")).insert(host.at, digest);
        let table = Table::new(
            host.me.device.clone(),
            host.me.person.clone(),
            now_ms,
            Box::new(|_, _, _| Box::pin(async { Ok(()) })),
        );
        let agent = Arc::new(SimAgent {
            keys,
            contexts: watch::Sender::new(held(&keyring, &host.versions)),
            role: Mutex::default(),
            marks: Mutex::default(),
            has_address: AtomicBool::new(true),
            adopted: Mutex::default(),
            void: Mutex::default(),
            carried: Mutex::default(),
            reached: Mutex::default(),
            table,
            unwraps: AtomicU64::new(0),
            process: Mutex::default(),
            host,
        });
        let me = Arc::downgrade(&agent);
        keyring.on_adoption(move |_| {
            if let Some(me) = me.upgrade() {
                me.keeps_contexts();
            }
        });
        Ok(agent)
    }

    /// Start the service on `ds`.
    pub(crate) async fn serves(
        self: &Arc<SimAgent>,
        ds: Arc<dyn DataStore>,
    ) -> Result<Service, Refused> {
        let agent = Arc::clone(self) as Arc<dyn Agent>;
        Service::open_over(ds, agent, now_ms, SvsConfig::wan()).await
    }

    /// The service's process is gone at once, with its connections.
    pub(crate) fn kill(&self) {
        std::mem::take(&mut *self.process.lock().expect("the agent's lock")).cancel();
        *self.role.lock().expect("the agent's lock") = None;
        self.table.end();
    }

    fn keyring(&self) -> Arc<Keyring> {
        let validator = self.host.engine.validator();
        Arc::clone(validator.expect("looked at in `new`").keyring())
    }

    fn keeps_contexts(&self) {
        let now = held(&self.keyring(), &self.host.versions);
        self.contexts.send_if_modified(|was| {
            let changed = *was != now;
            *was = now;
            changed
        });
    }

    fn tell(&self, event: Event) {
        if let Some(role) = &*self.role.lock().expect("the agent's lock") {
            let _ = role.try_send(event);
        }
    }

    /// The person marks `key` as suspected since `since` (ms).
    pub(crate) fn suspects(&self, key: &Name, since: u64) {
        let all = {
            let mut marks = self.marks.lock().expect("the agent's lock");
            marks.retain(|(k, _)| k != key);
            marks.push((key.clone(), since));
            marks.clone()
        };
        self.tell(Event::Marks(all));
    }

    pub(crate) fn has_address(&self, has: bool) {
        self.has_address.store(has, Ordering::Relaxed);
        self.tell(Event::Address(self.address()));
    }

    fn address(&self) -> Option<LinkHint> {
        let here = LinkHint {
            key: ndn_object::key_digest(&self.host.me.public),
            candidates: vec![HintCandidate {
                kind: HintKind::Host,
                addr: self.host.at,
            }],
        };
        self.has_address.load(Ordering::Relaxed).then_some(here)
    }

    /// How often a content key was asked of the person's keys.
    pub(crate) fn unwraps(&self) -> u64 {
        self.unwraps.load(Ordering::Relaxed)
    }

    /// Whether what comes under `prefix` crosses this node unproven.
    fn transit(&self, prefix: &Name, on: bool) {
        let transit = self.host.engine.transit();
        match on {
            true => transit.add(prefix, || {}),
            false => transit.remove(prefix, || {}),
        }
    }
}

impl Agent for SimAgent {
    fn me(&self) -> Me {
        self.host.me.clone()
    }

    fn who<'a>(&'a self, _: &'a [u8; 16]) -> BoxFuture<'a, Result<App, Refused>> {
        Box::pin(async { Err(no(NextStep::FixRequest, "no program has a pass here")) })
    }

    fn made<'a>(&'a self, _: &'a str, _: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async {
            Err(no(
                NextStep::FixRequest,
                "there is no app in a sandbox here",
            ))
        })
    }

    fn asked(&self, _: &str, _: &Name, _: Right) {}

    /// No device of this world is paired again by a code.
    fn accepted_key(&self) -> BoxFuture<'_, Result<Option<[u8; 32]>, Refused>> {
        Box::pin(async { Ok(None) })
    }

    /// Nobody in this world is known by two root keys.
    fn line_of<'a>(&'a self, _: &'a Stranger) -> BoxFuture<'a, Result<Line, Refused>> {
        Box::pin(async { Err(no(NextStep::RetryLater, "this world reads no other line")) })
    }

    fn ask_about(&self, _: &Stranger, _: &Line) {}

    /// The world links its devices itself.
    fn known<'a>(&'a self, _: &'a [(Name, LinkHint)]) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async { Ok(()) })
    }

    fn signer(&self) -> Arc<dyn PacketSigner> {
        Arc::clone(&self.host.signer)
    }

    fn serve(&self) -> BoxFuture<'_, Result<Serving, Refused>> {
        Box::pin(async move {
            let mut role = self.role.lock().expect("the agent's lock");
            if role.as_ref().is_some_and(|tx| !tx.is_closed()) {
                return Err(no(NextStep::RetryLater, "another program has the role"));
            }
            let (tx, events) = mpsc::channel(256);
            let _ = tx.try_send(Event::Address(self.address()));
            *role = Some(tx);
            Ok(Serving {
                marks: self.marks.lock().expect("the agent's lock").clone(),
                allowed: Vec::<(String, Allowed)>::new(),
                events,
            })
        })
    }

    fn connection(&self) -> BoxFuture<'_, Result<Arc<dyn Connection>, Refused>> {
        Box::pin(async move {
            let until = (self.process.lock().expect("the agent's lock")).child_token();
            Ok(self.host.engine.app_face(until).connection)
        })
    }

    fn chain(&self) -> BoxFuture<'_, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            let validator = self.host.engine.validator().expect("looked at in `new`");
            let certs = validator.cert_cache();
            let mut chain = Vec::new();
            let mut key = Some(self.host.me.key.clone());
            while let Some(k) = key.take() {
                let newest = certs.all(&k).into_iter().max_by_key(|c| c.valid_until);
                if let Some(c) = newest.filter(|_| chain.len() < 8) {
                    chain.extend(c.data_wire());
                    key = (c.issuer.as_ref())
                        .map(|i| (**i).clone())
                        .filter(|i| *i != k);
                }
            }
            Ok(chain)
        })
    }

    fn contexts(&self) -> watch::Receiver<Arc<Vec<Bytes>>> {
        self.contexts.subscribe()
    }

    fn tags<'a>(&'a self, t_pub: &'a [u8; 32]) -> BoxFuture<'a, Result<Vec<[u8; 16]>, Refused>> {
        self.keys.tags(t_pub)
    }

    fn unwrap<'a>(
        &'a self,
        t_pub: &'a [u8; 32],
        name: &'a Name,
        wrapped: &'a [u8; WRAPPED_LEN],
    ) -> BoxFuture<'a, Result<ContentKey, Refused>> {
        self.unwraps.fetch_add(1, Ordering::Relaxed);
        self.keys.unwrap(t_pub, name, wrapped)
    }

    fn anchor(&self) -> BoxFuture<'_, Result<Anchor, Refused>> {
        Box::pin(async move {
            (self.host.shown)()
                .ok_or_else(|| no(NextStep::FixLocal, "this person has no trust context"))
        })
    }

    fn adopt<'a>(&'a self, id: [u8; 16], a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let keyring = self.keyring();
            let ns = &a.link().namespace;
            let known = keyring.held(ns).is_some();
            ndn_cert::adopt_introduced(&keyring, a.link(), a.lineage(), |_| Ok(()))
                .await
                .map_err(|e| no(NextStep::FixRequest, e))?;
            if self.void.lock().expect("the agent's lock").contains(&id) {
                if !known {
                    keyring.forget(ns);
                }
                return Err(no(NextStep::RetryLater, "it was undone"));
            }
            if !known {
                (self.adopted.lock().expect("the agent's lock")).insert(id, ns.clone());
            }
            (self.host.route)(ns);
            self.keeps_contexts();
            Ok(())
        })
    }

    fn unadopt(&self, id: [u8; 16]) -> BoxFuture<'_, Result<(), Refused>> {
        Box::pin(async move {
            self.void.lock().expect("the agent's lock").insert(id);
            let brought = self.adopted.lock().expect("the agent's lock").remove(&id);
            if let Some(ns) = brought {
                self.keyring().forget(&ns);
                self.keeps_contexts();
            }
            Ok(())
        })
    }

    fn links<'a>(&'a self, command: &'a Bytes) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move { self.table.apply(command).map(|_| ()) })
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        _: Duration,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let mut reached = self.reached.lock().expect("the agent's lock");
            *reached.entry(inviter.clone()).or_default() += 1;
            for prefix in introduction_prefixes(inviter) {
                self.transit(&prefix, true);
            }
            let listening = self.host.listening.lock().expect("the host's lock");
            match at.filter(|at| !listening.contains_key(at)) {
                None => Ok(()),
                Some(at) => Err(no(NextStep::RetryLater, format!("nobody listens at {at}"))),
            }
        })
    }

    fn release<'a>(&'a self, inviter: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let mut reached = self.reached.lock().expect("the agent's lock");
            for _ in 0..reached.remove(inviter).unwrap_or(0) {
                for prefix in introduction_prefixes(inviter) {
                    self.transit(&prefix, false);
                }
            }
            Ok(())
        })
    }

    /// A person whom somebody publishes here is fetched from them. The others' contexts come to
    /// the nodes by themselves (`World::spread`): the newest one signed is what a fetch answers.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<u64, Refused>> {
        Box::pin(async move {
            let (engine, keyring) = (&self.host.engine, self.keyring());
            if ndn_cert::AnchorLink::by_name(person).is_err() {
                let newest = (self.host.newest)(person);
                return newest.ok_or_else(|| no(NextStep::RetryLater, "nobody publishes them"));
            }
            let answered = ndn_identity::refresh_context_via_engine(engine, &keyring, person, None)
                .await
                .map_err(|e| no(NextStep::RetryLater, e))?;
            Ok(match answered {
                ndn_cert::ContextRefresh::Current { version } => version,
                ndn_cert::ContextRefresh::UpstreamOlder { offered, .. } => offered,
                ndn_cert::ContextRefresh::Updated(u) => u.context.version(),
            })
        })
    }

    fn carry<'a>(
        &'a self,
        groups: &'a [Name],
        persons: &'a [Name],
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            for group in groups {
                // `<owner>/32=sync/<gid>`.
                let c = group.components();
                let at = c
                    .iter()
                    .position(|x| x.typ == ndn_packet::tlv_type::KEYWORD);
                let owner = Name::from_components(c[..at.unwrap_or(c.len())].iter().cloned());
                (self.host.route)(&owner);
            }
            let persons: BTreeSet<Name> = persons.iter().cloned().collect();
            let mut carried = self.carried.lock().expect("the agent's lock");
            for gone in carried.difference(&persons) {
                self.transit(gone, false);
            }
            for new in persons.difference(&carried) {
                self.transit(new, true);
            }
            *carried = persons;
            Ok(())
        })
    }
}
