//! [`Notices`] over `ndn-notice` (SHAPES-DATA-CORE §13.5): one device's notices over its writer
//! authority (`new_policy`), its groups' Sync Interests on an app face of its own, its notices
//! and held copies served under `/<device>/32=ntc` and `/<device>/32=held`, and the host's part
//! with trust contexts: a namespace not held is adopted by its name, from whoever serves it or
//! from a member's held copies, and the versions held are given to others.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::{CertError, client::CaExchange};
use ndn_heap::Name;
use ndn_notice::{Changed, Notice};
use ndn_object::Net;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, NameComponent};
use ndn_security::{Keyring, trust_context::TRUST_CONTEXT_KEYWORD};
use ndn_sync::{DataStore, SvsConfig};
use tokio_util::sync::CancellationToken;

use crate::case::Failure;
use crate::new_policy::{NewPolicy, refused};
use crate::notices::{Notices, Standing};

/// How long one ask over the network waits for its answer.
const LIFETIME: Duration = Duration::from_secs(2);

/// The versions of a person's trust context signed so far, oldest first.
pub(crate) type Versions = Arc<dyn Fn(&Name) -> Vec<Bytes> + Send + Sync>;

/// The host's part with trust contexts.
struct Host {
    me: Weak<Host>,
    keyring: Arc<Keyring>,
    net: Arc<Net>,
    versions: Versions,
    /// The namespaces being adopted, and who may have their contexts.
    wanted: Mutex<Vec<(Name, Vec<Name>)>>,
    ended: CancellationToken,
}

/// `<ns>/32=trust-context`.
fn context_of(ns: &Name) -> Name {
    ns.clone()
        .append_component(NameComponent::keyword(Bytes::from_static(
            TRUST_CONTEXT_KEYWORD,
        )))
}

/// What a namespace publishes, asked of one source: by name, or as a device's held copies.
struct From<'a> {
    net: &'a Net,
    holder: Option<Name>,
    ns: Name,
}

impl CaExchange for From<'_> {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let ask = Interest::decode(interest).map_err(|e| CertError::Transport(e.to_string()))?;
        let miss = |e: ndn_refusal::Refused| CertError::Transport(e.why);
        let context = context_of(&self.ns);
        let by_name = ask
            .name
            .components()
            .last()
            .is_some_and(|c| c.as_version().is_some());
        let of = if by_name { &*ask.name } else { &context };
        let wire = match &self.holder {
            None if by_name => self.net.fetch(of, None).await.map_err(miss)?,
            // The newest version's pointer has a name of its own at its publisher: a host asks
            // members, who hold the versions.
            None => return Err(CertError::Transport("asked of members only".into())),
            Some(h) => self.net.fetch_held(h, of, None).await.map_err(miss)?,
        };
        let held = Data::decode(wire).map_err(|e| CertError::Transport(e.to_string()))?;
        if by_name {
            return Ok(held);
        }
        // The pointer to the newest version, which a digest signs wherever it comes from.
        let pointer = DataBuilder::new((*ask.name).clone(), &held.name.encode_to_tlv());
        Data::decode(pointer.sign_digest_sha256()).map_err(|e| CertError::Transport(e.to_string()))
    }
}

impl Host {
    /// Adopt `ns`, asking each device named meanwhile in turn, until it is held.
    async fn adopt(self: Arc<Self>, ns: Name) {
        let mut pause = Duration::from_millis(250);
        while self.keyring.held(&ns).is_none() {
            let sources = {
                let wanted = self.wanted.lock().expect("the wanted lock");
                (wanted.iter().find(|(n, _)| *n == ns)).map_or_else(Vec::new, |(_, s)| s.clone())
            };
            for holder in sources {
                let mut from = From {
                    net: &self.net,
                    holder: Some(holder),
                    ns: ns.clone(),
                };
                let got = ndn_cert::adopt_by_name(&self.keyring, None, &mut from, &ns, None);
                match got.await {
                    Ok(_) => break,
                    Err(e) => tracing::debug!(%ns, "not adopted from a held copy: {e}"),
                }
            }
            tokio::select! {
                () = self.ended.cancelled() => return,
                () = tokio::time::sleep(pause) => {}
            }
            pause = (pause * 2).min(Duration::from_secs(16));
        }
        self.wanted
            .lock()
            .expect("the wanted lock")
            .retain(|(n, _)| *n != ns);
    }
}

impl ndn_notice::Contexts for Host {
    fn want(&self, name: &Name, sources: Vec<Name>) {
        let c = name.components();
        let Some(at) = c
            .iter()
            .position(|x| x.value.as_ref() == TRUST_CONTEXT_KEYWORD)
        else {
            return;
        };
        let ns = Name::from_components(c[..at].iter().cloned());
        // A newer version of a context held comes with context sync (`World::spread`).
        let Some(me) = self
            .me
            .upgrade()
            .filter(|_| self.keyring.held(&ns).is_none())
        else {
            return;
        };
        let mut wanted = self.wanted.lock().expect("the wanted lock");
        if let Some((_, s)) = wanted.iter_mut().find(|(n, _)| *n == ns) {
            *s = sources;
            return;
        }
        wanted.push((ns.clone(), sources));
        drop(wanted);
        tokio::spawn(me.adopt(ns));
    }

    fn held(&self, person: &Name) -> Vec<Bytes> {
        let upto = self.keyring.held(person).map_or(0, |c| c.version());
        let mut all = (self.versions)(person);
        all.truncate(usize::try_from(upto).unwrap_or(usize::MAX));
        all
    }
}

/// One device's notices over `ndn-notice`.
pub(crate) struct NewNotices {
    policy: Arc<NewPolicy>,
    notices: Arc<ndn_notice::Notices>,
    device: Name,
    /// The application node answering for the device's notices and held copies.
    _answering: Option<(ndn_app::Node, Vec<ndn_app::ServeGuard>)>,
}

impl NewNotices {
    /// The device's `ndn-notice`.
    pub(crate) fn inner(&self) -> &Arc<ndn_notice::Notices> {
        &self.notices
    }
    /// `ndn-notice` over `policy`'s device `device`.
    pub(crate) async fn attach(
        policy: Arc<NewPolicy>,
        versions: Versions,
        device: Name,
    ) -> anyhow::Result<Arc<NewNotices>> {
        let net = Arc::new(Net::new(policy.app_node(), LIFETIME));
        let host = Arc::new_cyclic(|me| Host {
            me: me.clone(),
            keyring: Arc::clone(policy.validator().keyring()),
            net,
            versions,
            wanted: Mutex::default(),
            ended: policy.ended().clone(),
        });
        let notices = ndn_notice::Notices::open(
            Arc::clone(policy.authority()),
            Arc::clone(policy.objects()),
            Arc::clone(policy.signer()),
            Arc::clone(policy.validator()),
            Net::new(policy.app_node(), LIFETIME),
            policy.app_face(),
            Arc::clone(&policy.disks().notices) as Arc<dyn DataStore>,
            host,
            device.clone(),
            ndn_notice::Config {
                svs: SvsConfig::wan(),
                hold: false,
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("open the notices: {}", e.why))?;
        let app = policy.app_node();
        let mut guards = Vec::new();
        for word in [b"ntc".as_slice(), b"held"] {
            let prefix = device
                .clone()
                .append_component(NameComponent::keyword(Bytes::copy_from_slice(word)));
            let me = Arc::downgrade(&notices);
            let guard = app
                .serve(prefix, move |interest, responder| {
                    let answer = me.upgrade().and_then(|n| n.answer(&interest));
                    async move {
                        if let Some(wire) = answer {
                            let _ = responder.respond_bytes(wire).await;
                        }
                    }
                })
                .await?;
            guards.push(guard);
        }
        // The notices end with the process, whoever still holds them.
        let (me, ended) = (Arc::downgrade(&notices), policy.ended().clone());
        tokio::spawn(async move {
            ended.cancelled().await;
            if let Some(n) = me.upgrade() {
                let _ = n.close().await;
            }
        });
        Ok(Arc::new(NewNotices {
            policy,
            notices,
            device,
            _answering: Some((app, guards)),
        }))
    }

    /// The notices of `policy`'s device `device`, which the real service runs and answers for.
    pub(crate) fn serviced(policy: Arc<NewPolicy>, device: Name) -> Option<Arc<NewNotices>> {
        let notices = policy.service()?.service.kit().notices;
        Some(Arc::new(NewNotices {
            policy,
            notices,
            device,
            _answering: None,
        }))
    }
}

#[async_trait::async_trait]
impl Notices for NewNotices {
    fn device(&self) -> Name {
        self.device.clone()
    }

    async fn join(&self, policy: &Name) -> Result<(), Failure> {
        let p = NewPolicy::policy_of(policy)?;
        match self.policy.service() {
            Some(s) => s.service.follow(&p, &[], &self.device).await,
            None => self.notices.join(&p).await,
        }
        .map_err(refused("join"))
    }

    async fn announced(&self, policy: &Name) -> Result<(), Failure> {
        let p = NewPolicy::policy_of(policy)?;
        self.notices
            .announced(&p)
            .await
            .map_err(refused("announced"))
    }

    fn hold(&self, on: bool) {
        self.notices.hold(on);
    }

    fn want(&self, policy: &Name, names: &[Name]) -> Result<(), Failure> {
        self.notices.want(&NewPolicy::policy_of(policy)?, names);
        Ok(())
    }

    fn standing(&self, policy: &Name) -> Result<Standing, Failure> {
        let s = self.notices.status(&NewPolicy::policy_of(policy)?);
        Ok(Standing {
            devices: s.devices,
            owed: s.owed,
            unproven: s.unproven,
            on_hold: s.on_hold,
        })
    }

    fn forks(&self) -> usize {
        self.notices.take_alerts().len()
    }

    fn take_changed(&self) -> Option<Vec<Name>> {
        let changed = self.policy.changed();
        match changed.unwrap_or_else(|| self.notices.take_changed()) {
            Changed::All => None,
            Changed::These(those) => Some(those.into_iter().map(|(_, oid)| oid).collect()),
        }
    }

    async fn fetch_value(&self, policy: &Name, version: &Name) -> Result<(), Failure> {
        let net = self.notices.net(&NewPolicy::policy_of(policy)?);
        let v = crate::new_policy::version(version)?;
        self.policy
            .objects()
            .value(&v, Some(&net))
            .await
            .map(|_| ())
            .map_err(refused("fetch the value"))
    }

    fn hold_certificates_of(&self, key: &Name) -> Result<(), Failure> {
        let store = self.policy.objects().store();
        for full in store.held(key) {
            store
                .forget(&full, ndn_object::Forget::Whole)
                .map_err(refused("forget a certificate"))?;
        }
        for c in self.policy.validator().cert_cache().all(key) {
            if let Some(wire) = c.data_wire() {
                store.insert(wire).map_err(refused("keep a certificate"))?;
            }
        }
        Ok(())
    }

    fn log(&self, policy: &Name, device: &Name) -> Result<Vec<(u64, Bytes)>, Failure> {
        let gid = ndn_notice::wire::gid_of(&NewPolicy::policy_of(policy)?);
        let store = self.policy.objects().store();
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for full in store.held(&Notice::prefix_of(device, &gid)) {
            let wire = store
                .fetch(&full)
                .map_err(refused("read a notice"))?
                .ok_or_else(|| Failure::new(format!("{full} is listed and not held")))?;
            let n = Notice::decode(&wire).map_err(refused("read a notice"))?;
            if seen.insert(full) {
                out.push((n.seq, wire));
            }
        }
        out.sort_by_key(|(seq, _)| *seq);
        Ok(out)
    }
}
