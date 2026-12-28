//! [`Joining`] over `ndn-join`: one device's codes and joins over its writer authority, access and
//! notices, and the host they ask to take a person in, to follow a collection and to reach an
//! inviter.
//!
//! The relay of the simulated world reaches everybody by name, so the host lays no link: an address
//! answers when a device listens there. What a link would change is what the device's forwarder
//! takes unvalidated, and that the host does as a real one: the names of an inviter while they are
//! reached, and those of persons in a collection whom it holds nothing of.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use ndn_access::ValidatorPersonKeys;
use ndn_app::ForwarderEngine;
use ndn_heap::Name;
use ndn_join::{Adoption, Anchor, CodeState, Config, Joins, Offer, Parts, Role};
use ndn_pair_code::{HintCandidate, HintKind, LinkHint, introduction_prefixes};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::BoxFuture;
use ndn_surface::{Departure, Grant};
use ndn_sync::DataStore;

use crate::case::Failure;
use crate::host::Listening;
use crate::join::{CodeHeld, CodeIs, CodeMade, CodeOffer, JoinedRead, Joining};
use crate::new_access::NewAccess;
use crate::new_notices::NewNotices;
use crate::new_policy::{NewPolicy, next_text, refused};
use crate::world_common::Route;

/// What a device shows of its own person now.
pub(crate) type Shown = Arc<dyn Fn() -> Option<Anchor> + Send + Sync>;

/// The clock of codes: it goes with the case's virtual time, so that a case that lets a day pass
/// sees a code end.
fn now_ms() -> u64 {
    static START: LazyLock<(Instant, u64)> =
        LazyLock::new(|| (Instant::now(), crate::policy::now_ms()));
    let (at, ms) = *START;
    let since = tokio::time::Instant::now().into_std();
    ms + since.saturating_duration_since(at).as_millis() as u64
}

/// What this stand-in host refuses: `n` is its own.
fn host_refuses(next: NextStep, why: String) -> Refused {
    Refused {
        reason: Reason::new(next, 255),
        why,
        retry_after_ms: None,
    }
}

struct Host {
    policy: Arc<NewPolicy>,
    access: Arc<NewAccess>,
    notices: Arc<NewNotices>,
    engine: ForwarderEngine,
    route: Route,
    shown: Shown,
    hint: LinkHint,
    has_address: AtomicBool,
    listening: Listening,
    /// The persons carried in transit now.
    carried: Mutex<BTreeSet<Name>>,
    /// How many times each inviter was reached and not yet released.
    reached: Mutex<HashMap<Name, usize>>,
}

impl Host {
    fn transit(&self, prefix: &Name, on: bool) {
        let transit = self.engine.transit();
        match on {
            true => transit.add(prefix, || {}),
            false => transit.remove(prefix, || {}),
        }
    }
}

impl ndn_join::Host for Host {
    fn anchor(&self) -> Option<Anchor> {
        (self.shown)()
    }

    fn adopt<'a>(&'a self, a: &'a Adoption) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let keyring = self.policy.validator().keyring();
            // The mark of an offline adoption is a daemon's record, which this world does not keep.
            ndn_cert::adopt_introduced(keyring, a.link(), a.lineage(), |_| Ok(()))
                .await
                .map_err(|e| host_refuses(NextStep::FixRequest, e.to_string()))?;
            (self.route)(&a.link().namespace);
            Ok(())
        })
    }

    /// The certificate of the encryption key the context lists is held already: the world hands
    /// every one to every device as it is issued.
    fn refresh<'a>(&'a self, person: &'a Name) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            let (began, version) = (self.policy.refresh_context(person).await)
                .map_err(|e| host_refuses(NextStep::RetryLater, e.detail))?;
            self.access.inner().refreshed(person, &began, version);
            Ok(())
        })
    }

    fn follow<'a>(
        &'a self,
        p: &'a PolicyId,
        want: &'a [Name],
        by: &'a Name,
    ) -> BoxFuture<'a, Result<(), Refused>> {
        Box::pin(async move {
            (self.route)(&p.owner);
            let notices = self.notices.inner();
            notices.join(p).await?;
            notices.want_from(p, want, by);
            Ok(())
        })
    }

    fn carry(&self, persons: &BTreeSet<Name>) {
        let mut carried = self.carried.lock().expect("the host's lock");
        for gone in carried.difference(persons) {
            self.transit(gone, false);
        }
        for new in persons.difference(&carried) {
            self.transit(new, true);
        }
        carried.clone_from(persons);
    }

    fn addresses(&self) -> Option<LinkHint> {
        let has = self.has_address.load(Ordering::Relaxed);
        has.then(|| self.hint.clone())
    }

    fn reach<'a>(
        &'a self,
        inviter: &'a Name,
        at: Option<SocketAddr>,
        _within: Duration,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut reached = self.reached.lock().expect("the host's lock");
            *reached.entry(inviter.clone()).or_default() += 1;
            for prefix in introduction_prefixes(inviter) {
                self.transit(&prefix, true);
            }
            let listening = self.listening.lock().expect("the host's lock");
            match at.filter(|at| !listening.contains_key(at)) {
                None => Ok(()),
                Some(at) => Err(format!("nobody listens at {at}")),
            }
        })
    }

    fn release(&self, inviter: &Name) {
        let times = self
            .reached
            .lock()
            .expect("the host's lock")
            .remove(inviter);
        for _ in 0..times.unwrap_or(0) {
            for prefix in introduction_prefixes(inviter) {
                self.transit(&prefix, false);
            }
        }
    }

    // The relay carries every name to everybody whoever may link: `ndn-link`'s own cases have what
    // a link does with these.
    fn grant(&self, _: &Grant) {}
    fn revoke_grant(&self, _: &[u8; 32], _: &Name) {}
    fn departure(&self, _: &Departure) {}
}

/// One device's codes and joins over `ndn-join`.
pub(crate) struct NewJoins {
    policy: Arc<NewPolicy>,
    joins: Arc<Joins>,
    host: Arc<Host>,
    device: Name,
}

impl NewJoins {
    /// `ndn-join` over what `device` runs on the forwarder `engine`, which lays a person's group
    /// with `route`; the device listens at `at` with its own key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn attach(
        policy: Arc<NewPolicy>,
        access: Arc<NewAccess>,
        notices: Arc<NewNotices>,
        engine: ForwarderEngine,
        route: Route,
        shown: Shown,
        listening: Listening,
        at: SocketAddr,
        device: Name,
    ) -> anyhow::Result<Arc<NewJoins>> {
        let key = crate::policy::Policy::key_digest(&*policy);
        (listening.lock().expect("the host's lock")).insert(at, key);
        let hint = LinkHint {
            key,
            candidates: vec![HintCandidate {
                kind: HintKind::Host,
                addr: at,
            }],
        };
        let host = Arc::new(Host {
            policy: Arc::clone(&policy),
            access: Arc::clone(&access),
            notices: Arc::clone(&notices),
            engine,
            route,
            shown,
            hint,
            has_address: AtomicBool::new(true),
            listening,
            carried: Mutex::default(),
            reached: Mutex::default(),
        });
        let parts = Parts {
            policy: Arc::clone(policy.authority()),
            access: Arc::clone(access.inner()),
            objects: Arc::clone(policy.objects()),
            signer: Arc::clone(policy.signer()),
            notices: Arc::clone(notices.inner()),
            validator: Arc::clone(policy.validator()),
            keys: Arc::new(ValidatorPersonKeys::new(
                Arc::clone(policy.validator()),
                Arc::clone(policy.objects()),
                crate::policy::now_ms,
            )),
            app: Arc::new(policy.app_node()),
            records: Arc::clone(&policy.disks().joins) as Arc<dyn DataStore>,
            host: Arc::clone(&host) as Arc<dyn ndn_join::Host>,
            device: device.clone(),
            clock: now_ms,
        };
        let joins = Joins::open(parts, Config::default())
            .await
            .map_err(|e| anyhow::anyhow!("open the joins: {}", e.why))?;
        // The joins end with the process, whoever still holds them.
        let (me, ended) = (Arc::downgrade(&joins), policy.ended().clone());
        tokio::spawn(async move {
            ended.cancelled().await;
            if let Some(j) = me.upgrade() {
                let _ = j.close().await;
            }
        });
        Ok(Arc::new(NewJoins {
            policy,
            joins,
            host,
            device,
        }))
    }
}

#[async_trait::async_trait]
impl Joining for NewJoins {
    fn device(&self) -> Name {
        self.device.clone()
    }

    async fn invite(&self, policy: &Name, offer: CodeOffer) -> Result<CodeMade, Failure> {
        let offer = Offer {
            role: if offer.write { Role::Write } else { Role::Read },
            valid_for: offer.valid_for,
            readmit: offer.readmit,
        };
        let p = NewPolicy::policy_of(policy)?;
        let code = (self.joins.invite(&p, offer).await).map_err(refused("invite"))?;
        Ok(CodeMade {
            text: code.text.clone(),
            id: code.id,
        })
    }

    async fn close_code(&self, id: &[u8; 16]) -> Result<(), Failure> {
        self.joins.close_code(id).await.map_err(refused("close"))
    }

    fn codes(&self) -> Vec<CodeHeld> {
        (self.joins.codes().into_iter())
            .map(|c| CodeHeld {
                id: c.id,
                is: match c.state {
                    CodeState::Open => CodeIs::Open,
                    CodeState::Used { person } => CodeIs::Used(person),
                    CodeState::Expired => CodeIs::Expired,
                    CodeState::Closed => CodeIs::Closed,
                },
                waiting: (c.waiting)
                    .map(|e| (next_text(e.reason.next()), e.reason.n(), e.why.clone())),
            })
            .collect()
    }

    async fn join(&self, text: &str) -> Result<JoinedRead, Failure> {
        let j = self.joins.join(text).await.map_err(refused("join"))?;
        let heads = self.policy.authority().policy_heads(&j.collection).await;
        let heads = heads.map_err(refused("read the policy"))?;
        let policy = heads
            .first()
            .ok_or_else(|| Failure::new("joined, and no version of the policy is in force"))?;
        Ok(JoinedRead {
            policy: policy.name().clone(),
            write: j.role == Role::Write,
            inviter: j.inviter,
        })
    }

    fn joined(&self) -> (usize, usize) {
        let all = self.joins.joined();
        let lacking = all.iter().filter(|j| j.waiting.is_some()).count();
        (all.len(), lacking)
    }

    fn has_address(&self, has: bool) {
        self.host.has_address.store(has, Ordering::Relaxed);
    }
}
