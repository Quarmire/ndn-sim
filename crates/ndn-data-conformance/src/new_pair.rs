//! `ndn-namespace`'s pairing code as [`PairRecords`]: `pair`'s derivations over `ndn-invite`'s
//! `ShortCode`, `pair::wire`'s records, `pair::join::verify`'s checks, and the one use of a code
//! made by `ndn_namespace::ca_host`'s CA.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Consumer;
use ndn_cert::{ApprovalPolicy, Decision, NamespacePolicies, PolicyInput, Role, TokenDenial};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::InProcFace;
use ndn_heap::Name;
use ndn_identity::NdncertClient;
use ndn_namespace::PibContextStore;
use ndn_namespace::ca_host::{CaHost, CaHostConfig, CaKey, PreparedCa, RoleLifetimes};
use ndn_namespace::host::ContextStore;
use ndn_namespace::pair::ca::{PairRequest, PairingPolicy, ResolveFuture, Resolver};
use ndn_namespace::pair::join::{Held, verify};
use ndn_namespace::pair::{self, wire};
use ndn_packet::Data;
use ndn_pair_code::{Contact, ShortCode};
use ndn_security::{
    AdvertisedRelay, Certificate, Ed25519Signer, FilePib, SecurityManager, SignedTrustContext,
    Signer, anchor_fingerprint, encode_cert_data,
};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use crate::pair::{
    CaListed, CodeDerived, CodeInput, CodeRead, CodeRole, PairHeld, PairNamespace, PairRead,
    PairRecords, PairRelay, Redeemed,
};

const HOUR_NS: u64 = 3_600_000_000_000;

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// Every relay endpoint a case gives is an address: nothing is resolved.
struct NoDns;

impl Resolver for NoDns {
    fn resolve<'a>(&'a self, endpoint: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move { Err(format!("{endpoint} is no address")) })
    }
}

/// A certificate of `public` named under `key`, issued by `issuer`, valid from `from` to
/// `until` (ns).
async fn certificate(
    key: &Name,
    public: [u8; 32],
    issuer: &Ed25519Signer,
    id: &str,
    from: u64,
    until: u64,
) -> Result<Bytes, String> {
    let name = ndn_security::cert_name::new_cert_name(key, id);
    encode_cert_data(&name, &public, issuer, from, until)
        .await
        .map_err(|e| e.to_string())
}

/// The pairing code of `ndn-namespace`. It holds no state; `redeem_twice` runs a CA of its own in
/// process, needing no node of the world.
pub(crate) struct NewPairRecords;

#[async_trait::async_trait]
impl PairRecords for NewPairRecords {
    fn derive(&self, input: &CodeInput) -> Result<CodeDerived, String> {
        let code = pair::pairing_code(
            input.ca_prefix.clone(),
            Contact::Address(input.contact),
            input.secret,
            &input.anchor,
        );
        let role = match input.role {
            CodeRole::Member => wire::PairRole::Member,
            CodeRole::Guest => wire::PairRole::Guest,
            CodeRole::Node => wire::PairRole::Node,
        };
        Ok(CodeDerived {
            text: code.encode().map_err(|e| e.to_string())?,
            payload: pair::payload(&code.secret, &code.fingerprint),
            fingerprint: code.fingerprint.clone(),
            hint_token: pair::hint_token(&input.secret),
            hint_name: pair::hint_record_name(&input.ca_prefix, &input.secret),
            enrolment_token: pair::enrolment_token(&input.secret, role, input.until),
        })
    }

    fn read_code(&self, text: &str) -> Result<CodeRead, String> {
        let code = ShortCode::parse(text, false).map_err(|e| e.to_string())?;
        let namespace = pair::pairing_namespace(&code.device)
            .ok_or_else(|| format!("{} names a device, not a CA", code.device))?;
        Ok(CodeRead {
            payload: pair::payload(&code.secret, &code.fingerprint),
            ca_prefix: code.device,
            namespace,
        })
    }

    fn read(&self, octets: &[u8]) -> PairRead {
        match wire::PairRecord::decode(Bytes::copy_from_slice(octets)) {
            Ok(record) => PairRead::Record {
                number: record.record_type(),
                canonical: record.encode().to_vec(),
            },
            Err(e) => PairRead::Refused { why: e.to_string() },
        }
    }

    async fn sign(
        &self,
        name: &Name,
        record: &[u8],
        seed: &[u8; 32],
        key_name: &Name,
    ) -> Result<Vec<u8>, String> {
        let record =
            wire::PairRecord::decode(Bytes::copy_from_slice(record)).map_err(|e| e.to_string())?;
        let signer = Ed25519Signer::from_seed(seed, key_name.clone());
        wire::sign_record(name.clone(), &record, &signer)
            .await
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())
    }

    async fn sign_content(
        &self,
        name: &Name,
        content: &[u8],
        seed: &[u8; 32],
        key_name: &Name,
    ) -> Result<Vec<u8>, String> {
        let signer = Ed25519Signer::from_seed(seed, key_name.clone());
        ndn_packet::encode::DataBuilder::new(name.clone(), content)
            .sign_fallible(signer.sig_type(), Some(signer.key_name()), |region| {
                let region = region.to_vec();
                let signer = &signer;
                async move { signer.sign(&region).await }
            })
            .await
            .map(|d| d.to_vec())
            .map_err(|e| e.to_string())
    }

    async fn namespace(
        &self,
        ns: &Name,
        anchor_seed: &[u8; 32],
        ca_seed: &[u8; 32],
        relays: &[PairRelay],
    ) -> Result<PairNamespace, String> {
        let root = Ed25519Signer::from_seed(anchor_seed, ns.clone().append("KEY").append("root"));
        let (from, until) = (now_ns() - HOUR_NS, now_ns() + 24 * HOUR_NS);
        let root_cert = certificate(
            root.key_name(),
            root.public_key_bytes(),
            &root,
            "self",
            from,
            until,
        )
        .await?;
        let ca_key = ns.clone().append("CA").append("KEY").append("ca");
        let ca = Ed25519Signer::from_seed(ca_seed, ca_key.clone());
        let ca_cert = certificate(&ca_key, ca.public_key_bytes(), &root, "NA", from, until).await?;
        let anchor = Certificate::decode(&Data::decode(root_cert).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let schema = ndn_cert::namespace_schema(ns).map_err(|e| e.to_string())?;
        let relays = relays
            .iter()
            .map(|r| AdvertisedRelay {
                device: r.device.clone(),
                key: r.key,
                endpoints: vec![r.endpoint.clone()],
                preference: 0,
            })
            .collect();
        let ctx = SignedTrustContext::hierarchical(ns.clone())
            .with_schema_blobs(schema.blobs())
            .map_err(|e| e.to_string())?
            .schema_authoritative()
            .with_ca_endpoint(ns.clone().append("CA"))
            .with_relays(relays)
            .with_version(1);
        let fingerprint = anchor_fingerprint(&anchor);
        ctx.add_anchor(anchor);
        let context = ctx
            .sign_into_data_async(&root)
            .await
            .map_err(|e| e.to_string())?;
        Ok(PairNamespace {
            context: context.raw().to_vec(),
            ca_cert: ca_cert.to_vec(),
            ca_key,
            anchor: fingerprint,
        })
    }

    async fn certificate(
        &self,
        key: &Name,
        subject_seed: &[u8; 32],
        issuer_seed: &[u8; 32],
        issuer_key: &Name,
        expired: bool,
    ) -> Result<Vec<u8>, String> {
        let subject = Ed25519Signer::from_seed(subject_seed, key.clone());
        let issuer = Ed25519Signer::from_seed(issuer_seed, issuer_key.clone());
        let now = now_ns();
        let (from, until) = if expired {
            (now - 48 * HOUR_NS, now - 24 * HOUR_NS)
        } else {
            (now - HOUR_NS, now + 24 * HOUR_NS)
        };
        certificate(key, subject.public_key_bytes(), &issuer, "NA", from, until)
            .await
            .map(|c| c.to_vec())
    }

    async fn check(&self, code: &str, data: &[u8], now: u64, held: &PairHeld) -> Result<(), u8> {
        // A code that does not read, or octets that are no Data, fail before any check.
        let code = ShortCode::parse(code, true).map_err(|_| 0)?;
        let data = Data::decode(Bytes::copy_from_slice(data)).map_err(|_| 0)?;
        let held = Held {
            contexts: held.contexts.clone(),
            members: held.members.clone(),
        };
        verify(&code, &data, &held, &NoDns, now)
            .await
            .map(drop)
            .map_err(|r| r.check)
    }

    async fn redeem_twice(
        &self,
        first: &[u8; 32],
        second: &[u8; 32],
    ) -> Result<[Redeemed; 2], String> {
        let mut ca = RunningCa::start().await?;
        let token = ca.member_code().await?;
        let mut ended = Vec::with_capacity(2);
        for (seed, device) in [(first, "phone"), (second, "tablet")] {
            ended.push(ca.enroll(seed, device, &token).await);
        }
        ca.stop().await;
        let [first, second]: [Redeemed; 2] = ended
            .try_into()
            .map_err(|_| "two requests were made".to_owned())?;
        Ok([first, second])
    }

    async fn listed_after_pairing(&self, seed: &[u8; 32]) -> Result<CaListed, String> {
        let mut ca = RunningCa::start().await?;
        let token = ca.member_code().await?;
        ca.host
            .invites()
            .create(
                &ndn_cert::InviteRequest {
                    role: "member".into(),
                    ttl_secs: None,
                    device: Some("tablet".into()),
                },
                "the conformance",
            )
            .map_err(|e| e.reason)?;
        let paired = ca.enroll(seed, "phone", &token).await;
        let listed = ca.listed();
        ca.stop().await;
        if !matches!(paired, Redeemed::Issued { .. }) {
            return Err(format!("the code did not pair: {paired:?}"));
        }
        listed
    }
}

impl RunningCa {
    /// `ca/issued-list` and `ca/invite-list` of this CA, as the verbs answer them: revocation
    /// judged against the newest trust context held for the namespace.
    fn listed(&self) -> Result<CaListed, String> {
        let keyring = ndn_security::Keyring::new();
        if let Some(stored) = self.contexts.newest_stored(&self.ns)? {
            let (ctx, _) = stored.read?;
            keyring.adopt(Arc::new(ctx)).map_err(|e| format!("{e:?}"))?;
        }
        let now_ms = now_ns() / 1_000_000;
        let json = |v: serde_json::Result<serde_json::Value>| v.map_err(|e| e.to_string());
        Ok(CaListed {
            issued: json(serde_json::to_value([self
                .host
                .issued()
                .listing(&keyring, now_ms)
                .map_err(|e| e.to_string())?]))?,
            invites: json(serde_json::to_value([self.host.invites().listing()]))?,
        })
    }
}

/// A CA of the namespace `/home/bob` confirming every member, run in process: its root made in
/// a fresh PIB, its client on an in-process face, its person approving every request it shows.
struct RunningCa {
    _dir: tempfile::TempDir,
    ns: Name,
    contexts: Arc<dyn ContextStore>,
    host: CaHost,
    client: NdncertClient,
    approving: tokio::task::JoinHandle<()>,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
}

impl RunningCa {
    async fn start() -> Result<Self, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let pib_root = dir.path();
        let ns: Name = "/home/bob".parse().map_err(|e| format!("{e:?}"))?;
        ndn_cert::init_namespace_in_pib_with(
            &FilePib::create(pib_root, None, ndn_security::KeyStore::File)
                .map_err(|e| e.to_string())?,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
            &NamespacePolicies {
                approval: ApprovalPolicy {
                    roles: vec![Role::Admin, Role::Node, Role::Member],
                    invite_also: true,
                },
                relays: vec![AdvertisedRelay {
                    device: ns.clone().append("node").append("vps"),
                    key: Some([0x52; 32]),
                    endpoints: vec!["192.0.2.7:6363".into()],
                    preference: 0,
                }],
                ..Default::default()
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let contexts: Arc<dyn ContextStore> = Arc::new(PibContextStore::new(pib_root));
        let cfg = CaHostConfig {
            identity: ns.clone().append("CA"),
            prefix: ns.clone(),
            key: CaKey::Pib {
                pib_root: pib_root.to_path_buf(),
            },
            lifetimes: RoleLifetimes::uniform(Duration::from_secs(90 * 86_400)),
            renewable: vec![Role::Member],
            approval: PolicyInput::default(),
            approval_request_ttl: Duration::from_secs(86_400),
            challenges: Vec::new(),
            require_attestation: None,
            emit_attestations: false,
            pairing: PairingPolicy::default(),
            info: "conformance CA".into(),
        };
        let prepared = PreparedCa::prepare(cfg, Arc::clone(&contexts), None, None)
            .await
            .map_err(|e| e.reason)?;
        let client_face = FaceId(0xC50);
        let (face, handle) = InProcFace::new(client_face, 64);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .map_err(|e| e.to_string())?;
        let host = prepared
            .start(&engine, CancellationToken::new())
            .map_err(|e| e.reason)?;
        let approvals = host.approvals().ok_or("the CA takes no approvals")?.clone();
        // The CA's person approves each request the CA shows.
        let approving = tokio::spawn(async move {
            loop {
                for request in approvals.pending() {
                    let _ = approvals.decide_locally(
                        &request.code,
                        Decision::Approve,
                        "the conformance",
                    );
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let client = NdncertClient::new(Consumer::from_handle(handle), ns.clone());
        Ok(Self {
            _dir: dir,
            ns,
            contexts,
            host,
            client,
            approving,
            engine,
            shutdown,
        })
    }

    /// A member pairing code for the device `phone`: its invite token.
    async fn member_code(&self) -> Result<String, String> {
        let made = self
            .host
            .pairing()
            .make(
                &PairRequest {
                    role: Some(Role::Member),
                    device: Some("phone".into()),
                    created_by: "the conformance".into(),
                    ..Default::default()
                },
                &NoDns,
            )
            .await
            .map_err(|e| e.reason)?;
        let secret = ShortCode::parse(&made.code, true)
            .map_err(|e| e.to_string())?
            .secret;
        Ok(pair::enrolment_token(
            &secret,
            wire::PairRole::Member,
            made.until,
        ))
    }

    /// One `device-approval` CHALLENGE presenting `token` from the member key of `seed` for
    /// `device`: what it ended with.
    async fn enroll(&mut self, seed: &[u8; 32], device: &str, token: &str) -> Redeemed {
        let key = self
            .ns
            .clone()
            .append("member")
            .append(device)
            .append("KEY")
            .append("k");
        let signer: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(seed, key));
        let mut params = serde_json::Map::new();
        params.insert(
            ndn_cert::approval::TOKEN_PARAM.into(),
            serde_json::Value::String(token.to_owned()),
        );
        let asked = ndn_cert::client::enroll(
            &mut self.client,
            &self.ns,
            signer,
            86_400,
            ndn_cert::approval::DEVICE_APPROVAL,
            |round| {
                let params = params.clone();
                async move {
                    if round.round > 0 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Ok((round.round < 250).then_some(params))
                }
            },
        )
        .await;
        match asked {
            Ok(certificate) => Redeemed::Issued { certificate },
            Err(e) => {
                let words = e.to_string();
                Redeemed::Refused {
                    denial: TokenDenial::of_reason(&words).map_or(words, |d| d.as_str().to_owned()),
                }
            }
        }
    }

    async fn stop(self) {
        self.approving.abort();
        self.host.stop().await;
        drop(self.client);
        drop(self.engine);
        self.shutdown.shutdown().await;
    }
}
