//! `store_cost [--rounds N] [--m2 VERSIONS | --acts N]` — the store cost table of SHAPES-DATA-CORE §13.2
//! and stage 3's `m1` (§13.3 Measurement, §13.2a), or stage 5's `m2` (§13.5) alone: what
//! `ndn-object` pays per store operation against
//! `ndn-heap`'s equivalent, on `ndn-sync`'s `MemoryStore` and on its `BackendStore` over fjall
//! in a scratch directory under `/tmp/ObjectConformance/`. Run it in release (`cargo run
//! --release -p ndn-data-conformance --bin store_cost`).
//!
//! The operations, each timed by the wall clock around exactly the calls named, on a
//! current-thread tokio runtime, at each size of 1 KiB, 64 KiB and 1 MiB:
//!
//! - `object insert+fetch 1KiB`: `ndn_object::Store::insert` of a Data of 1,024 octets of
//!   Content signed (Ed25519) before the clock starts, then `Store::fetch` of its Name. No
//!   signing is timed.
//! - `stage-2 path put+value`: `Objects::put` of a draft (encode, sign, `LocalLedger`
//!   positions and signed record, one store write; pieces above 1 KiB) then `Objects::value`
//!   with no network, on objects of their own with no `Policy` (no admission, no judge, no
//!   heads).
//! - `ledger reserve`: `LocalLedger::reserve` of one position on a claim of its own (lane 1),
//!   the ledger's stand-alone verb, timed alone; `put` pays it once per version. An untimed
//!   1-octet version on that lane then closes the reservation. The ledger's other
//!   per-version write (`signed`: the `pend/` record and the stream's `last`, one `apply`) is
//!   inside `put` and is not timed apart.
//! - `m1 total`: the real write path, one sample of the five calls below in order, on objects
//!   whose `Policy` (`ndn-policy`) judges them: `Objects` signing through `LocalSigner`, every
//!   version on one `LocalLedger` claim of the policy's stream, under an in-force `pol`
//!   version of the writer's own policy. Its parts are also lines of their own:
//!   - `m1 put`: `Objects::put`;
//!   - `m1 admit`: `Policy::admit` of the version's stored wire;
//!   - `m1 judge`: `Policy::judge` of the version (must be `Valid`);
//!   - `m1 heads`: `Policy::heads` of the version's object (must name it the winner);
//!   - `m1 value`: `Objects::value`;
//!   - `m1 plain put+admit+judge+value`: the sum of those four (no `heads`), the plain read
//!     path the sealed line below is set against.
//! - `m1 sealed seal+put+admit+open_value` (1 KiB and 64 KiB): `ndn_access::Access::seal`
//!   of the value under a policy version naming an access list of the owner alone (one key
//!   packet, the person's code-3 key in a PIB of its own in a scratch directory), then
//!   `Objects::put` of the sealed draft, `Policy::admit` of its wire and
//!   `Access::open_value` (which judges the version, reads the value and unwraps the list's
//!   key packet once). Its parts are lines of their own: `m1 sealed seal`, `put`, `admit`,
//!   `open_value`.
//! - `heap put+kept`: `ndn_heap::Heap::put` at a fresh path of a public space,
//!   `durable: Some(false)` (returns once applied, as `Objects::put` does; no flush), then
//!   `Heap::kept` of that path. Signing is timed, as heap's put signs.
//!
//! Every round runs each operation once, in this order, on each store (round robin), so drift
//! in the machine's load meets every operation alike. It prints the median and the 99th
//! percentile per operation and store, with `/proc/loadavg` before and after and the CPU model.
//!
//! `--m2 VERSIONS` measures, on each store, one collection of that many versions of 100 octets,
//! each announced: writing them (`Objects::put` until `Notices::announced`), judging all of them
//! again after a change of the policy and after a new version of the person's trust context
//! (`Policy::refresh`), and opening again (the store and ledger, `Policy::open`, then
//! `Notices::open` and `join`). Then, on two devices of the person on one forwarder, the time
//! from the start of a `put` to the other device's `take_changed` naming it, against heap's from
//! `put` to the other node's `kept`, 100 each in turn.
//!
//! `--acts N` measures what changes who may read and write, on each store, on N collections one
//! after another: `Policy::create`, `Access::create_list` for nobody, `Objects::put` of a value
//! sealed under it, `Access::admit` of one person (who gets that value's key too) and
//! `Access::let_go` of them; and `admit` and `let_go` on a collection without a list.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ndn_access::{Admission, HeldPersonKeys, LocalOpener, Opened, Sealed, ValidatorPersonKeys};
use ndn_app::{AppError, Connection, EngineAppExt, EngineBuilder, ForwarderEngine};
use ndn_heap::{Config, Heap, Name, PutOptions, Readers, Share, Transport};
use ndn_object::{Draft, KIND_DATA_MIN, LocalLedger, Net, ObjectRoot, Objects, Oid, Store, Value};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{NameComponent, SignatureType};
use ndn_policy::{
    ContextRevocations, CutBound, MarkRevocations, Policy, PolicyBody, PolicyId, RevocationSource,
    Trust, ValidatorTrust, Verdict,
};
use ndn_security::cert_name::{NDNCERT_ISSUER, cert_name};
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, EncKeys, FilePib, KeyRole, KeyStore, Keyring,
    MemorySuspectStore, SchemaRule, SecurityManager, SignedTrustContext, Signer, SuspectMarks,
    SuspectStore, TrustSchema, Validator, enc_key_name, encode_cert_data, wrap_x25519,
};
use ndn_signer::{Claim, LocalSigner, PacketSigner, StreamKey, StreamLedger};
use ndn_sync::{BackendStore, DataStore, MemoryStore};
use tokio_util::sync::CancellationToken;

const SIZES: [(usize, &str); 3] = [(1024, "1KiB"), (64 * 1024, "64KiB"), (1024 * 1024, "1MiB")];

/// A face that sends nowhere and receives nothing: a node alone, which never waits for a peer.
struct Alone;

#[async_trait::async_trait]
impl Connection for Alone {
    async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
        Ok(())
    }

    async fn recv(&self) -> Option<Bytes> {
        futures::future::pending().await
    }

    async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
        Ok(())
    }
}

fn name(s: &str) -> Name {
    s.parse().expect("a Name")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The stage-2 path: objects with their own store and ledger and no `Policy`.
struct Stage2 {
    objects: Objects,
    ledger: Arc<LocalLedger>,
    policy: ndn_object::VersionName,
    /// The claim every draft signs under: lane 0 of the policy's stream.
    claim: Claim,
    /// A second claim, lane 1, that only the stand-alone `reserve` line uses.
    spare: Claim,
}

/// The real write path of `m1`: objects judged by a `Policy` over a trust context of
/// `/bench` (root key self-signed, the device key certified by it).
struct Judged {
    objects: Arc<Objects>,
    policy: Arc<Policy>,
    p: PolicyId,
    pv: ndn_object::VersionName,
    claim: Claim,
    /// The person's access over the same objects and policy.
    access: ndn_access::Access,
    /// A policy version naming the owner-only access list, and a claim on its stream.
    spv: ndn_object::VersionName,
    sclaim: Claim,
}

/// One store's subjects: each over `DataStore`s of one kind.
struct Subjects {
    store: Store,
    signer: Arc<dyn PacketSigner>,
    stage2: Stage2,
    judged: Judged,
    heap: Heap,
    n: u64,
}

fn device_key() -> Ed25519Signer {
    Ed25519Signer::from_seed(&[7; 32], name("/bench/admin/d/KEY/1"))
}

async fn stage2(ds: Arc<dyn DataStore>) -> Stage2 {
    let ed = device_key();
    let own = ed.public_key_bytes();
    let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(ed)));
    let store = Store::open(ds).expect("the object store opens");
    let ledger = Arc::new(LocalLedger::open(store, &[own]).expect("the ledger opens"));
    let objects =
        Objects::open(Arc::clone(&ledger), name("/bench"), signer, own).expect("the objects open");
    let oid = Oid {
        root: ObjectRoot::derived(&name("/bench"), b"policy"),
        readable: Vec::new(),
    };
    let claim = ledger
        .claim(objects.key_digest(), &oid.pid(), [0; 16])
        .await
        .expect("the policy's stream is claimed");
    let spare = ledger
        .claim(objects.key_digest(), &oid.pid(), [1; 16])
        .await
        .expect("a second lane is claimed");
    assert_ne!(claim.stream.lane, spare.stream.lane, "two lanes");
    let policy = objects
        .put(Draft {
            oid: Some(oid),
            kind: 1,
            parents: Vec::new(),
            policy: None,
            path: None,
            claim: claim.clone(),
            value: Value::Plain(Bytes::from_static(b"cost")),
        })
        .await
        .expect("the policy is put");
    Stage2 {
        objects,
        ledger,
        policy,
        claim,
        spare,
    }
}

/// `/bench`'s root key's anchor and its certificate of the device key.
fn certificates(root: &Ed25519Signer, device: &Ed25519Signer) -> (Certificate, Certificate) {
    let anchor = Certificate {
        name: Arc::new(root.key_name().clone()),
        public_key: Bytes::copy_from_slice(&root.public_key_bytes()),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: None,
        signed_region: None,
        sig_value: None,
        sig_type: SignatureType::SignatureEd25519,
    };
    let wire = DataBuilder::new(
        device.key_name().clone().append("NA").append_version(1),
        &device.public_key_bytes(),
    )
    .content_type(ndn_packet::meta_info::ContentType::Key)
    .sign_sync(
        SignatureType::SignatureEd25519,
        Some(root.key_name()),
        |r| root.sign_sync(r).expect("the root signs"),
    );
    let cert = Certificate::decode(&ndn_packet::Data::decode(wire).expect("a Data"))
        .expect("a certificate");
    (anchor, cert)
}

/// The trust context of `/guest`, whom `--acts` lets in, and the certificate of its encryption
/// key.
async fn guest() -> (SignedTrustContext, Bytes) {
    let root = Ed25519Signer::from_seed(&[5; 32], name("/guest/KEY/0"));
    let (anchor, _) = certificates(&root, &device_key());
    let key = enc_key_name(&name("/guest")).expect("the code-3 key Name");
    let public = ndn_security::RecipientKey::from_bytes([9; 32]).public();
    let now_ns = now_ms() * 1_000_000;
    let cert = encode_cert_data(
        &cert_name(&key, NDNCERT_ISSUER, now_ms()),
        &wrap_x25519(&public),
        &root,
        now_ns,
        now_ns + 365 * 24 * 3600 * 1_000_000_000,
    )
    .await
    .expect("the code-3 certificate");
    let mut schema = TrustSchema::new();
    schema.add_rule(SchemaRule::parse("/<p>/<**r> => /<p>/KEY/<k>").expect("a schema rule"));
    let ctx = SignedTrustContext::hierarchical(name("/guest"))
        .with_version(1)
        .schema_authoritative()
        .with_key_role(KeyRole::PERSON_ENCRYPTION, key);
    assert!(ctx.add_anchor(anchor));
    ctx.set_schema(schema);
    (ctx, cert)
}

async fn judged(ds: Arc<dyn DataStore>, records: Arc<dyn DataStore>, pib: &Path) -> Judged {
    let root = Ed25519Signer::from_seed(&[3; 32], name("/bench/KEY/0"));
    let ed = device_key();
    let own = ed.public_key_bytes();
    let (anchor, cert) = certificates(&root, &ed);
    let pib = FilePib::create(pib, None, KeyStore::File).expect("the PIB");
    let enc = Arc::new(EncKeys::open(Arc::new(pib)));
    let enc_key = enc_key_name(&name("/bench")).expect("the code-3 key Name");
    let enc_public = enc.generate(&enc_key).expect("the code-3 key is made");
    let now_ns = now_ms() * 1_000_000;
    let enc_cert = encode_cert_data(
        &cert_name(&enc_key, NDNCERT_ISSUER, now_ms()),
        &wrap_x25519(&enc_public),
        &root,
        now_ns,
        now_ns + 365 * 24 * 3600 * 1_000_000_000,
    )
    .await
    .expect("the code-3 certificate");
    let mut schema = TrustSchema::new();
    for rule in [
        "/<p>/<**r> => /<p>/KEY/<k>",
        "/<p>/<**r> => /<p>/admin/<d>/KEY/<k>",
    ] {
        schema.add_rule(SchemaRule::parse(rule).expect("a schema rule"));
    }
    let ctx = SignedTrustContext::hierarchical(name("/bench"))
        .with_version(1)
        .schema_authoritative()
        .with_key_role(KeyRole::ROOT_DEVICE, ed.key_name().clone())
        .with_key_role(KeyRole::PERSON_ENCRYPTION, enc_key);
    assert!(ctx.add_anchor(anchor));
    ctx.set_schema(schema);
    let keyring = Arc::new(Keyring::new());
    keyring
        .adopt(Arc::new(ctx))
        .expect("the context is adopted");
    let (guests, guest_cert) = guest().await;
    keyring
        .adopt(Arc::new(guests))
        .expect("the guest's context is adopted");
    let certs = Arc::new(CertCache::new());
    certs.insert(cert);
    let validator = Arc::new(Validator::with_keyring(
        Arc::clone(&keyring),
        certs,
        None,
        5,
    ));
    let marks = SuspectMarks::open(
        Arc::new(MemorySuspectStore::new()) as Arc<dyn SuspectStore>,
        vec![name("/bench")],
        now_ms,
    )
    .expect("the suspect marks open");
    validator
        .attach_suspect_marks(Arc::clone(&marks))
        .expect("the marks attached");
    let store = Store::open(ds).expect("the object store opens");
    for c in [enc_cert, guest_cert] {
        store.insert(c).expect("the code-3 certificate is held");
    }
    let ledger = Arc::new(LocalLedger::open(store, &[own]).expect("the ledger opens"));
    let own_key = ed.key_name().clone();
    let objects = Arc::new(
        Objects::open_unreplayed(
            Arc::clone(&ledger),
            name("/bench"),
            Arc::new(LocalSigner::new(Arc::new(ed))) as Arc<dyn PacketSigner>,
            own,
        )
        .expect("the objects open"),
    );
    let sources: Vec<Arc<dyn RevocationSource>> = vec![
        Arc::new(MarkRevocations::new(
            marks,
            Arc::clone(&keyring),
            Arc::clone(&objects),
        )),
        Arc::new(ContextRevocations::new(keyring)),
    ];
    let policy = Arc::new(
        Policy::open(
            Arc::clone(&objects),
            records,
            Arc::new(ValidatorTrust::new(
                Arc::clone(&validator),
                own_key.clone(),
                now_ms,
            )) as Arc<dyn Trust>,
            sources,
        )
        .await
        .expect("the policy opens"),
    );
    let oid = Oid {
        root: ObjectRoot::derived(&name("/bench"), b"policy"),
        readable: Vec::new(),
    };
    let claim = ledger
        .claim(objects.key_digest(), &oid.pid(), [0; 16])
        .await
        .expect("the policy's stream is claimed");
    let p = policy
        .create(
            &claim,
            oid,
            // The owner writes under its own policy; P_WRITER lists only other persons.
            PolicyBody {
                scope: vec![Name::root()],
                ..PolicyBody::default()
            },
        )
        .await
        .expect("the policy is created");
    let pv = policy
        .policy_heads(&p)
        .await
        .expect("the policy's heads")
        .into_iter()
        .next()
        .expect("the created version");
    let access = ndn_access::Access::open(
        Arc::clone(&policy),
        Arc::clone(&objects),
        Arc::new(LocalSigner::new(Arc::new(device_key()))) as Arc<dyn PacketSigner>,
        Arc::new(ValidatorPersonKeys::new(
            Arc::clone(&validator),
            Arc::clone(&objects),
            now_ms,
        )),
        Arc::new(LocalOpener::new(
            Arc::clone(&policy),
            Arc::clone(&objects),
            Arc::new(HeldPersonKeys::new(
                enc,
                Arc::clone(validator.keyring()),
                objects.writer().clone(),
                own_key,
            )),
        )),
        [1; 16],
    );
    let soid = Oid {
        root: ObjectRoot::derived(&name("/bench"), b"sealed policy"),
        readable: shared(),
    };
    let sclaim = ledger
        .claim(objects.key_digest(), &soid.pid(), [0; 16])
        .await
        .expect("the sealed policy's stream is claimed");
    let sp = policy
        .create(
            &sclaim,
            soid,
            PolicyBody {
                scope: vec![Name::root()],
                ..PolicyBody::default()
            },
        )
        .await
        .expect("the sealed policy is created");
    access
        .create_list(&sp, Vec::new())
        .await
        .expect("the owner-only list is created");
    let spv = policy
        .policy_heads(&sp)
        .await
        .expect("the sealed policy's heads")
        .into_iter()
        .next()
        .expect("the list's policy version");
    Judged {
        objects,
        policy,
        p,
        pv,
        claim,
        access,
        spv,
        sclaim,
    }
}

impl Judged {
    /// A new collection of this person's, and a claim on its stream; `readable`: whom its name
    /// says it is for.
    async fn collection(
        &self,
        id: &str,
        readable: Vec<NameComponent>,
        out: &mut Samples,
    ) -> (PolicyId, Claim) {
        let oid = Oid {
            root: ObjectRoot::derived(&name("/bench"), id.as_bytes()),
            readable,
        };
        let claim = (self.objects.ledger())
            .claim(self.objects.key_digest(), &oid.pid(), [0; 16])
            .await
            .expect("the stream is claimed");
        let body = PolicyBody {
            scope: vec![Name::root()],
            ..PolicyBody::default()
        };
        let start = Instant::now();
        let p = self.policy.create(&claim, oid, body).await;
        out.push(("create".into(), start.elapsed()));
        (p.expect("the policy is created"), claim)
    }

    /// One round of `--acts`.
    async fn acts(&self, n: u64, out: &mut Samples) {
        let guest = Admission {
            person: name("/guest"),
            write: true,
            readmit: Vec::new(),
        };
        // The guest wrote nothing: a stream nobody has.
        let bound = |p: &PolicyId| CutBound {
            held_before_ms: None,
            upto: vec![(
                StreamKey {
                    key_digest: [0; 32],
                    pid: p.pid.clone(),
                    lane: 0,
                },
                0,
            )],
        };
        let (p, _) = (self.collection(&format!("plain {n}"), Vec::new(), out)).await;
        let start = Instant::now();
        let a = self.access.admit(&p, &guest).await;
        out.push(("admit, no list".into(), start.elapsed()));
        a.expect("let in");
        let start = Instant::now();
        let g = (self.access)
            .let_go(&p, &guest.person, bound(&p), &[])
            .await;
        out.push(("let_go, no list".into(), start.elapsed()));
        g.expect("let go");

        let (p, claim) = (self.collection(&format!("sealed {n}"), shared(), out)).await;
        let start = Instant::now();
        let c = self.access.create_list(&p, Vec::new()).await;
        out.push(("create_list".into(), start.elapsed()));
        let pv = c.expect("the list").policy;
        let root = self.objects.reserve_sealed_root().expect("a root");
        let sealed = self.access.seal(&pv, root, b"a value").await;
        let Ok(Sealed::Value(value)) = sealed else {
            panic!("not sealed: {sealed:?}");
        };
        let start = Instant::now();
        let v = self.objects.put(Draft {
            oid: Some(Oid {
                root,
                readable: Vec::new(),
            }),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(pv),
            path: None,
            claim,
            value,
        });
        v.await.expect("the sealed put");
        out.push(("put".into(), start.elapsed()));
        self.policy.refresh().await.expect("judged");
        let start = Instant::now();
        let a = self.access.admit(&p, &guest).await;
        out.push(("admit".into(), start.elapsed()));
        assert!(a.expect("let in").pending.is_empty(), "with a key");
        let start = Instant::now();
        let g = (self.access)
            .let_go(&p, &guest.person, bound(&p), &[])
            .await;
        out.push(("let_go".into(), start.elapsed()));
        g.expect("let go");
    }
}

/// `len` octets that differ per `n`, so no two values share pieces.
fn octets(n: u64, len: usize) -> Bytes {
    let seed = n.to_be_bytes();
    Bytes::from(
        (0..len)
            .map(|i| seed[i % 8] ^ (i as u8).wrapping_mul(31))
            .collect::<Vec<_>>(),
    )
}

/// One round's samples, by line label.
type Samples = Vec<(String, Duration)>;

impl Subjects {
    async fn new(kind: impl Fn(&str) -> Arc<dyn DataStore>, pib: &Path) -> Self {
        let stage2 = stage2(kind("stage2")).await;
        let judged = judged(kind("judged"), kind("records"), pib).await;
        let raw = kind("raw");
        Subjects {
            store: Store::open(raw).expect("the raw store opens"),
            signer: Arc::new(LocalSigner::new(Arc::new(device_key()))),
            stage2,
            judged,
            heap: heap(kind("heap")).await,
            n: 0,
        }
    }

    fn oid(&mut self) -> Oid {
        self.n += 1;
        Oid {
            root: ObjectRoot::derived(&name("/bench"), &self.n.to_be_bytes()),
            readable: Vec::new(),
        }
    }

    /// One round: every operation once, in order.
    async fn round(&mut self, out: &mut Samples) {
        self.n += 1;
        let at = name("/bench/data").append(self.n.to_be_bytes());
        let wire = self
            .signer
            .sign(DataBuilder::new(at.clone(), &octets(self.n, 1024)))
            .await
            .expect("the Data is signed");
        let start = Instant::now();
        self.store.insert(wire).expect("inserted");
        let got = self.store.fetch(&at).expect("fetched");
        out.push(("object insert+fetch 1KiB".into(), start.elapsed()));
        assert!(got.is_some(), "the inserted Data is held");

        let start = Instant::now();
        self.stage2
            .ledger
            .reserve(&self.stage2.spare, 1)
            .await
            .expect("reserved");
        out.push(("ledger reserve".into(), start.elapsed()));
        // Untimed: a version signed on the spare lane closes that reservation, as a writer's
        // next `put` would (a claim holds at most 4 open reservations).
        let oid = self.oid();
        self.stage2
            .objects
            .put(Draft {
                oid: Some(oid),
                kind: KIND_DATA_MIN,
                parents: Vec::new(),
                policy: Some(self.stage2.policy.clone()),
                path: None,
                claim: self.stage2.spare.clone(),
                value: Value::Plain(Bytes::from_static(b"close")),
            })
            .await
            .expect("the spare lane's version is put");

        for (len, size) in SIZES {
            self.stage2_sample(len, size, out).await;
            self.m1_sample(len, size, out).await;
            if len <= 64 * 1024 {
                self.sealed_sample(len, size, out).await;
            }
            self.heap_sample(len, size, out).await;
        }
    }

    async fn stage2_sample(&mut self, len: usize, size: &str, out: &mut Samples) {
        let oid = self.oid();
        let d = Draft {
            oid: Some(oid),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(self.stage2.policy.clone()),
            path: None,
            claim: self.stage2.claim.clone(),
            value: Value::Plain(octets(self.n, len)),
        };
        let start = Instant::now();
        let v = self.stage2.objects.put(d).await.expect("put");
        let got = self.stage2.objects.value(&v, None).await.expect("value");
        out.push((format!("stage-2 path put+value {size}"), start.elapsed()));
        assert!(matches!(got, Value::Plain(b) if b.len() == len));
    }

    async fn m1_sample(&mut self, len: usize, size: &str, out: &mut Samples) {
        let oid = self.oid();
        let j = &self.judged;
        let d = Draft {
            oid: Some(oid.clone()),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(j.pv.clone()),
            path: None,
            claim: j.claim.clone(),
            value: Value::Plain(octets(self.n, len)),
        };
        let t0 = Instant::now();
        let v = j.objects.put(d).await.expect("put");
        let t1 = Instant::now();
        let wire = j
            .objects
            .store()
            .fetch(v.name())
            .expect("fetched")
            .expect("the version is held");
        j.policy.admit(wire).await.expect("admitted");
        let t2 = Instant::now();
        let verdict = j.policy.judge(&v).await;
        let t3 = Instant::now();
        let heads = j.policy.heads(&j.p, &oid.pid()).await.expect("heads");
        let t4 = Instant::now();
        let got = j.objects.value(&v, None).await.expect("value");
        let t5 = Instant::now();
        assert!(matches!(verdict, Verdict::Valid), "judged {verdict:?}");
        assert_eq!(
            heads.winner.as_ref(),
            Some(&v),
            "the version heads its object"
        );
        assert!(matches!(got, Value::Plain(b) if b.len() == len));
        for (part, took) in [
            ("total", t5 - t0),
            ("put", t1 - t0),
            ("admit", t2 - t1),
            ("judge", t3 - t2),
            ("heads", t4 - t3),
            ("value", t5 - t4),
            ("plain put+admit+judge+value", (t3 - t0) + (t5 - t4)),
        ] {
            out.push((format!("m1 {part} {size}"), took));
        }
    }

    async fn sealed_sample(&mut self, len: usize, size: &str, out: &mut Samples) {
        self.n += 1;
        let plain = octets(self.n, len);
        let j = &self.judged;
        let root = j.objects.reserve_sealed_root().expect("a sealed root");
        let t0 = Instant::now();
        let value = match j.access.seal(&j.spv, root, &plain).await.expect("seal") {
            Sealed::Value(v) => v,
            Sealed::Unproven { want } => panic!("seal wants {want:?}"),
        };
        let t1 = Instant::now();
        let v = j
            .objects
            .put(Draft {
                oid: Some(Oid {
                    root,
                    readable: Vec::new(),
                }),
                kind: KIND_DATA_MIN,
                parents: Vec::new(),
                policy: Some(j.spv.clone()),
                path: None,
                claim: j.sclaim.clone(),
                value,
            })
            .await
            .expect("put");
        let t2 = Instant::now();
        let wire = j
            .objects
            .store()
            .fetch(v.name())
            .expect("fetched")
            .expect("the version is held");
        j.policy.admit(wire).await.expect("admitted");
        let t3 = Instant::now();
        let got = j.access.open_value(&v).await.expect("open_value");
        let t4 = Instant::now();
        assert_eq!(got, Opened::Value(plain), "the sealed value opens");
        for (part, took) in [
            ("seal+put+admit+open_value", t4 - t0),
            ("seal", t1 - t0),
            ("put", t2 - t1),
            ("admit", t3 - t2),
            ("open_value", t4 - t3),
        ] {
            out.push((format!("m1 sealed {part} {size}"), took));
        }
    }

    async fn heap_sample(&mut self, len: usize, size: &str, out: &mut Samples) {
        self.n += 1;
        let path = name("/p").append(self.n.to_be_bytes());
        let bytes = octets(self.n, len);
        let opts = PutOptions {
            durable: Some(false),
            ..PutOptions::default()
        };
        let start = Instant::now();
        self.heap.put(&path, bytes, opts).await.expect("heap put");
        let got = self.heap.kept(&path).await.expect("heap kept");
        out.push((format!("heap put+kept {size}"), start.elapsed()));
        assert!(
            got.is_some_and(|i| i.bytes.len() == len),
            "heap holds the value"
        );
    }
}

/// A heap node of `/bench/heap` alone, its namespace `/bench` (root key self-signed, device key
/// certified, as heap's own tests set one up), over `store`, and its public space.
async fn heap(store: Arc<dyn DataStore>) -> Heap {
    let ns = name("/bench");
    let root = SecurityManager::new();
    let root_key = root
        .generate_ed25519(ns.clone().append("KEY").append("root"))
        .expect("a root key");
    let root_public = root
        .get_signer_sync(&root_key)
        .expect("the root key")
        .public_key()
        .expect("Ed25519");
    let anchor = root
        .issue_self_signed(&root_key, root_public, u64::MAX)
        .expect("the anchor");
    let device = name("/bench/heap");
    let keys = Arc::new(SecurityManager::new());
    let key = keys
        .generate_ed25519(device.clone().append("KEY").append("1"))
        .expect("a device key");
    let public = keys
        .get_signer_sync(&key)
        .expect("the device key")
        .public_key()
        .expect("Ed25519");
    let cert = root
        .certify(&key, public, &root_key, 365 * 24 * 3600 * 1000)
        .await
        .expect("the device certified");
    let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
    let ctx = SignedTrustContext::hierarchical(ns.clone());
    assert!(ctx.add_anchor(anchor));
    validator
        .adopt_context(Arc::new(ctx))
        .expect("the context adopted");
    validator.cert_cache().insert(cert);
    let face: Arc<dyn Connection> = Arc::new(Alone);
    let node = ndn_heap::Node::start(
        Transport {
            node: ndn_app::Node::from_connection(Arc::clone(&face)),
            sync: face,
        },
        device,
        keys,
        validator,
        store,
        Config::new(),
    )
    .await
    .expect("the heap node starts");
    node.create(
        &name("/bench/32=data/cost"),
        Share {
            readers: Readers::Anyone,
            writers: Vec::new(),
        },
    )
    .await
    .expect("the space is created")
}

/// A device of `/bench` on `engine`, its stores kept for a restart.
struct Follower {
    objects: Arc<Objects>,
    policy: Arc<Policy>,
    notices: Arc<ndn_notice::Notices>,
    keyring: Arc<Keyring>,
    claim: Claim,
    /// What opening took: the store, ledger and policy, then the notices and the join.
    opened: (Duration, Duration),
    cancel: CancellationToken,
    _answering: (ndn_app::Node, Vec<ndn_app::ServeGuard>),
}

/// The host has every context.
struct Held;

impl ndn_notice::Contexts for Held {
    fn want(&self, _: &Name, _: Vec<Name>) {}
    fn held(&self, _: &Name) -> Vec<Bytes> {
        Vec::new()
    }
}

/// Version `v` of `/bench`'s trust context.
fn bench_context(v: u64) -> SignedTrustContext {
    let root = Ed25519Signer::from_seed(&[3; 32], name("/bench/KEY/0"));
    let (anchor, _) = certificates(&root, &device_key());
    let mut schema = TrustSchema::new();
    for rule in [
        "/<p>/<**r> => /<p>/KEY/<k>",
        "/<p>/<**r> => /<p>/admin/<d>/KEY/<k>",
    ] {
        schema.add_rule(SchemaRule::parse(rule).expect("a schema rule"));
    }
    let ctx = SignedTrustContext::hierarchical(name("/bench"))
        .with_version(v)
        .schema_authoritative()
        .with_key_role(KeyRole::ROOT_DEVICE, device_key().key_name().clone());
    assert!(ctx.add_anchor(anchor));
    ctx.set_schema(schema);
    ctx
}

/// What the name of a collection with a list ends with.
fn shared() -> Vec<NameComponent> {
    vec![NameComponent::generic(Bytes::from_static(
        ndn_object::SHARED,
    ))]
}

/// The collection `m2` measures.
fn m2_collection() -> (Oid, PolicyId) {
    let oid = Oid {
        root: ObjectRoot::derived(&name("/bench"), b"m2"),
        readable: Vec::new(),
    };
    let pid = oid.pid();
    let p = PolicyId {
        owner: name("/bench"),
        pid,
    };
    (oid, p)
}

impl Follower {
    /// Open the device of the key `seed`, `/bench/admin/<d>`, on `disks` (objects, policy,
    /// notices), and follow the collection, creating it when `create`.
    async fn open(
        engine: &ForwarderEngine,
        (d, seed): (&str, u8),
        disks: &[Arc<dyn DataStore>; 3],
        create: bool,
    ) -> Follower {
        let root = Ed25519Signer::from_seed(&[3; 32], name("/bench/KEY/0"));
        let device = name("/bench/admin").append(d);
        let key = device.clone().append("KEY").append("1");
        let ed = Ed25519Signer::from_seed(&[seed; 32], key.clone());
        let own = ed.public_key_bytes();
        let keyring = Arc::new(Keyring::new());
        keyring
            .adopt(Arc::new(bench_context(1)))
            .expect("the context is adopted");
        let certs = Arc::new(CertCache::new());
        for (seed, d) in [(7, "d"), (8, "e")] {
            let k = name("/bench/admin").append(d).append("KEY").append("1");
            certs.insert(certificates(&root, &Ed25519Signer::from_seed(&[seed; 32], k)).1);
        }
        let validator = Arc::new(Validator::with_keyring(
            Arc::clone(&keyring),
            certs,
            None,
            5,
        ));
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(ed)));
        let start = Instant::now();
        let store = Store::open(Arc::clone(&disks[0])).expect("the object store opens");
        let ledger = Arc::new(LocalLedger::open(store, &[own]).expect("the ledger opens"));
        let objects = Arc::new(
            Objects::open_unreplayed(
                Arc::clone(&ledger),
                name("/bench"),
                Arc::clone(&signer),
                own,
            )
            .expect("the objects open"),
        );
        let sources: Vec<Arc<dyn RevocationSource>> =
            vec![Arc::new(ContextRevocations::new(Arc::clone(&keyring)))];
        let trust = Arc::new(ValidatorTrust::new(Arc::clone(&validator), key, now_ms));
        let policy = Arc::new(
            Policy::open(
                Arc::clone(&objects),
                Arc::clone(&disks[1]),
                trust as Arc<dyn Trust>,
                sources,
            )
            .await
            .expect("the policy opens"),
        );
        let policy_opened = start.elapsed();
        let (oid, p) = m2_collection();
        let claim = ledger
            .claim(objects.key_digest(), &p.pid, [0; 16])
            .await
            .expect("the stream is claimed");
        if create {
            let body = PolicyBody {
                scope: vec![Name::root()],
                ..PolicyBody::default()
            };
            policy
                .create(&claim, oid, body)
                .await
                .expect("the policy is created");
        }
        let cancel = CancellationToken::new();
        let lifetime = Duration::from_secs(2);
        let start = Instant::now();
        let notices = ndn_notice::Notices::open(
            Arc::clone(&policy),
            Arc::clone(&objects),
            signer,
            validator,
            Net::new(engine.app_node(cancel.child_token()), lifetime),
            engine.app_face(cancel.child_token()).connection,
            Arc::clone(&disks[2]),
            Arc::new(Held),
            device.clone(),
            ndn_notice::Config::default(),
        )
        .await
        .expect("the notices open");
        notices.join(&p).await.expect("the collection is joined");
        let opened = (policy_opened, start.elapsed());
        let app = engine.app_node(cancel.child_token());
        let mut guards = Vec::new();
        for word in [b"ntc".as_slice(), b"held"] {
            let prefix = device
                .clone()
                .append_component(NameComponent::keyword(Bytes::copy_from_slice(word)));
            let me = Arc::clone(&notices);
            let guard = app
                .serve(prefix, move |interest, responder| {
                    let answer = me.answer(&interest);
                    async move {
                        if let Some(wire) = answer {
                            let _ = responder.respond_bytes(wire).await;
                        }
                    }
                })
                .await
                .expect("the prefix is served");
            guards.push(guard);
        }
        let (net, all, until) = (
            Net::new(engine.app_node(cancel.child_token()), lifetime),
            objects.store().clone(),
            cancel.child_token(),
        );
        tokio::spawn(async move {
            net.serve(all, &name("/bench"), until)
                .await
                .expect("the person's name is served");
        });
        Follower {
            objects,
            policy,
            notices,
            keyring,
            claim,
            opened,
            cancel,
            _answering: (app, guards),
        }
    }

    /// Write version `i` of 100 octets, an object of its own.
    async fn write(&self, pv: &ndn_object::VersionName, i: u64) -> Name {
        let oid = Oid {
            root: ObjectRoot::derived(&name("/bench"), &i.to_be_bytes()),
            readable: Vec::new(),
        };
        let pid = oid.pid();
        self.objects
            .put(Draft {
                oid: Some(oid),
                kind: KIND_DATA_MIN,
                parents: Vec::new(),
                policy: Some(pv.clone()),
                path: None,
                claim: self.claim.clone(),
                value: Value::Plain(octets(i, 100)),
            })
            .await
            .expect("put");
        pid
    }

    async fn head(&self) -> ndn_object::VersionName {
        let heads = self.policy.policy_heads(&m2_collection().1).await;
        heads.expect("the policy's heads").remove(0)
    }

    async fn close(self) {
        self.notices.close().await.expect("the notices close");
        self.cancel.cancel();
        drop(self);
        // Its tasks end, and with them the last hold on its store.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A forwarder that hands every Interest under `/bench` to every device on it.
async fn forwarder() -> (ForwarderEngine, ndn_app::ShutdownHandle) {
    let built = EngineBuilder::new(Default::default()).build().await;
    let (engine, shutdown) = built.expect("a forwarder");
    engine.strategy_table().insert(
        &name("/bench"),
        Arc::new(ndn_strategy::MulticastStrategy::new()) as Arc<dyn ndn_strategy::ErasedStrategy>,
    );
    ndn_namespace::sync_group::carry(&engine, &name("/bench"));
    (engine, shutdown)
}

/// `m2`'s rows of one store: a line and what it took.
async fn m2(
    versions: u64,
    open: impl Fn(&str) -> Arc<dyn DataStore>,
    out: &mut Vec<(String, Duration)>,
) {
    let (engine, _shutdown) = forwarder().await;
    let disks = ["m2-objects", "m2-policy", "m2-notices"].map(&open);
    let a = Follower::open(&engine, ("d", 7), &disks, true).await;
    let (_, p) = m2_collection();
    let pv = a.head().await;
    let start = Instant::now();
    for i in 0..versions {
        a.write(&pv, i).await;
        if i % 64 == 63 {
            // Let the notices go on beside the writes, as an app's own pauses do.
            tokio::task::yield_now().await;
        }
    }
    a.notices.announced(&p).await.expect("announced");
    let took = start.elapsed();
    out.push((format!("write and announce {versions}"), took));
    // Nobody else judges from here on.
    a.notices.close().await.expect("the notices close");
    a.policy.refresh().await.expect("judged");

    let began = a.policy.fetching();
    assert!(a.policy.refreshed(&p.owner, &began, 1));
    let (_, mut body) = a.policy.merge_base(&p).await.expect("a base");
    body.writers.push(name("/other"));
    a.policy.change(&a.claim, &p, body).await.expect("changed");
    let start = Instant::now();
    a.policy.refresh().await.expect("judged");
    out.push(("judge all after a change".into(), start.elapsed()));
    let held = a.keyring.held(&p.owner).expect("the context");
    a.keyring
        .adopt_update_from(&held, Arc::new(bench_context(2)))
        .expect("version 2 is adopted");
    let start = Instant::now();
    a.policy.refresh().await.expect("judged");
    out.push(("judge all after a new context".into(), start.elapsed()));
    a.close().await;

    let a = Follower::open(&engine, ("d", 7), &disks, false).await;
    out.push(("open the store and the policy".into(), a.opened.0));
    out.push(("open the notices and join".into(), a.opened.1));
    a.close().await;
}

fn print_m2(store: &str, rows: &mut Vec<(String, Duration)>) {
    for (what, took) in rows.drain(..) {
        println!("| {store} | {what} | {:.2} |", took.as_secs_f64() * 1e3);
    }
}

/// How long a peer may take before the measurement is given up.
const PEER_MAX: Duration = Duration::from_secs(30);

/// From a `put` on one device to the other one knowing, `ndn-notice` and heap in turn.
async fn m2_peers(open: impl Fn(&str) -> Arc<dyn DataStore>, out: &mut Vec<(String, Duration)>) {
    let (engine, _shutdown) = forwarder().await;
    let (heaps_engine, _heaps_shutdown) = forwarder().await;
    let a = ["a-objects", "a-policy", "a-notices"].map(&open);
    let b = ["b-objects", "b-policy", "b-notices"].map(&open);
    let a = Follower::open(&engine, ("d", 7), &a, true).await;
    let b = Follower::open(&engine, ("e", 8), &b, false).await;
    let pv = a.head().await;
    let (_nodes, from, to) = heap_pair(&heaps_engine, open("a-heap"), open("b-heap")).await;
    b.notices.take_changed();
    let (mut ours, mut heaps) = (Vec::new(), Vec::new());
    for i in 0..100 {
        let start = Instant::now();
        let pid = a.write(&pv, i).await;
        loop {
            match b.notices.take_changed() {
                ndn_notice::Changed::These(v) if !v.iter().any(|(_, o)| *o == pid) => {}
                _ => break,
            }
            assert!(
                start.elapsed() < PEER_MAX,
                "write {i} never reached the peer: {:?}; the writer: {:?}",
                b.notices.status(&m2_collection().1),
                a.notices.status(&m2_collection().1),
            );
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        ours.push(start.elapsed());
        let path = name("/p").append(i.to_be_bytes());
        let start = Instant::now();
        let opts = PutOptions {
            durable: Some(false),
            ..PutOptions::default()
        };
        from.put(&path, octets(i, 100), opts).await.expect("put");
        while to.kept(&path).await.expect("kept").is_none() {
            assert!(
                start.elapsed() < PEER_MAX,
                "heap's write {i} never reached the peer"
            );
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        heaps.push(start.elapsed());
    }
    for (what, mut v) in [("notices put to peer", ours), ("heap put to peer", heaps)] {
        v.sort();
        out.push((format!("{what}, median"), quantile(&v, 0.5)));
        out.push((format!("{what}, p99"), quantile(&v, 0.99)));
    }
    a.close().await;
    b.close().await;
}

/// Two heap nodes of `/bench` on `engine` with one public space; they run while they are held.
async fn heap_pair(
    engine: &ForwarderEngine,
    a: Arc<dyn DataStore>,
    b: Arc<dyn DataStore>,
) -> (Vec<ndn_heap::Node>, Heap, Heap) {
    let ns = name("/bench");
    let root = SecurityManager::new();
    let root_key = root
        .generate_ed25519(ns.clone().append("KEY").append("root"))
        .expect("a root key");
    let public = |m: &SecurityManager, k: &Name| {
        m.get_signer_sync(k)
            .expect("the key")
            .public_key()
            .expect("Ed25519")
    };
    let anchor = root
        .issue_self_signed(&root_key, public(&root, &root_key), u64::MAX)
        .expect("the anchor");
    let mut devices = Vec::new();
    for d in ["/bench/heap-a", "/bench/heap-b"] {
        let device = name(d);
        let keys = Arc::new(SecurityManager::new());
        let key = keys
            .generate_ed25519(device.clone().append("KEY").append("1"))
            .expect("a device key");
        let cert = root
            .certify(&key, public(&keys, &key), &root_key, 365 * 24 * 3600 * 1000)
            .await
            .expect("the device certified");
        devices.push((device, keys, cert));
    }
    let certs: Vec<Certificate> = devices.iter().map(|(_, _, c)| c.clone()).collect();
    let mut nodes = Vec::new();
    for ((device, keys, _), store) in devices.into_iter().zip([a, b]) {
        let validator = Arc::new(Validator::new(TrustSchema::hierarchical()));
        let ctx = SignedTrustContext::hierarchical(ns.clone());
        assert!(ctx.add_anchor(anchor.clone()));
        validator
            .adopt_context(Arc::new(ctx))
            .expect("the context adopted");
        for c in &certs {
            validator.cert_cache().insert(c.clone());
        }
        let until = CancellationToken::new();
        let transport = Transport {
            node: engine.app_node(until.clone()),
            sync: engine.app_face(until).connection,
        };
        let node = ndn_heap::Node::start(transport, device, keys, validator, store, Config::new());
        nodes.push(node.await.expect("the heap node starts"));
    }
    let space = name("/bench/32=data/pair");
    let share = Share {
        readers: Readers::Anyone,
        writers: Vec::new(),
    };
    let first = nodes[0].create(&space, share).await.expect("the space");
    let start = Instant::now();
    let second = loop {
        match nodes[1].open(&space).await {
            Ok(h) => break h,
            Err(e) => assert!(start.elapsed() < PEER_MAX, "the peer opens no space: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    (nodes, first, second)
}

fn quantile(sorted: &[Duration], q: f64) -> Duration {
    let i = ((sorted.len() as f64 * q).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i]
}

fn first_line(path: &str, prefix: &str) -> String {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(prefix))
                .map(|l| l.split_once(':').map_or(l, |(_, v)| v).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

fn main() {
    let mut rounds: usize = 200;
    let mut versions: Option<u64> = None;
    let mut acts: Option<u64> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rounds" => {
                rounds = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| *n > 0)
                    .unwrap_or_else(|| {
                        eprintln!("--rounds takes a whole number above 0");
                        std::process::exit(2)
                    });
            }
            "--m2" => {
                versions = args.next().and_then(|n| n.parse().ok()).filter(|n| *n > 0);
                if versions.is_none() {
                    eprintln!("--m2 takes a whole number of versions above 0");
                    std::process::exit(2);
                }
            }
            "--acts" => {
                acts = args.next().and_then(|n| n.parse().ok()).filter(|n| *n > 0);
                if acts.is_none() {
                    eprintln!("--acts takes a whole number of collections above 0");
                    std::process::exit(2);
                }
            }
            "-h" | "--help" => {
                println!(
                    "usage: store_cost [--rounds N] [--m2 VERSIONS | --acts N]  (default 200 rounds)"
                );
                return;
            }
            other => {
                eprintln!("unknown argument {other:?}; see --help");
                std::process::exit(2);
            }
        }
    }
    let scratch = PathBuf::from(format!(
        "/tmp/ObjectConformance/store_cost-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&scratch).expect("the scratch directory");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let load_before = first_line("/proc/loadavg", "");
    if let Some(versions) = versions {
        println!("m2, {versions} versions of 100 octets in one collection");
        println!("cpu: {}", first_line("/proc/cpuinfo", "model name"));
        println!("loadavg before: {load_before}");
        println!("| store | what | ms |\n|---|---|---:|");
        for store in ["MemoryStore", "BackendStore(fjall)"] {
            let open = |which: &str| -> Arc<dyn DataStore> {
                if store == "MemoryStore" {
                    return Arc::new(MemoryStore::new());
                }
                let at = scratch.join(which);
                Arc::new(BackendStore::open_fjall(at).expect("a fjall store opens"))
            };
            let mut rows = Vec::new();
            rt.block_on(async {
                m2(versions, open, &mut rows).await;
                print_m2(store, &mut rows);
                m2_peers(open, &mut rows).await;
                print_m2(store, &mut rows);
            });
        }
        println!("loadavg after: {}", first_line("/proc/loadavg", ""));
        let _ = std::fs::remove_dir_all(&scratch);
        return;
    }
    if let Some(n) = acts {
        println!("who may read and write, {n} collections");
        println!("cpu: {}", first_line("/proc/cpuinfo", "model name"));
        println!("loadavg before: {load_before}");
        println!("| store | act | median µs | p99 µs |\n|---|---|---:|---:|");
        for store in ["MemoryStore", "BackendStore(fjall)"] {
            let open = |which: &str| -> Arc<dyn DataStore> {
                if store == "MemoryStore" {
                    return Arc::new(MemoryStore::new());
                }
                let at = scratch.join(which);
                Arc::new(BackendStore::open_fjall(at).expect("a fjall store opens"))
            };
            let mut acts: Vec<(String, Vec<Duration>)> = Vec::new();
            rt.block_on(async {
                let pib = scratch.join(format!("pib-{}", store.len()));
                let j = judged(open("objects"), open("records"), &pib).await;
                for i in 0..n {
                    let mut round = Vec::new();
                    j.acts(i, &mut round).await;
                    for (what, took) in round {
                        match acts.iter_mut().find(|(w, _)| *w == what) {
                            Some((_, v)) => v.push(took),
                            None => acts.push((what, vec![took])),
                        }
                    }
                }
            });
            for (what, mut v) in acts {
                v.sort();
                let us = |q: f64| quantile(&v, q).as_secs_f64() * 1e6;
                println!("| {store} | {what} | {:.0} | {:.0} |", us(0.5), us(0.99));
            }
        }
        println!("loadavg after: {}", first_line("/proc/loadavg", ""));
        let _ = std::fs::remove_dir_all(&scratch);
        return;
    }
    let table = rt.block_on(async {
        let memory = |_: &str| -> Arc<dyn DataStore> { Arc::new(MemoryStore::new()) };
        let fjall = |which: &str| -> Arc<dyn DataStore> {
            Arc::new(BackendStore::open_fjall(scratch.join(which)).expect("a fjall store opens"))
        };
        let mut stores = [
            (
                "MemoryStore",
                Subjects::new(memory, &scratch.join("pib-memory")).await,
            ),
            (
                "BackendStore(fjall)",
                Subjects::new(fjall, &scratch.join("pib-fjall")).await,
            ),
        ];
        // Per store, the lines in first-run order with their samples.
        let mut lines: Vec<Vec<(String, Vec<Duration>)>> = vec![Vec::new(); stores.len()];
        let mut round = Vec::new();
        for _ in 0..rounds {
            for ((_, subjects), per_line) in stores.iter_mut().zip(lines.iter_mut()) {
                round.clear();
                subjects.round(&mut round).await;
                for (label, took) in round.drain(..) {
                    match per_line.iter_mut().find(|(l, _)| *l == label) {
                        Some((_, v)) => v.push(took),
                        None => per_line.push((label, vec![took])),
                    }
                }
            }
        }
        let mut table = Vec::new();
        for ((store, _), per_line) in stores.iter().zip(&mut lines) {
            for (label, v) in per_line.iter_mut() {
                v.sort();
                table.push((*store, label.clone(), quantile(v, 0.5), quantile(v, 0.99)));
            }
        }
        table
    });
    let load_after = first_line("/proc/loadavg", "");
    let _ = std::fs::remove_dir_all(&scratch);

    println!("store cost, {rounds} rounds, interleaved round robin");
    println!("cpu: {}", first_line("/proc/cpuinfo", "model name"));
    println!("loadavg before: {load_before}");
    println!("loadavg after:  {load_after}");
    println!("| store | operation | median µs | p99 µs |");
    println!("|---|---|---:|---:|");
    for (store, op, median, p99) in table {
        println!(
            "| {store} | {op} | {:.1} | {:.1} |",
            median.as_secs_f64() * 1e6,
            p99.as_secs_f64() * 1e6
        );
    }
}
