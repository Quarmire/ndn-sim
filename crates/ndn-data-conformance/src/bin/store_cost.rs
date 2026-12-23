//! `store_cost [--rounds N]` — the store cost table of SHAPES-DATA-CORE §13.2 and stage 3's
//! `m1` (§13.3 Measurement, §13.2a): what `ndn-object` pays per store operation against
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

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ndn_access::{LocalOpener, Opened, Sealed, ValidatorPersonKeys};
use ndn_app::{AppError, Connection};
use ndn_heap::{Config, Heap, Name, PutOptions, Readers, Share, Transport};
use ndn_object::{Draft, KIND_DATA_MIN, LocalLedger, ObjectRoot, Objects, Oid, Store, Value};
use ndn_packet::SignatureType;
use ndn_packet::encode::DataBuilder;
use ndn_policy::{
    ContextRevocations, MarkRevocations, Policy, PolicyBody, PolicyId, RevocationSource, Trust,
    ValidatorTrust, Verdict,
};
use ndn_security::cert_name::{NDNCERT_ISSUER, cert_name};
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, EncKeys, FilePib, KeyRole, KeyStore, Keyring,
    MemorySuspectStore, SchemaRule, SecurityManager, SignedTrustContext, Signer, SuspectMarks,
    SuspectStore, TrustSchema, Validator, enc_key_name, encode_cert_data, wrap_x25519,
};
use ndn_signer::{Claim, LocalSigner, PacketSigner, StreamLedger};
use ndn_sync::{BackendStore, DataStore, MemoryStore};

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
    .sign_sync(
        SignatureType::SignatureEd25519,
        Some(root.key_name()),
        |r| root.sign_sync(r).expect("the root signs"),
    );
    let cert = Certificate::decode(&ndn_packet::Data::decode(wire).expect("a Data"))
        .expect("a certificate");
    (anchor, cert)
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
    store
        .insert(enc_cert)
        .expect("the code-3 certificate is held");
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
            enc,
            validator,
            own_key,
        )),
    )
    .expect("the access opens");
    let soid = Oid {
        root: ObjectRoot::derived(&name("/bench"), b"sealed policy"),
        readable: Vec::new(),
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
            "-h" | "--help" => {
                println!("usage: store_cost [--rounds N]  (default 200)");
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
