//! `store_cost [--rounds N]` — the store cost table of SHAPES-DATA-CORE §13.2: what
//! `ndn-object` pays per store operation against `ndn-heap`'s equivalent, on `ndn-sync`'s
//! `MemoryStore` and on its `BackendStore` over fjall in a scratch directory under
//! `/tmp/ObjectConformance/`. Run it in release (`cargo run --release -p ndn-data-conformance
//! --bin store_cost`).
//!
//! The operations, each timed by the wall clock around exactly the calls named, one call pair
//! per sample, on a current-thread tokio runtime:
//!
//! - `object insert+fetch 1KiB`: `ndn_object::Store::insert` of a Data of 1,024 octets of
//!   Content signed (Ed25519) before the clock starts, then `Store::fetch` of its Name. No
//!   signing is timed.
//! - `object put+value 1KiB`: `ndn_object::Objects::put` of a 1,024-octet draft (inline: encode,
//!   sign, one store write) then `Objects::value` of it with no network.
//! - `heap put+kept 1KiB`: `ndn_heap::Heap::put` of 1,024 octets at a fresh path of a public
//!   space, `durable: Some(false)` (returns once applied, as `Objects::put` does; no flush),
//!   then `Heap::kept` of that path. Signing is timed, as heap's put signs.
//! - `object put+value 1MiB`: `Objects::put` of a 1,048,576-octet draft (pieces: split, digest,
//!   manifest, sign the envelope, one store write) then `Objects::value` (join and check every
//!   piece) with no network.
//! - `heap put+kept 1MiB`: `Heap::put` of 1,048,576 octets (pieces, `durable: Some(false)`)
//!   then `Heap::kept` (the value read whole from its pieces).
//!
//! Every round runs each operation once, in this order, on each store (round robin), so drift
//! in the machine's load meets every operation alike. It prints the median and the 99th
//! percentile per operation and store, with `/proc/loadavg` before and after and the CPU model.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{AppError, Connection};
use ndn_heap::{Config, Heap, Name, PutOptions, Readers, Share, Transport};
use ndn_object::{Draft, LocalLedger, ObjectRoot, Objects, Oid, Store, Value};
use ndn_packet::encode::DataBuilder;
use ndn_security::{Ed25519Signer, SecurityManager, SignedTrustContext, TrustSchema, Validator};
use ndn_signer::{Claim, LocalSigner, PacketSigner, StreamLedger};
use ndn_sync::{BackendStore, DataStore, MemoryStore};

/// The operations, in the order each round runs them.
const OPS: [&str; 5] = [
    "object insert+fetch 1KiB",
    "object put+value 1KiB",
    "heap put+kept 1KiB",
    "object put+value 1MiB",
    "heap put+kept 1MiB",
];

const SMALL: usize = 1024;
const LARGE: usize = 1024 * 1024;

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

/// One store's subjects: ndn-object's store and objects on one `DataStore`, heap's space on
/// another of the same kind.
struct Subjects {
    store: Store,
    objects: Objects,
    signer: Arc<dyn PacketSigner>,
    heap: Heap,
    policy: ndn_object::VersionName,
    /// The claim every draft signs under: lane 0 of the policy's stream.
    claim: Claim,
    n: u64,
}

impl Subjects {
    async fn new(object_store: Arc<dyn DataStore>, heap_store: Arc<dyn DataStore>) -> Self {
        let key = name("/bench/object/KEY/1");
        let ed = Ed25519Signer::from_seed(&[7; 32], key);
        let own = ed.public_key_bytes();
        let signer: Arc<dyn PacketSigner> = Arc::new(LocalSigner::new(Arc::new(ed)));
        let store = Store::open(object_store).expect("the object store opens");
        let ledger = Arc::new(LocalLedger::open(store.clone(), &[own]).expect("the ledger opens"));
        let objects = Objects::open(
            Arc::clone(&ledger),
            name("/bench/object"),
            Arc::clone(&signer),
            own,
        )
        .expect("the objects open");
        let oid = Oid {
            root: ObjectRoot::derived(&name("/bench/object"), b"policy"),
            readable: Vec::new(),
        };
        let claim = ledger
            .claim(objects.key_digest(), &oid.pid(), [0; 16])
            .await
            .expect("the policy's stream is claimed");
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
        Subjects {
            store,
            objects,
            signer,
            heap: heap(heap_store).await,
            policy,
            claim,
            n: 0,
        }
    }

    fn draft(&mut self, len: usize) -> Draft {
        self.n += 1;
        Draft {
            oid: Some(Oid {
                root: ObjectRoot::derived(&name("/bench/object"), &self.n.to_be_bytes()),
                readable: Vec::new(),
            }),
            kind: 16,
            parents: Vec::new(),
            policy: Some(self.policy.clone()),
            claim: self.claim.clone(),
            value: Value::Plain(octets(self.n, len)),
        }
    }

    /// One sample of operation `op`.
    async fn sample(&mut self, op: usize) -> Duration {
        match op {
            0 => {
                self.n += 1;
                let at = name("/bench/data").append(self.n.to_be_bytes());
                let wire = self
                    .signer
                    .sign(DataBuilder::new(at.clone(), &octets(self.n, SMALL)))
                    .await
                    .expect("the Data is signed");
                let start = Instant::now();
                self.store.insert(wire).expect("inserted");
                let got = self.store.fetch(&at).expect("fetched");
                let took = start.elapsed();
                assert!(got.is_some(), "the inserted Data is held");
                took
            }
            1 | 3 => {
                let d = self.draft(if op == 1 { SMALL } else { LARGE });
                let start = Instant::now();
                let v = self.objects.put(d).await.expect("put");
                let got = self.objects.value(&v, None).await.expect("value");
                let took = start.elapsed();
                assert!(
                    matches!(got, Value::Plain(b) if b.len() == if op == 1 { SMALL } else { LARGE })
                );
                took
            }
            _ => {
                self.n += 1;
                let len = if op == 2 { SMALL } else { LARGE };
                let path = name("/p").append(self.n.to_be_bytes());
                let bytes = octets(self.n, len);
                let opts = PutOptions {
                    durable: Some(false),
                    ..PutOptions::default()
                };
                let start = Instant::now();
                self.heap.put(&path, bytes, opts).await.expect("heap put");
                let got = self.heap.kept(&path).await.expect("heap kept");
                let took = start.elapsed();
                assert!(
                    got.is_some_and(|i| i.bytes.len() == len),
                    "heap holds the value"
                );
                took
            }
        }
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
        let fjall = |which: &str| -> Arc<dyn DataStore> {
            Arc::new(BackendStore::open_fjall(scratch.join(which)).expect("a fjall store opens"))
        };
        let mut stores = [
            (
                "MemoryStore",
                Subjects::new(Arc::new(MemoryStore::new()), Arc::new(MemoryStore::new())).await,
            ),
            (
                "BackendStore(fjall)",
                Subjects::new(fjall("object"), fjall("heap")).await,
            ),
        ];
        let mut samples = vec![vec![Vec::with_capacity(rounds); OPS.len()]; stores.len()];
        for _ in 0..rounds {
            for ((_, subjects), per_op) in stores.iter_mut().zip(samples.iter_mut()) {
                for (op, taken) in per_op.iter_mut().enumerate() {
                    taken.push(subjects.sample(op).await);
                }
            }
        }
        let mut table = Vec::new();
        for ((store, _), per_op) in stores.iter().zip(&mut samples) {
            for (label, v) in OPS.iter().zip(per_op.iter_mut()) {
                v.sort();
                table.push((*store, *label, quantile(v, 0.5), quantile(v, 0.99)));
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
