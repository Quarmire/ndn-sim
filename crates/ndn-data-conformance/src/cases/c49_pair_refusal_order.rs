//! Pairing, c49 — a bad record is refused at the first check it fails, in the order of §6.2.
//!
//! (`ndn-rs` `docs/specs/pairing.md` §6.2, SHAPES-R2R3 §2.3, §4.) The phone fetches the CA's record
//! over a first contact nothing vouches for, so whoever answers may send anything. It believes
//! nothing until the record passes, in order: (1) the name asked, (2) a record whose trust context
//! is signed by an anchor of its own, (3) that anchor is the one the code names (the expected
//! fingerprint), (4) a CA certificate the anchor issued, valid and named `/<ns>/CA/KEY/…`, (5) the
//! record signed by it, (6) not expired, and a first contact the context lists as a relay with its
//! key, (7) a namespace the phone is not in already and holds under no other anchor. A failure
//! before 5 is damage or an impostor (try again), after it the CA's own word. The case uses no
//! network: namespaces are made from seeds, records written as the table says.
//!
//! The guard: each record of a corpus, several with more than one fault, is refused at the first
//! check it fails; the genuine record passes every check.

use std::time::Duration;

use ndn_heap::Name;

use super::pair_kit::{S, contact, name};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::pair::{CodeInput, CodeRole, PairHeld, PairNamespace, PairRelay};
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c49",
    title: "A bad pairing record is refused at the first check it fails, in order",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "A corpus of records (another name; no record; a context not signed by its anchor; \
             another root; a CA certificate of another root, expired, or of a device; another \
             signer; past U; a relay without its key; a namespace held under another anchor or \
             joined already) is refused at the first failing check of pairing.md 6.2, a record \
             with several faults at the first; the genuine record passes.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

const ROOT: [u8; 32] = [0x10; 32];
const CA: [u8; 32] = [0x11; 32];
const OTHER_ROOT: [u8; 32] = [0x40; 32];
const OTHER_CA: [u8; 32] = [0x41; 32];
const FORGER: [u8; 32] = [0x99; 32];
const DEVICE: [u8; 32] = [0x77; 32];
const RELAY_KEY: [u8; 32] = [0x52; 32];

/// A TLV of `typ` (a VAR-NUMBER, as every length) holding `value`.
fn tlv(typ: u64, value: &[u8]) -> Vec<u8> {
    fn var(n: u64, out: &mut Vec<u8>) {
        match n {
            0..=252 => out.push(n as u8),
            253..=0xFFFF => {
                out.push(0xFD);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                out.push(0xFE);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
        }
    }
    let mut out = Vec::with_capacity(value.len() + 6);
    var(typ, &mut out);
    var(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

/// A NonNegativeInteger field.
fn nni(typ: u64, v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let at = match v {
        0..=0xFF => 7,
        0x100..=0xFFFF => 6,
        0x1_0000..=0xFFFF_FFFF => 4,
        _ => 0,
    };
    tlv(typ, &b[at..])
}

/// `PairHint`: until `until`, member, token then approval, device `phone`, `context`, `ca_cert`.
fn hint(until: u64, context: &[u8], ca_cert: &[u8]) -> Vec<u8> {
    let mut v = nni(0x0845, until);
    v.extend(nni(0x0847, 1));
    v.extend(nni(0x0849, 2));
    v.extend(tlv(0x0850, b"phone"));
    v.extend(tlv(0x084B, context));
    v.extend(tlv(0x084D, ca_cert));
    tlv(0x0841, &v)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn root_key(ns: &Name) -> Name {
    ns.clone().append("KEY").append("root")
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let pairing = w.pair_records()?;
        let p = pairing.as_ref();
        let ns = name("/ann");
        let vps = PairRelay {
            device: name("/ann/node/vps"),
            key: Some(RELAY_KEY),
            endpoint: contact().to_string(),
        };
        let made = |anchor, ca, relays: Vec<PairRelay>| {
            let ns = ns.clone();
            async move {
                p.namespace(&ns, &anchor, &ca, &relays)
                    .await
                    .map_err(|e| Failure::new(format!("the namespace was not made: {e}")))
            }
        };
        let ann: PairNamespace = made(ROOT, CA, vec![vps.clone()]).await?;
        let other: PairNamespace = made(OTHER_ROOT, OTHER_CA, vec![vps.clone()]).await?;
        let keyless: PairNamespace = made(
            ROOT,
            CA,
            vec![PairRelay {
                key: None,
                ..vps.clone()
            }],
        )
        .await?;

        let now = now_secs();
        let code = p
            .derive(&CodeInput {
                ca_prefix: name("/ann/CA"),
                contact: contact(),
                secret: S,
                anchor: ann.anchor,
                role: CodeRole::Member,
                until: now + 300,
            })
            .map_err(Failure::new)?;
        let asked = code.hint_name.clone();
        let signed = |at: Name, record: Vec<u8>, seed: [u8; 32], key: Name| async move {
            p.sign(&at, &record, &seed, &key)
                .await
                .map_err(|e| Failure::new(format!("a record was not signed: {e}")))
        };
        let cert = |key: Name, subject: [u8; 32], issuer: [u8; 32], expired: bool| {
            let ns = ns.clone();
            async move {
                p.certificate(&key, &subject, &issuer, &root_key(&ns), expired)
                    .await
                    .map_err(|e| Failure::new(format!("a certificate was not made: {e}")))
            }
        };

        let genuine = || hint(now + 300, &ann.context, &ann.ca_cert);
        let mut broken = ann.context.clone();
        *broken.last_mut().expect("a context") ^= 0xFF;
        let device_key = name("/ann/member/tab/KEY/k");
        let none = PairHeld::default();
        let corpus: Vec<(&str, Vec<u8>, PairHeld, u8)> = vec![
            (
                "another name, and another signer",
                signed(
                    name("/ann/CA/32=hint/other"),
                    genuine(),
                    FORGER,
                    ann.ca_key.clone(),
                )
                .await?,
                none.clone(),
                1,
            ),
            (
                "no record",
                p.sign_content(&asked, b"not a record", &CA, &ann.ca_key)
                    .await
                    .map_err(Failure::new)?,
                none.clone(),
                2,
            ),
            (
                "a context not signed by its anchor",
                signed(
                    asked.clone(),
                    hint(now + 300, &broken, &ann.ca_cert),
                    CA,
                    ann.ca_key.clone(),
                )
                .await?,
                none.clone(),
                2,
            ),
            (
                "another root, and past U",
                signed(
                    asked.clone(),
                    hint(now - 1, &other.context, &other.ca_cert),
                    OTHER_CA,
                    other.ca_key.clone(),
                )
                .await?,
                none.clone(),
                3,
            ),
            (
                "a CA certificate of another root",
                signed(
                    asked.clone(),
                    hint(now + 300, &ann.context, &other.ca_cert),
                    OTHER_CA,
                    other.ca_key.clone(),
                )
                .await?,
                none.clone(),
                4,
            ),
            (
                "an expired CA certificate",
                signed(
                    asked.clone(),
                    hint(
                        now + 300,
                        &ann.context,
                        &cert(ann.ca_key.clone(), CA, ROOT, true).await?,
                    ),
                    CA,
                    ann.ca_key.clone(),
                )
                .await?,
                none.clone(),
                4,
            ),
            (
                "a device's certificate as the CA's",
                signed(
                    asked.clone(),
                    hint(
                        now + 300,
                        &ann.context,
                        &cert(device_key.clone(), DEVICE, ROOT, false).await?,
                    ),
                    DEVICE,
                    device_key.clone(),
                )
                .await?,
                none.clone(),
                4,
            ),
            (
                "another signer, and past U",
                signed(
                    asked.clone(),
                    hint(now - 1, &ann.context, &ann.ca_cert),
                    FORGER,
                    ann.ca_key.clone(),
                )
                .await?,
                none.clone(),
                5,
            ),
            (
                "past U",
                signed(
                    asked.clone(),
                    hint(now, &ann.context, &ann.ca_cert),
                    CA,
                    ann.ca_key.clone(),
                )
                .await?,
                none.clone(),
                6,
            ),
            (
                "a relay without its key",
                signed(
                    asked.clone(),
                    hint(now + 300, &keyless.context, &keyless.ca_cert),
                    CA,
                    keyless.ca_key.clone(),
                )
                .await?,
                none.clone(),
                6,
            ),
            (
                "held under another anchor",
                signed(asked.clone(), genuine(), CA, ann.ca_key.clone()).await?,
                PairHeld {
                    contexts: vec![(ns.clone(), other.anchor)],
                    members: Vec::new(),
                },
                7,
            ),
            (
                "joined already",
                signed(asked.clone(), genuine(), CA, ann.ca_key.clone()).await?,
                PairHeld {
                    contexts: vec![(ns.clone(), ann.anchor)],
                    members: vec![(ns.clone(), name("/ann/member/phone"))],
                },
                7,
            ),
        ];
        for (what, data, held, check) in &corpus {
            let got = p.check(&code.text, data, now, held).await;
            ensure!(
                got == Err(*check),
                "{what}: refused at {got:?}, not at check {check}"
            );
        }
        let data = signed(asked.clone(), genuine(), CA, ann.ca_key.clone()).await?;
        let held_same = PairHeld {
            contexts: vec![(ns.clone(), ann.anchor)],
            members: Vec::new(),
        };
        for held in [&none, &held_same] {
            let got = p.check(&code.text, &data, now, held).await;
            ensure!(got.is_ok(), "the genuine record was refused at {got:?}");
        }
        Ok(())
    })
}
