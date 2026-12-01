//! Attach, c45 — the values of delegated channels' records stay in their bounds.
//!
//! (`ndn-rs` `docs/specs/heap.md` §16.5.3 and the registry of `H_REASON`, §16.6.) The tables of
//! §16.5.3 fix what a field may hold: the modes an app may open and read, the 32 octets of a key,
//! the 92 octets of a checkpoint's message and the 64 of a signature, the items of a witness list
//! (24 octets each, at most 4,096), the reasons a channel or a read may end for and a checkpoint
//! may be refused for, the lifetime of a session, the slots it lists, and that a notice names no
//! request. A reader refuses what is out of bounds before it acts on it, and a writer writes
//! nothing a reader would refuse.
//!
//! The guard: each value the table bounds is accepted at its limit and refused one step past it,
//! and what an implementation accepts it writes in a form it reads again as the same record.

use std::time::Duration;

use super::attach_kit::{
    H_KEY, H_LIFETIME, H_LIST, H_MESSAGE, H_MODE, H_REASON, H_RELAY_SECRET, H_REQ, H_RING_SECRET,
    H_SIGNATURE, H_SLOT, H_SLOTS, golden, hex, nni, plus_field, with_field,
};
use crate::attach::{AttachRecords, RecordRead};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c45",
    title: "The values of delegated channels' records are accepted at their limits and refused past them",
    slice: 9,
    needs: &[Feature::AttachRecords],
    model: &[],
    guards: "Every value heap.md 16.5.3 bounds (modes, keys and secrets, the checkpoint message \
             and signature, the witness list, end and refusal reasons, a session's lifetime and \
             slots, a notice's request) is accepted at its limit and refused one step past it, \
             and what is accepted is written in a form that reads again as the same record.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

/// What the case asserts of one variant of a golden.
struct Variant {
    what: String,
    octets: Vec<u8>,
    /// The record's TLV-TYPE when it is accepted; `None` when it must be refused.
    accepted: Option<u64>,
}

fn accept(what: impl Into<String>, number: u64, octets: Vec<u8>) -> Variant {
    Variant {
        what: what.into(),
        octets,
        accepted: Some(number),
    }
}

fn refuse(what: impl Into<String>, octets: Vec<u8>) -> Variant {
    Variant {
        what: what.into(),
        octets,
        accepted: None,
    }
}

fn judge(codec: &dyn AttachRecords, v: &Variant) -> Result<(), Failure> {
    let read = codec.read(&v.octets);
    match (&v.accepted, &read) {
        (
            Some(number),
            RecordRead::Record {
                number: got,
                canonical,
            },
        ) => {
            ensure!(
                got == number,
                "{}: read as the record {got:#06x}, not {number:#06x}",
                v.what
            );
            // What it writes, it reads again as the same record and writes the same.
            match codec.read(canonical) {
                RecordRead::Record {
                    number: again,
                    canonical: twice,
                } => ensure!(
                    again == *number && twice == *canonical,
                    "{}: its own octets [{}] are not a fixed point of read and write",
                    v.what,
                    hex(canonical)
                ),
                other => {
                    return Err(Failure::new(format!(
                        "{}: it wrote [{}] and then read that as {other:?}",
                        v.what,
                        hex(canonical)
                    )));
                }
            }
            Ok(())
        }
        (None, RecordRead::Refused { .. }) => Ok(()),
        (want, other) => Err(Failure::new(format!(
            "{}: [{}] was read as {other:?}, and must be {}",
            v.what,
            hex(&v.octets[..v.octets.len().min(48)]),
            match want {
                Some(n) => format!("the record {n:#06x}"),
                None => "refused".to_owned(),
            }
        ))),
    }
}

/// `n` items of a witness list: 24 octets each, the frame's `seq0` (8, big-endian) then 16 hash
/// octets.
fn list(n: usize) -> Vec<u8> {
    (0..n as u64)
        .flat_map(|seq0| {
            let mut item = seq0.to_be_bytes().to_vec();
            item.extend_from_slice(&[0xAB; 16]);
            item
        })
        .collect()
}

fn variants() -> Vec<Variant> {
    let open = golden("CHAN_OPEN");
    let read_open = golden("READ_OPEN, the space");
    let mut v = Vec::new();

    // The mode of a channel an app opens: 1 to 3, and 4 (`Ask`) is decoded so that the holder
    // can refuse it by name; the mode of a read is a set of 1 to 3.
    for mode in 1..=4u8 {
        v.push(accept(
            format!("CHAN_OPEN, mode {mode}"),
            0x0701,
            with_field(&open, H_MODE, &[mode]),
        ));
    }
    for mode in [0u8, 5] {
        v.push(refuse(
            format!("CHAN_OPEN, mode {mode}"),
            with_field(&open, H_MODE, &[mode]),
        ));
    }
    {
        let (ty, mut fields) = super::attach_kit::split(&read_open);
        fields.retain(|(t, _)| *t != H_MODE);
        let with = |modes: &[u8]| {
            let mut f = fields.clone();
            f.extend(modes.iter().map(|m| (H_MODE, vec![*m])));
            super::attach_kit::build(ty, &f)
        };
        v.push(accept("READ_OPEN, modes 1 and 3", 0x0717, with(&[1, 3])));
        v.push(refuse("READ_OPEN naming mode 4", with(&[1, 4])));
        v.push(refuse("READ_OPEN naming no mode", with(&[])));
        v.push(refuse("READ_OPEN, modes out of order", with(&[3, 1])));
        v.push(refuse("READ_OPEN, a mode twice", with(&[2, 2])));
    }

    // A request names itself, never 0; a notice names no request.
    v.push(refuse(
        "CHAN_OPEN with request 0",
        with_field(&open, H_REQ, &[0]),
    ));
    v.push(refuse(
        "REKEY, a notice, naming a request",
        plus_field(&golden("REKEY"), H_REQ, &[5]),
    ));

    // Keys and secrets are 32 octets; the ring's two secrets differ.
    v.push(refuse(
        "REKEY with a key of 31 octets",
        with_field(&golden("REKEY"), H_KEY, &[0x44; 31]),
    ));
    v.push(refuse(
        "REKEY with a key of 33 octets",
        with_field(&golden("REKEY"), H_KEY, &[0x44; 33]),
    ));
    v.push(refuse(
        "CHAN_OPEN whose relay secret is its audience secret",
        with_field(&open, H_RELAY_SECRET, &[0x11; 32]),
    ));
    v.push(refuse(
        "CHAN_OPEN with a ring secret of 31 octets",
        with_field(&open, H_RING_SECRET, &[0x11; 31]),
    ));

    // A checkpoint's message is 92 octets and its signature 64.
    let sign = golden("CKPT_SIGN, no list");
    v.push(accept(
        "CKPT_SIGN with its 92 octets",
        0x0709,
        with_field(&sign, H_MESSAGE, &[0x5A; 92]),
    ));
    for len in [91usize, 93] {
        v.push(refuse(
            format!("CKPT_SIGN with a message of {len} octets"),
            with_field(&sign, H_MESSAGE, &vec![0x5A; len]),
        ));
    }
    for len in [63usize, 65] {
        v.push(refuse(
            format!("CKPT_SIGNED with a signature of {len} octets"),
            with_field(&golden("CKPT_SIGNED"), H_SIGNATURE, &vec![0x7E; len]),
        ));
    }

    // A witness list is whole items of 24 octets, at most 4,096 (98,304 octets: one record).
    v.push(accept(
        "CKPT_SIGN with a list of 4,096 items",
        0x0709,
        plus_field(&sign, H_LIST, &list(4096)),
    ));
    v.push(refuse(
        "CKPT_SIGN with a list of 4,097 items",
        plus_field(&sign, H_LIST, &list(4097)),
    ));
    v.push(accept(
        "CKPT_SIGN with an empty list (present: a list)",
        0x0709,
        plus_field(&sign, H_LIST, &[]),
    ));
    v.push(refuse(
        "CKPT_SIGN with a list of 25 octets",
        plus_field(&sign, H_LIST, &[0xAB; 25]),
    ));
    v.push(refuse(
        "CKPT_SIGN with a list of 32-octet hashes (a list of 2 is 64 octets, not 48)",
        plus_field(&sign, H_LIST, &[0xAB; 64]),
    ));

    // The reasons a channel may end for (CHAN_END: 143, 144, 160, 161, 165 = WitnessLied), a read
    // (READ_END: 143, 144, 160, 162, 163, 164), and a checkpoint be refused for.
    let end = golden("CHAN_END");
    for (reason, ok) in [
        (143u16, true),
        (144, true),
        (160, true),
        (161, true),
        (162, false),
        (163, false),
        (164, false),
        (165, true),
        (166, false),
        (142, false),
    ] {
        let octets = with_field(&end, H_REASON, &nni(u64::from(reason)));
        v.push(if ok {
            accept(format!("CHAN_END, reason {reason}"), 0x0715, octets)
        } else {
            refuse(format!("CHAN_END, reason {reason}"), octets)
        });
    }
    let read_end = golden("READ_END, one slot");
    for (reason, ok) in [
        (143u16, true),
        (144, true),
        (160, true),
        (162, true),
        (163, true),
        (164, true),
        (161, false),
        (165, false),
    ] {
        let octets = with_field(&read_end, H_REASON, &nni(u64::from(reason)));
        v.push(if ok {
            accept(format!("READ_END, reason {reason}"), 0x071D, octets)
        } else {
            refuse(format!("READ_END, reason {reason}"), octets)
        });
    }
    let refused_ckpt = golden("CKPT_REFUSED");
    for (reason, ok) in [
        (132u16, true),
        (134, true),
        (135, true),
        (136, true),
        (137, true),
        (138, true),
        (139, true),
        (140, true),
        (141, true),
        (131, false),
        (133, false),
        (142, false),
        (143, false),
    ] {
        let octets = with_field(&refused_ckpt, H_REASON, &nni(u64::from(reason)));
        v.push(if ok {
            accept(format!("CKPT_REFUSED, reason {reason}"), 0x070D, octets)
        } else {
            refuse(format!("CKPT_REFUSED, reason {reason}"), octets)
        });
    }

    // A session's lifetime is 60 to 86,400 seconds, and its slots are one to eight, none twice,
    // its own among them; a delegated channel's slot is 1 and up.
    let opened = golden("READ_OPENED, alone, with a table and a window");
    for (seconds, ok) in [(60u64, true), (86_400, true), (59, false), (86_401, false)] {
        let octets = with_field(&opened, H_LIFETIME, &nni(seconds));
        v.push(if ok {
            accept(format!("READ_OPENED, lifetime {seconds}"), 0x0719, octets)
        } else {
            refuse(format!("READ_OPENED, lifetime {seconds}"), octets)
        });
    }
    let siblings = golden("READ_OPENED, with the siblings");
    let slots = |s: &[u16]| -> Vec<u8> { s.iter().flat_map(|x| x.to_be_bytes()).collect() };
    v.push(accept(
        "READ_OPENED, slot 1 among 1 and 2",
        0x0719,
        with_field(&siblings, H_SLOTS, &slots(&[1, 2])),
    ));
    v.push(refuse(
        "READ_OPENED, slot 1 listed among 2 and 3 (its own is not there)",
        with_field(&siblings, H_SLOTS, &slots(&[2, 3])),
    ));
    v.push(refuse(
        "READ_OPENED, a slot listed twice",
        with_field(&siblings, H_SLOTS, &slots(&[1, 2, 2])),
    ));
    v.push(accept(
        "READ_OPENED, eight slots, the most a sender may have live",
        0x0719,
        with_field(&siblings, H_SLOTS, &slots(&[1, 2, 3, 4, 5, 6, 7, 8])),
    ));
    v.push(refuse(
        "READ_OPENED, nine slots",
        with_field(&siblings, H_SLOTS, &slots(&[1, 2, 3, 4, 5, 6, 7, 8, 9])),
    ));
    v.push(refuse(
        "CHAN_OPENED naming slot 0, the holder's own node",
        with_field(&golden("CHAN_OPENED, witnessed"), H_SLOT, &[0]),
    ));
    v
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let codec = w.attach_records()?;
        for variant in variants() {
            judge(&*codec, &variant)?;
        }
        Ok(())
    })
}
