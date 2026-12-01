//! Attach, c43 — every record of delegated channels crosses as the specification's octets.
//!
//! (`ndn-rs` `docs/specs/heap.md` §16.5.3.) An app that does not hold a device's node asks the
//! holder for a channel it writes itself (`CHAN_OPEN`), has the holder sign its checkpoints
//! (`CKPT_SIGN`), reads the channels of others through it (`READ_OPEN`) and tells it what it saw
//! (`EVIDENCE`). The records are one TLV each, and the two ends are separate programs, so each
//! record's octets are fixed to the byte. The case uses no network: it hands the implementation the
//! octets of each record, as they come off a link, and asks what it read. (It plans one device, as
//! every case does; it never touches it.)
//!
//! The guard: for each of the seventeen records of R9, in each of its forms (an option present
//! and absent), the implementation reads exactly that record (its TLV-TYPE is the registry's) and
//! writes back, for what it read, the very octets it was given: the encoding is canonical and a
//! reader and a writer agree on it.

use std::time::Duration;

use super::attach_kit::{R9_RECORD_NUMBERS, goldens, hex};
use crate::attach::RecordRead;
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c43",
    title: "Every record of delegated channels is read and written as the specification's octets",
    slice: 9,
    needs: &[Feature::AttachRecords],
    model: &[],
    guards: "For each of the seventeen records of delegated channels (heap.md 16.5.3), in each of \
             its forms, the implementation reads the record the registry numbers and writes back \
             the octets it was given: one canonical encoding that a reader and a writer share.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let codec = w.attach_records()?;
        let vectors = goldens();
        for number in R9_RECORD_NUMBERS {
            ensure!(
                number % 2 == 1,
                "{number:#06x} is even: a record of this layer is critical, so odd"
            );
            ensure!(
                vectors.iter().any(|g| g.number == number),
                "the case has no vector for the record {number:#06x}"
            );
        }
        for g in &vectors {
            match codec.read(&g.octets) {
                RecordRead::Record { number, canonical } => {
                    ensure!(
                        number == g.number,
                        "{}: read as the record {number:#06x}, not {:#06x}",
                        g.name,
                        g.number
                    );
                    ensure!(
                        canonical == g.octets,
                        "{}: written back as [{}], not as the octets it was given [{}]",
                        g.name,
                        hex(&canonical),
                        hex(&g.octets)
                    );
                }
                other => {
                    return Err(Failure::new(format!(
                        "{}: [{}] was read as {other:?}, not as the record {:#06x}",
                        g.name,
                        hex(&g.octets),
                        g.number
                    )));
                }
            }
        }
        Ok(())
    })
}
