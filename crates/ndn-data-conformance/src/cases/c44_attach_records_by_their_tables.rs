//! Attach, c44 — a record is read by its table: unknown, repeated, missing and foreign fields,
//! unknown types, a record that is not exactly its octets.
//!
//! (`ndn-rs` `docs/specs/heap.md` §16.3 and §16.4: parity and shapes.) Odd numbers are critical
//! and even numbers skippable, so a newer writer can add a skippable field and an older reader
//! goes on, and cannot add a critical one without the reader refusing the record. A field belongs
//! to the records whose table lists it, whatever number it has, and appears once. A record fills
//! the octets it is read from, and is at most 131,072 of them.
//!
//! The guard: each record of delegated channels, with one field changed, is read as the table
//! says: a skippable unknown field is dropped (the canonical form is the golden's), a critical
//! unknown one, a field of another record, a field twice, a required field missing, an octet
//! after the record or one short of it, and a record over the limit are each refused; an unknown
//! even record type is skipped and an unknown odd one, a retired one included, is refused.

use std::time::Duration;

use super::attach_kit::{
    H_ID, H_SIGNATURE, R9_RECORD_NUMBERS, golden, goldens, hex, plus_field, tlv, without_field,
};
use crate::attach::{AttachRecords, RecordRead};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c44",
    title: "A record is read by its table, and what the table does not allow is refused",
    slice: 9,
    needs: &[Feature::AttachRecords],
    model: &[],
    guards: "Each record of delegated channels with one field changed is read as the registry's \
             parity and shapes say (heap.md 16.3): an unknown even field is dropped, an unknown \
             odd one, a field of another record, a field twice, a missing required field, a \
             record with an octet more or less and a record over 131,072 octets are refused, an \
             unknown even record type is skipped and an unknown odd or retired one refused.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

/// An even number nobody lists in R9's block, and an odd one.
const UNKNOWN_EVEN: u64 = 0x076E;
const UNKNOWN_ODD: u64 = 0x076F;
/// The records R6 retired: their numbers are never reused.
const RETIRED_RECORDS: [u64; 4] = [0x0791, 0x07AF, 0x07B1, 0x07B3];
/// The most octets of one record.
const RECORD_MAX: usize = 131_072;

fn refused(codec: &dyn AttachRecords, what: &str, octets: &[u8]) -> Result<(), Failure> {
    match codec.read(octets) {
        RecordRead::Refused { .. } => Ok(()),
        other => Err(Failure::new(format!(
            "{what}: [{}] was read as {other:?}, and must be refused",
            hex(&octets[..octets.len().min(48)])
        ))),
    }
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let codec = w.attach_records()?;
        let codec = &*codec;
        let vectors = goldens();

        // An unknown skippable field inside any record is skipped: the record is what it was.
        for g in &vectors {
            let longer = plus_field(&g.octets, UNKNOWN_EVEN, &[0xAA, 0xBB]);
            match codec.read(&longer) {
                RecordRead::Record { number, canonical } => {
                    ensure!(
                        number == g.number && canonical == g.octets,
                        "{}: with an unknown even field it was read as record {number:#06x} and \
                         written as [{}]; the field is dropped and the record is the golden",
                        g.name,
                        hex(&canonical)
                    );
                }
                other => {
                    return Err(Failure::new(format!(
                        "{}: an unknown even field makes {other:?}; a skippable field is skipped",
                        g.name
                    )));
                }
            }
            // An unknown critical field is not.
            refused(
                codec,
                &format!("{} with an unknown odd field", g.name),
                &plus_field(&g.octets, UNKNOWN_ODD, &[0xAA]),
            )?;
            // A record is exactly its octets.
            let mut more = g.octets.clone();
            more.push(0);
            refused(codec, &format!("{} with an octet after it", g.name), &more)?;
            refused(
                codec,
                &format!("{} one octet short", g.name),
                &g.octets[..g.octets.len() - 1],
            )?;
        }

        // A field belongs to the records whose table lists it.
        let close = golden("CHAN_CLOSE");
        refused(
            codec,
            "CHAN_CLOSE with H_SLOT, a field of other records",
            &plus_field(&close, 0x0725, &[1]),
        )?;
        refused(
            codec,
            "CHAN_STATE_ASK with H_SIGNATURE, a field of other records",
            &plus_field(&golden("CHAN_STATE_ASK"), H_SIGNATURE, &[0; 64]),
        )?;
        // A field that appears once appears once, and a required one is there.
        refused(
            codec,
            "CHAN_CLOSE with H_ID twice",
            &plus_field(&close, H_ID, &[1, 2, 3, 4, 5, 6, 7, 8]),
        )?;
        refused(
            codec,
            "CHAN_CLOSE without H_ID",
            &without_field(&close, H_ID),
        )?;
        refused(
            codec,
            "CKPT_SIGNED without its signature",
            &without_field(&golden("CKPT_SIGNED"), H_SIGNATURE),
        )?;

        // A record over the limit is refused whatever it holds (an unknown even field is
        // skippable, so only the limit refuses this one).
        refused(
            codec,
            "a record over 131,072 octets",
            &plus_field(&close, UNKNOWN_EVEN, &vec![0u8; RECORD_MAX]),
        )?;

        // Record types by their number: an unknown even one is skipped, an unknown odd one and a
        // retired one are refused, in R9's block and in R6's.
        for even in [0x0770u64, 0x0756, 0x0780] {
            match codec.read(&tlv(even, &[])) {
                RecordRead::Skipped => {}
                other => {
                    return Err(Failure::new(format!(
                        "an empty record of the unknown even type {even:#06x} was read as \
                         {other:?}; an even type no table lists is skipped"
                    )));
                }
            }
        }
        for odd in [0x0771u64, 0x075B, 0x077F, 0x07F5] {
            refused(
                codec,
                &format!("an unknown odd record type {odd:#06x}"),
                &tlv(odd, &[]),
            )?;
        }
        for retired in RETIRED_RECORDS {
            refused(
                codec,
                &format!("the retired record type {retired:#06x}"),
                &tlv(retired, &[]),
            )?;
        }
        // No registered number is skipped for being unlisted by accident: each of R9's record
        // types with an empty body is a record of that type with fields missing, not a skip.
        for number in R9_RECORD_NUMBERS {
            refused(
                codec,
                &format!("the record {number:#06x} with no fields at all"),
                &tlv(number, &[]),
            )?;
        }
        Ok(())
    })
}
