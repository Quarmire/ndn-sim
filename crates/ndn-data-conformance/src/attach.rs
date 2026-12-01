//! The records that cross an attach link, as the cases read them: octets in, a verdict out.
//!
//! An attach link joins a process that does not hold a device's node to the one that does
//! (`ndn-rs` `docs/specs/heap.md` §16). What crosses it is a stream of TLV records, and an
//! implementation of either end must read and write the same octets as any other. The cases that
//! guard that need no link, no ring and no process: they hand an implementation the octets of one
//! record and ask what it made of them. So the neutral surface is one verb, [`AttachRecords::read`],
//! and its answer says only what the specification fixes: that the octets are a record and which
//! (its TLV-TYPE), what the implementation writes for what it read (the **canonical form**: a
//! field left at its default is not written, an unknown skippable field is dropped), that the type
//! is skipped (an even number no table lists), or that the record is refused.
//!
//! What this surface does **not** express, and the `ndn-heap` crate tests alone hold: anything
//! that needs a link (back pressure, the one-second rule, a hostile blob), a ring or a process (the
//! relay slot, the welcome gate), or a holder's dispatcher (the judgement of each record, the
//! checkpoint signing steps, the limits per connection). The cases here are the wire half of
//! `ndn-rs` `docs/specs/heap.md` §16.3 to §16.5.3 and the registry of §16.6.

/// What an implementation made of the octets of one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordRead {
    /// A record of the attach layer: its TLV-TYPE, and the octets the implementation writes for
    /// what it read.
    Record {
        /// The record's TLV-TYPE, as the registry numbers it.
        number: u64,
        /// What it writes for this record: one TLV, in the specification's canonical form.
        canonical: Vec<u8>,
    },
    /// An even type no table lists: skipped whole, and the link goes on.
    Skipped,
    /// Not a record this version reads: refused, and the record is dropped. `why` is the
    /// implementation's own words (a case never matches on them).
    Refused {
        /// Why, in the implementation's words.
        why: String,
    },
}

/// The codec of the records that cross an attach link.
pub trait AttachRecords: Send + Sync {
    /// Read `octets` as the one record they must be (a record fills its octets exactly), carrying
    /// no blob.
    fn read(&self, octets: &[u8]) -> RecordRead;
}
