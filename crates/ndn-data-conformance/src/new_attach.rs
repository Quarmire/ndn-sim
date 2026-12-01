//! `ndn-heap`'s attach codec as [`AttachRecords`]: `attach::wire::decode` and `Record::encode`.

use bytes::Bytes;
use ndn_heap::attach::wire;

use crate::attach::{AttachRecords, RecordRead};

/// The codec of `ndn-heap`'s attach records. It holds no state and needs no node.
pub(crate) struct NewAttachRecords;

impl AttachRecords for NewAttachRecords {
    fn read(&self, octets: &[u8]) -> RecordRead {
        match wire::decode(Bytes::copy_from_slice(octets)) {
            Ok(Some(record)) => match record.encode() {
                Ok(canonical) => RecordRead::Record {
                    number: record.record_type(),
                    canonical: canonical.to_vec(),
                },
                Err(e) => RecordRead::Refused {
                    why: format!("read, but not writable again: {e}"),
                },
            },
            Ok(None) => RecordRead::Skipped,
            Err(e) => RecordRead::Refused { why: e.to_string() },
        }
    }
}
