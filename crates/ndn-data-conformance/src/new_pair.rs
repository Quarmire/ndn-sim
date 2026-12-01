//! `ndn-namespace`'s pairing code as [`PairRecords`]: `pair`'s derivations over `ndn-invite`'s
//! `ShortCode`, and `pair::wire`'s records.

use bytes::Bytes;
use ndn_heap::Name;
use ndn_invite::{Contact, ShortCode};
use ndn_namespace::pair::{self, wire};
use ndn_security::Ed25519Signer;

use crate::pair::{CodeDerived, CodeInput, CodeRead, CodeRole, PairRead, PairRecords};

/// The pairing code of `ndn-namespace`. It holds no state and needs no node.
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
}
