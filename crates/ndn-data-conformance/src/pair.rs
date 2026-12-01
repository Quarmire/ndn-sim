//! The pairing code and its records, as the cases read them: fixed inputs in, octets out.
//!
//! A pairing code (`ndn-rs` `handoff` SHAPES-R2R3 §2, `docs/specs/invite.md` §6.3) enrols a
//! person's own new device: one line naming the namespace's CA `/<ns>/CA`, a first contact and
//! words carrying a secret `S` and the anchor's fingerprint. From `S` both ends derive the name of
//! the CA's signed record (`T`) and an invite token (`K`); the record (`PairHint`, or `PairGone`
//! once spent) is a TLV of the block 0x0840–0x085F (`docs/specs/README.md`). An implementation of
//! either end must derive and write the same bytes as any other, so the neutral surface is the
//! code's derivations ([`PairRecords::derive`], [`PairRecords::read_code`]), the records' codec
//! ([`PairRecords::read`]) and the CA's signature over one ([`PairRecords::sign`]).
//!
//! What this surface does **not** express, and `ndn-namespace`'s own tests hold: the CA that makes,
//! lists and withdraws codes, the joiner's checks in their order, and enrolment itself.

use std::net::SocketAddr;

use ndn_heap::Name;

/// The role a code enrols: a code never offers admin or node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRole {
    /// One of the person's own devices.
    Member,
    /// A friend's device.
    Guest,
}

/// What a code is made from.
#[derive(Clone, Debug)]
pub struct CodeInput {
    /// The CA prefix `/<ns>/CA`.
    pub ca_prefix: Name,
    /// The first contact.
    pub contact: SocketAddr,
    /// The secret `S`.
    pub secret: [u8; 16],
    /// SHA-256 of the anchor's public key.
    pub anchor: [u8; 32],
    /// The role it enrols.
    pub role: CodeRole,
    /// Its expiry `U`, Unix seconds.
    pub until: u64,
}

/// What an implementation derives from a [`CodeInput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDerived {
    /// The one-line code.
    pub text: String,
    /// What its words carry: `S ‖ fingerprint`.
    pub payload: Vec<u8>,
    /// The fingerprint as the code carries it (10 octets keyed by `S`, or all 32).
    pub fingerprint: Vec<u8>,
    /// The hint token `T`.
    pub hint_token: [u8; 16],
    /// The name of the CA's record, `<ca_prefix>/32=hint/<T>`.
    pub hint_name: Name,
    /// The enrolment token `K`.
    pub enrolment_token: String,
}

/// What an implementation read of a code's text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRead {
    /// The CA prefix in its device slot.
    pub ca_prefix: Name,
    /// The namespace that prefix names (`/<ns>`).
    pub namespace: Name,
    /// What its words carry.
    pub payload: Vec<u8>,
}

/// What an implementation made of the octets of one pairing record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairRead {
    /// A pairing record: its TLV-TYPE, and what the implementation writes for what it read (the
    /// canonical form: an unknown even field dropped).
    Record {
        /// The record's TLV-TYPE.
        number: u64,
        /// What it writes for it.
        canonical: Vec<u8>,
    },
    /// Refused. `why` is the implementation's own words (a case never matches on them).
    Refused {
        /// Why, in the implementation's words.
        why: String,
    },
}

/// The pairing code's derivations, its records' codec and the CA's signature.
#[async_trait::async_trait]
pub trait PairRecords: Send + Sync {
    /// The code and the tokens `input` makes.
    fn derive(&self, input: &CodeInput) -> Result<CodeDerived, String>;
    /// Read a code's text; refused if it is no pairing code.
    fn read_code(&self, text: &str) -> Result<CodeRead, String>;
    /// Read `octets` as the one record they must be.
    fn read(&self, octets: &[u8]) -> PairRead;
    /// The CA's Data `name` holding the record `record` (refused unless it reads), signed by the
    /// Ed25519 key of `seed` named `key_name`.
    async fn sign(
        &self,
        name: &Name,
        record: &[u8],
        seed: &[u8; 32],
        key_name: &Name,
    ) -> Result<Vec<u8>, String>;
}
