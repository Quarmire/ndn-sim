//! The pairing code and its records, as the cases read them: fixed inputs in, octets out.
//!
//! A pairing code (`ndn-rs` `handoff` SHAPES-R2R3 §2, `docs/specs/invite.md` §6.3) enrols a
//! person's own new device: one line naming the namespace's CA `/<ns>/CA`, a first contact and
//! words carrying a secret `S` and the anchor's fingerprint. From `S` both ends derive the name of
//! the CA's signed record (`T`) and an invite token (`K`); the record (`PairHint`, or `PairGone`
//! once spent) is a TLV of the block 0x0840–0x085F (`docs/specs/README.md`). An implementation of
//! either end must derive and write the same bytes as any other, so the neutral surface is the
//! code's derivations ([`PairRecords::derive`], [`PairRecords::read_code`]), the records' codec
//! ([`PairRecords::read`]) and the CA's signature over one ([`PairRecords::sign`]). Every joiner
//! must also refuse a bad record at the same check (`pairing.md` §6.2), so the surface checks a
//! record against a code ([`PairRecords::check`], over namespaces made from seeds:
//! [`PairRecords::namespace`], [`PairRecords::certificate`]), every CA must redeem a code's
//! token once ([`PairRecords::redeem_twice`]), and its listings after a pairing must answer as
//! the management verbs are specified ([`PairRecords::listed_after_pairing`]).
//!
//! What this surface does **not** express, and `ndn-namespace`'s own tests hold: the CA that makes
//! and withdraws codes, the joiner's dials and enrolment itself.

use std::net::SocketAddr;

use ndn_heap::Name;

/// The role a code enrols: a code never offers admin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRole {
    /// One of the person's own devices.
    Member,
    /// A friend's device.
    Guest,
    /// An infrastructure node of the namespace (a relay), approved at the CA as every code is.
    Node,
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

/// A relay a namespace's trust context lists.
#[derive(Clone, Debug)]
pub struct PairRelay {
    /// Its device name.
    pub device: Name,
    /// SHA-256 of its public key, when the context lists one.
    pub key: Option<[u8; 32]>,
    /// Where to dial it, `host:port`.
    pub endpoint: String,
}

/// A namespace an implementation made from seeds (`c49`): its root, the CA it certified and
/// its trust context.
#[derive(Clone, Debug)]
pub struct PairNamespace {
    /// The trust context's signed Data (version 1), listing the relays asked for.
    pub context: Vec<u8>,
    /// The CA's certificate Data, issued by the root, valid now.
    pub ca_cert: Vec<u8>,
    /// The CA's key name: `/<ns>/CA/KEY/<id>`.
    pub ca_key: Name,
    /// SHA-256 of the root's public key.
    pub anchor: [u8; 32],
}

/// What the joiner holds, for check 7 (`c49`).
#[derive(Clone, Debug, Default)]
pub struct PairHeld {
    /// `(namespace, anchor fingerprint)` of each context held.
    pub contexts: Vec<(Name, [u8; 32])>,
    /// `(namespace, identity)` of each identity the device is certified as.
    pub members: Vec<(Name, Name)>,
}

/// What one CHALLENGE presenting a code's token ended with (`c50`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redeemed {
    /// A certificate was issued.
    Issued {
        /// The certificate's name.
        certificate: Name,
    },
    /// Refused; `denial` is the CA's stable denial code (`invite-redeemed`, …), or its words
    /// when it names none.
    Refused {
        /// The denial.
        denial: String,
    },
}

/// What a CA's listings answer, as the management verbs answer them (`c51`, `c52`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaListed {
    /// The JSON of `ca/issued-list` (`docs/specs/mgmt-trust.md`, Issued certificates).
    pub issued: serde_json::Value,
    /// The JSON of `ca/invite-list` (`docs/specs/mgmt-trust.md`, Invites).
    pub invites: serde_json::Value,
}

/// The pairing code's derivations, its records' codec, the CA's signature, the joiner's checks
/// and the code's one use.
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
    /// A Data `name` holding any `content`, signed so: what a damaged or forged answer is.
    async fn sign_content(
        &self,
        name: &Name,
        content: &[u8],
        seed: &[u8; 32],
        key_name: &Name,
    ) -> Result<Vec<u8>, String>;
    /// The namespace `ns`: a root of Ed25519 seed `anchor_seed` (self-signed), the CA
    /// `/<ns>/CA` of seed `ca_seed` it certified, and its trust context listing `relays`.
    async fn namespace(
        &self,
        ns: &Name,
        anchor_seed: &[u8; 32],
        ca_seed: &[u8; 32],
        relays: &[PairRelay],
    ) -> Result<PairNamespace, String>;
    /// A certificate of `key` (the Ed25519 key of `subject_seed`) issued by the key of
    /// `issuer_seed` named `issuer_key`: valid now, or `expired` (its validity ended a day ago).
    async fn certificate(
        &self,
        key: &Name,
        subject_seed: &[u8; 32],
        issuer_seed: &[u8; 32],
        issuer_key: &Name,
        expired: bool,
    ) -> Result<Vec<u8>, String>;
    /// The joiner's checks of `data`, the answer to the record name of the pairing code
    /// `code`, at `now` (Unix seconds) for a device holding `held`: `Err` names the first check
    /// (1–7) that fails.
    async fn check(&self, code: &str, data: &[u8], now: u64, held: &PairHeld) -> Result<(), u8>;
    /// A CA of a namespace confirming every member makes a member code; two CHALLENGEs
    /// (`device-approval`) present its token, from the keys of `first` and `second`, the CA's
    /// person approving each request it shows: what each ended with.
    async fn redeem_twice(
        &self,
        first: &[u8; 32],
        second: &[u8; 32],
    ) -> Result<[Redeemed; 2], String>;
    /// A CA of a namespace confirming every member makes a member code and a member invite;
    /// the key of `seed` pairs by the code, the CA's person approving it: the CA's listings
    /// then.
    async fn listed_after_pairing(&self, seed: &[u8; 32]) -> Result<CaListed, String>;
}
