//! Pairing, c46 — a fixed secret and anchor make the one code and the one pair of tokens.
//!
//! (`ndn-rs` `docs/specs/invite.md` §6.3, §6.4, §4.5; SHAPES-R2R3 §2.2.) A person's laptop runs the
//! namespace's CA and shows a pairing code: `/ann/CA`, the relay's address and 20 words. Their new
//! phone reads it, fetches the CA's record named by the hint token `T`, and enrols with the invite
//! token `K`; both are derived from the code's secret on both devices, which may run different
//! implementations. The case uses no network. (It plans one device, as every case does; it never
//! touches it.)
//!
//! The guard: from the fixed secret, anchor, CA prefix and contact, the implementation writes the
//! golden line (its words carry the golden payload and checksum), derives the golden keyed
//! fingerprint, `T`, the record's name and `K`, and reads the line back as the CA prefix `/ann/CA`
//! of the namespace `/ann` with the same payload.

use std::time::Duration;

use super::pair_kit::{
    ANCHOR_SEED, BOUND, CHECKSUM, K, KEYED_FP, PAYLOAD, S, T, UNTIL, WORDS, anchor, contact, hex,
    hx, name,
};
use crate::case::{Case, CaseFuture};
use crate::ensure;
use crate::feature::Feature;
use crate::pair::{CodeInput, CodeRole};
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c46",
    title: "A fixed secret and anchor make the golden pairing code, hint token and invite token",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "From a fixed secret, anchor, CA prefix and contact, the implementation writes the \
             golden pairing code (payload, words, checksum), the golden keyed fingerprint, hint \
             token, record name and invite token, and reads the code back as /ann/CA of /ann.",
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
        let pairing = w.pair_records()?;
        let anchor_pub =
            ndn_security::Ed25519Signer::from_seed(&ANCHOR_SEED, name("/a")).public_key_bytes();
        let fp: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(anchor_pub).into();
        ensure!(fp == anchor(), "the anchor's fingerprint is {}", hex(&fp));

        let input = CodeInput {
            ca_prefix: name("/ann/CA"),
            contact: contact(),
            secret: S,
            anchor: anchor(),
            role: CodeRole::Member,
            until: UNTIL,
        };
        let d = pairing.derive(&input).map_err(crate::Failure::new)?;
        let text = format!("{BOUND} {WORDS}");
        ensure!(d.text == text, "the code is `{}`, not `{text}`", d.text);
        ensure!(
            d.payload == hx(PAYLOAD),
            "the payload is [{}], not [{PAYLOAD}]",
            hex(&d.payload)
        );
        ensure!(
            d.fingerprint == hx(KEYED_FP),
            "the keyed fingerprint is [{}], not [{KEYED_FP}]",
            hex(&d.fingerprint)
        );
        ensure!(
            d.hint_token.to_vec() == hx(T),
            "T is [{}], not [{T}]",
            hex(&d.hint_token)
        );
        let at = ndn_pair_code::hint_name(&name("/ann/CA"), &d.hint_token);
        ensure!(
            d.hint_name == at,
            "the record is named {}, not {at}",
            d.hint_name
        );
        ensure!(
            d.enrolment_token == K,
            "K is `{}`, not `{K}`",
            d.enrolment_token
        );
        let guest = pairing
            .derive(&CodeInput {
                role: CodeRole::Guest,
                ..input.clone()
            })
            .map_err(crate::Failure::new)?;
        ensure!(
            guest.enrolment_token == K.replacen("member-", "guest-", 1),
            "a guest code's K is `{}`",
            guest.enrolment_token
        );
        let node = pairing
            .derive(&CodeInput {
                role: CodeRole::Node,
                ..input
            })
            .map_err(crate::Failure::new)?;
        ensure!(
            node.enrolment_token == K.replacen("member-", "node-", 1),
            "a node code's K is `{}`",
            node.enrolment_token
        );

        // The checksum is the last 12 bits the words carry.
        let index = |word: &str| {
            (0u32..2048).find(|&i| {
                let mut octets = [0u8; 32];
                octets[0] = (i >> 3) as u8;
                octets[1] = ((i & 7) << 5) as u8;
                ndn_trust_envelope::words::encode(&octets)
                    .split_whitespace()
                    .next()
                    == Some(word)
            })
        };
        let words: Vec<&str> = WORDS.split_whitespace().collect();
        ensure!(words.len() == 20, "a named code has 20 words");
        let (Some(a), Some(b)) = (index(words[18]), index(words[19])) else {
            return Err(crate::Failure::new("a golden word is off the BIP39 list"));
        };
        ensure!(
            ((a << 11) | b) & 0xFFF == CHECKSUM,
            "the words carry the checksum {:#05X}, not {CHECKSUM:#05X}",
            ((a << 11) | b) & 0xFFF
        );

        let read = pairing.read_code(&text).map_err(crate::Failure::new)?;
        ensure!(
            read.ca_prefix == name("/ann/CA") && read.namespace == name("/ann"),
            "the code was read as {} of {}",
            read.ca_prefix,
            read.namespace
        );
        ensure!(
            read.payload == hx(PAYLOAD),
            "the code was read with the payload [{}]",
            hex(&read.payload)
        );
        let device_code = text.replacen("/ann/CA", "/ann/member/laptop", 1);
        ensure!(
            pairing.read_code(&device_code).is_err(),
            "a code naming a device was read as a pairing code"
        );
        Ok(())
    })
}
