//! The kit of the pairing cases (`c46`–`c48`): fixed inputs and the golden bytes they make.
//!
//! The vectors are SHAPES-R2R3 §4's, the same `ndn-namespace` asserts in `pair/tests.rs`; they were
//! computed apart from either (a plain TLV writer, HMAC-SHA256, BIP39 and RFC 8032 Ed25519). Hex
//! is written with the fields apart: `FD0847 01 01` is `PairRole` (0x0847) of one octet, 1.

use std::net::SocketAddr;

use ndn_heap::Name;

pub(super) use super::attach_kit::{hex, hx};

/// The secret `S`: octets 0 to 15.
pub(super) const S: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// The Ed25519 seed of the anchor's key.
pub(super) const ANCHOR_SEED: [u8; 32] = [0xA5; 32];
/// SHA-256 of that key's public key.
pub(super) const ANCHOR_FP: &str =
    "A1D577350A959ECD921460E0ED89BD14C1D88583028BB71B7088885DA5B55105";
/// `keyed_fingerprint(S, ANCHOR_FP)`, label `ndn-invite/intro/fp/1`.
pub(super) const KEYED_FP: &str = "87E1694CED7D28F3009A";
/// The words' payload: `S ‖ KEYED_FP`.
pub(super) const PAYLOAD: &str = "000102030405060708090A0B0C0D0E0F 87E1694CED7D28F3009A";
/// The 12-bit checksum over `ndn-trust/intro-short/1 ‖ BOUND ‖ 0x00 ‖ PAYLOAD`.
pub(super) const CHECKSUM: u32 = 0x61C;
/// The text before the words.
pub(super) const BOUND: &str = "/ann/CA 192.0.2.7:6363";
/// The words.
pub(super) const WORDS: &str = "abandon amount liar amount expire adjust cage candy arch gather \
                                drum business lawn regret crisp quick cigar object charge seminar";
/// The hint token `T`, label `ndn-namespace/pair/hint/1`.
pub(super) const T: &str = "2A3C513F7461BDD0B075CBD54C996D5C";
/// The code's expiry `U`.
pub(super) const UNTIL: u64 = 1_767_225_600;
/// The enrolment token `K` of a member code, label `ndn-namespace/pair/token/1`.
pub(super) const K: &str = "member-4356126173d77cdbbcc6da9755f95a75-until1767225600";
/// The CA key's Ed25519 seed, and its name (the KeyLocator).
pub(super) const CA_SEED: [u8; 32] = [0xC5; 32];

pub(super) fn name(uri: &str) -> Name {
    uri.parse().expect("a name")
}

pub(super) fn contact() -> SocketAddr {
    "192.0.2.7:6363".parse().expect("an address")
}

pub(super) fn anchor() -> [u8; 32] {
    hx(ANCHOR_FP).try_into().expect("32 octets")
}

/// A Data `/ann/ctx` holding `ctx`, DigestSha256: the trust context the hint carries.
const CTX: &str = "06 38 07 0A 0803616E6E 0803637478 15 03 637478 16 03 1B0100 \
                   17 20 3778FB81A42257972A5D853FC4899E4F8422D2A689ECEC53E91609EADC189F51";
/// A Data `/ann/CA/KEY/k1` holding `cert`, DigestSha256: the CA certificate it carries.
pub(super) const CERT: &str = "06 41 07 12 0803616E6E 08024341 08034B4559 08026B31 15 04 63657274 16 03 1B0100 \
                    17 20 1FD5E96508AEAEB978469DDBC770EEB4F86B2C262350B635FD22776456E4A49A";

/// `PairHint` with every field: until `U`, member, token then approval, device `phone`, the
/// context, the certificate, a link hint (key 0x22…, one reflexive candidate 198.51.100.4:6363).
pub(super) fn hint() -> Vec<u8> {
    hx(&format!(
        "FD0841 D3 FD0845 04 6955B900 FD0847 01 01 FD0849 01 02 FD0850 05 70686F6E65 \
         FD084B 3A {CTX} FD084D 43 {CERT} \
         FD0852 2F FD05B0 20 {} FD05B2 07 01 C6336404 18DB",
        "22".repeat(32)
    ))
}

/// `PairHint` with the required fields only: guest, token.
pub(super) fn hint_min() -> Vec<u8> {
    hx(&format!(
        "FD0841 97 FD0845 04 6955B900 FD0847 01 02 FD0849 01 01 \
         FD084B 3A {CTX} FD084D 43 {CERT}"
    ))
}

/// The CA's Data `/ann/CA/32=hint/<T>` holding [`hint`]: FreshnessPeriod 0, Ed25519 by
/// [`CA_SEED`], KeyLocator `/ann/CA/KEY/k1`.
pub(super) fn signed_hint() -> Vec<u8> {
    hx(&format!(
        "06 FD015E 07 21 0803616E6E 08024341 200468696E74 0810 {T} 14 03 190100 \
         15 D7 {} \
         16 19 1B0105 1C 14 07 12 0803616E6E 08024341 08034B4559 08026B31 \
         17 40 6861F782B664C9D95CC8F22EA9EBEF8D7CA2B97353520607F3B90AF2DF8D06FF \
               8612CE2A863A7F27C6697590D8374BD30AC6A9CCB808AD493A867994F281350A",
        hex(&hint()).replace(' ', "")
    ))
}

/// `PairGone` with reason `reason` (1 used, 2 withdrawn, 3 expired), the context and the
/// certificate.
pub(super) fn gone(reason: u8) -> Vec<u8> {
    hx(&format!(
        "FD0843 8A FD084F 01 {reason:02X} FD084B 3A {CTX} FD084D 43 {CERT}"
    ))
}

/// `record` with one more field `(typ, value)` at its end, the outer length grown to match (the
/// outer length of every golden here is one octet, or 0xFD and two).
pub(super) fn with_field(record: &[u8], typ: u16, value: &[u8]) -> Vec<u8> {
    let (outer, inner) = record.split_at(3);
    let inner = match inner[0] {
        0xFD => &inner[3..],
        _ => &inner[1..],
    };
    let mut field = vec![0xFD];
    field.extend_from_slice(&typ.to_be_bytes());
    field.push(u8::try_from(value.len()).expect("a short value"));
    field.extend_from_slice(value);
    let len = inner.len() + field.len();
    let mut out = outer.to_vec();
    if len < 0xFD {
        out.push(len as u8);
    } else {
        out.push(0xFD);
        out.extend_from_slice(&u16::try_from(len).expect("short").to_be_bytes());
    }
    out.extend_from_slice(inner);
    out.extend_from_slice(&field);
    out
}
