//! The kit of the attach cases: the golden octets of every record of delegated channels (R9,
//! `ndn-rs` `docs/specs/heap.md` §16.5.3) and the small tools that change one field of a golden.
//!
//! A golden is a record exactly as the specification fixes it. `ndn-heap` asserts the same octets
//! in its own tests (`r9_wire_tests`); here they are the vectors any other implementation of an
//! end of the link must read and write to the byte. The octets are written as hex with the fields
//! apart, so a reader can follow the TLV: `FD0721 01 01` is `H_REQ` (0x0721) of one octet, 1.

/// One record: what it is called here, its TLV-TYPE, its octets.
pub(super) struct Golden {
    pub(super) name: &'static str,
    pub(super) number: u64,
    pub(super) octets: Vec<u8>,
}

/// The TLV-TYPE of every record of delegated channels: heap.md §16.5.3's table.
pub(super) const R9_RECORD_NUMBERS: [u64; 17] = [
    0x0701, 0x0703, 0x0705, 0x0707, 0x0709, 0x070B, 0x070D, 0x070F, 0x0711, 0x0713, 0x0715, 0x0717,
    0x0719, 0x071B, 0x071D, 0x071F, 0x0755,
];

// The fields every record names, as hex.
pub(super) const H_REQ: u64 = 0x0721;
pub(super) const H_ID: u64 = 0x0723;
pub(super) const H_SLOT: u64 = 0x0725;
pub(super) const H_MODE: u64 = 0x072D;
pub(super) const H_RING_SECRET: u64 = 0x0731;
pub(super) const H_RELAY_SECRET: u64 = 0x0733;
pub(super) const H_KEY: u64 = 0x0737;
pub(super) const H_MESSAGE: u64 = 0x073F;
pub(super) const H_SIGNATURE: u64 = 0x0741;
pub(super) const H_REASON: u64 = 0x0749;
pub(super) const H_LIFETIME: u64 = 0x074F;
pub(super) const H_LIST: u64 = 0x0724;
pub(super) const H_SLOTS: u64 = 0x0730;

const REQ1: &str = "FD0721 01 01";
const REQ3: &str = "FD0721 01 03";
const REQ4: &str = "FD0721 01 04";
const ID: &str = "FD0723 08 11 22 33 44 55 66 77 88";
const SPACE: &str = "FD0727 03 08 01 73";
/// `H_TABLE` and `H_WINDOW`: channel.md's `S_TABLE` and `S_WINDOW` under their own numbers.
const TABLE: &str = "FD0747 10 FD0689 0C FD06A3 01 01 FD06A5 03 08 01 61";
const WINDOW: &str = "FD0722 14 FD06A7 02 01 00 FD06A9 04 00 10 00 00 FD06AB 02 27 10";

/// Octets from hex, whitespace ignored.
pub(super) fn hx(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "odd hex in {s:?}");
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).expect("ascii"), 16).expect("hex"))
        .collect()
}

/// Octets as hex, for a failure's words.
pub(super) fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `byte` written `count` times, as hex.
fn rep(byte: u8, count: usize) -> String {
    format!("{byte:02X}").repeat(count)
}

/// One golden vector for every record of delegated channels, and the variants that carry an
/// option.
pub(super) fn goldens() -> Vec<Golden> {
    let g = |name, number, hex: String| Golden {
        name,
        number,
        octets: hx(&hex),
    };
    vec![
        g(
            "CHAN_OPEN",
            0x0701,
            format!(
                "FD0701 66 {REQ1} {SPACE} FD072D 01 02 FD072F 03 08 01 72 \
                 FD0731 20 {} FD0733 20 {} FD0735 02 04 B0",
                rep(0x11, 32),
                rep(0x22, 32)
            ),
        ),
        g(
            "CHAN_OPENED, witnessed",
            0x0703,
            format!(
                "FD0703 69 {REQ1} {ID} FD0725 01 02 FD0737 20 {} FD0739 01 00 FD073B 01 01 \
                 FD073D 01 FA FD0751 18 81 02 23 28 83 01 04 85 01 FA 87 02 10 00 \
                 89 04 01 00 00 00 8B 02 03 E8 FD0726 00",
                rep(0x33, 32)
            ),
        ),
        g("CHAN_STATE_ASK", 0x0705, format!("FD0705 11 {REQ1} {ID}")),
        g(
            "CHAN_STATE, with a table and a window",
            0x0707,
            format!("FD0707 42 {REQ1} {ID} FD0745 01 05 {TABLE} {WINDOW}"),
        ),
        g(
            "CHAN_STATE, without",
            0x0707,
            format!("FD0707 16 {REQ1} {ID} FD0745 01 05"),
        ),
        g(
            "CKPT_SIGN, with the witness list",
            0x0709,
            format!(
                "FD0709 B2 {REQ3} {ID} FD0739 01 01 FD073F 5C {} FD0743 04 00 08 00 00 \
                 FD0724 30 {} {}",
                rep(0x5A, 92),
                rep(0xA1, 24),
                rep(0xA2, 24)
            ),
        ),
        g(
            "CKPT_SIGN, no list",
            0x0709,
            format!(
                "FD0709 7E {REQ3} {ID} FD0739 01 01 FD073F 5C {} FD0743 04 00 08 00 00",
                rep(0x5A, 92)
            ),
        ),
        g(
            "CKPT_SIGNED",
            0x070B,
            format!("FD070B 55 {REQ3} {ID} FD0741 40 {}", rep(0x7E, 64)),
        ),
        g(
            "CKPT_REFUSED",
            0x070D,
            format!("FD070D 24 {REQ3} {ID} FD0749 01 8D FD0728 04 73 6C 6F 77 FD072A 02 01 F4"),
        ),
        g(
            "RECEIVER_ADDED, since",
            0x070F,
            format!("FD070F 16 {ID} FD0753 01 03 FD072C 01 07"),
        ),
        g(
            "RECEIVER_ADDED, fresh",
            0x070F,
            format!("FD070F 11 {ID} FD0753 01 01"),
        ),
        g(
            "REKEY",
            0x0711,
            format!("FD0711 35 {ID} FD0737 20 {} FD0739 01 02", rep(0x44, 32)),
        ),
        g("CHAN_CLOSE", 0x0713, format!("FD0713 0C {ID}")),
        g(
            "CHAN_END",
            0x0715,
            format!("FD0715 1A {ID} FD0749 01 A0 FD0728 05 6D 6F 76 65 64"),
        ),
        g(
            "READ_OPEN, one named sender",
            0x0717,
            format!(
                "FD0717 2E {REQ4} {SPACE} FD0729 03 08 01 64 FD072D 01 01 FD072D 01 03 \
                 FD072B 03 08 01 6B FD072E 01 02 FD0725 01 02"
            ),
        ),
        g(
            "READ_OPEN, the space",
            0x0717,
            format!("FD0717 1B {REQ4} {SPACE} FD072D 01 01 FD072D 01 02 FD072D 01 03"),
        ),
        g(
            "READ_OPENED, with the siblings",
            0x0719,
            format!(
                "FD0719 D5 {REQ4} {ID} FD0725 01 01 FD0730 04 00 01 00 02 FD0729 03 08 01 64 \
                 FD0759 03 08 01 70 \
                 FD072D 01 02 FD0737 20 {} FD0739 01 03 FD073B 01 02 FD073D 01 FA \
                 FD074B 20 {} FD074D 38 FD072F 03 08 01 72 FD0731 20 {} 81 01 02 \
                 83 08 01 02 03 04 05 06 07 08 FD0745 01 09 FD0735 02 04 B0 FD074F 02 0E 10",
                rep(0x55, 32),
                rep(0x66, 32),
                rep(0x11, 32)
            ),
        ),
        g(
            "READ_OPENED, alone, with a table and a window",
            0x0719,
            format!(
                "FD0719 F9 {REQ4} {ID} FD0725 01 00 FD0729 03 08 01 64 FD0759 03 08 01 70 \
                 FD072D 01 01 FD0737 20 {} FD0739 01 03 FD073B 01 02 FD073D 01 FA \
                 FD074B 20 {} FD074D 38 FD072F 03 08 01 72 FD0731 20 {} 81 01 01 \
                 83 08 00 00 00 00 00 00 00 00 FD0745 01 09 {TABLE} {WINDOW} \
                 FD0735 02 04 B0 FD074F 02 0E 10",
                rep(0x55, 32),
                rep(0x66, 32),
                rep(0x11, 32)
            ),
        ),
        g(
            "READ_REKEY",
            0x071B,
            format!("FD071B 35 {ID} FD0737 20 {} FD0739 01 04", rep(0x77, 32)),
        ),
        g(
            "READ_END, one slot",
            0x071D,
            format!("FD071D 1B {REQ4} {ID} FD0725 01 01 FD0749 01 A2"),
        ),
        g(
            "READ_END, the whole read",
            0x071D,
            format!("FD071D 17 {REQ4} FD0749 01 90 FD0728 09 77 69 74 68 64 72 61 77 6E"),
        ),
        g(
            "EVIDENCE",
            0x071F,
            format!(
                "FD071F 45 {ID} FD0757 35 02 01 11 22 33 44 55 66 77 88 00 00 00 01 \
                 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 05 00 00 00 00 00 00 00 06 \
                 05 07 03 08 01 64 03 01 01 02 03 02 01 04 05"
            ),
        ),
        g("READ_CLOSE", 0x0755, format!("FD0755 05 {REQ4}")),
    ]
}

/// The golden called `name`.
pub(super) fn golden(name: &str) -> Vec<u8> {
    goldens()
        .into_iter()
        .find(|g| g.name == name)
        .unwrap_or_else(|| panic!("the kit has no golden named {name}"))
        .octets
}

// -- Rebuilding a golden with one field changed -------------------------------------------------

fn varnum(octets: &[u8], at: &mut usize) -> u64 {
    let first = octets[*at];
    *at += 1;
    let width = match first {
        0..=252 => return u64::from(first),
        253 => 2,
        254 => 4,
        _ => 8,
    };
    let mut v = 0u64;
    for _ in 0..width {
        v = (v << 8) | u64::from(octets[*at]);
        *at += 1;
    }
    v
}

fn put_varnum(out: &mut Vec<u8>, v: u64) {
    if v < 253 {
        out.push(v as u8);
    } else if v <= 0xFFFF {
        out.push(253);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else if v <= 0xFFFF_FFFF {
        out.push(254);
        out.extend_from_slice(&(v as u32).to_be_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// One TLV: its type, its length, its value.
pub(super) fn tlv(ty: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varnum(&mut out, ty);
    put_varnum(&mut out, value.len() as u64);
    out.extend_from_slice(value);
    out
}

/// A record's type and its fields, each a type and a value (a golden is one TLV of TLVs).
pub(super) fn split(octets: &[u8]) -> (u64, Vec<(u64, Vec<u8>)>) {
    let mut at = 0;
    let ty = varnum(octets, &mut at);
    let len = varnum(octets, &mut at) as usize;
    assert_eq!(at + len, octets.len(), "a golden is one TLV");
    let mut fields = Vec::new();
    while at < octets.len() {
        let t = varnum(octets, &mut at);
        let l = varnum(octets, &mut at) as usize;
        fields.push((t, octets[at..at + l].to_vec()));
        at += l;
    }
    (ty, fields)
}

/// One TLV of `ty` whose fields are `fields`.
pub(super) fn build(ty: u64, fields: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let body: Vec<u8> = fields.iter().flat_map(|(t, v)| tlv(*t, v)).collect();
    tlv(ty, &body)
}

/// `octets` with its first field `field` set to `value`.
pub(super) fn with_field(octets: &[u8], field: u64, value: &[u8]) -> Vec<u8> {
    let (ty, mut fields) = split(octets);
    let slot = fields
        .iter_mut()
        .find(|(t, _)| *t == field)
        .unwrap_or_else(|| panic!("no field {field:#06x} in the golden"));
    slot.1 = value.to_vec();
    build(ty, &fields)
}

/// `octets` with one more field `field` of `value` at the end.
pub(super) fn plus_field(octets: &[u8], field: u64, value: &[u8]) -> Vec<u8> {
    let (ty, mut fields) = split(octets);
    fields.push((field, value.to_vec()));
    build(ty, &fields)
}

/// `octets` without its fields `field`.
pub(super) fn without_field(octets: &[u8], field: u64) -> Vec<u8> {
    let (ty, mut fields) = split(octets);
    fields.retain(|(t, _)| *t != field);
    build(ty, &fields)
}

/// A NonNegativeInteger in its shortest form (1, 2, 4 or 8 octets).
pub(super) fn nni(v: u64) -> Vec<u8> {
    if v <= 0xFF {
        vec![v as u8]
    } else if v <= 0xFFFF {
        (v as u16).to_be_bytes().to_vec()
    } else if v <= 0xFFFF_FFFF {
        (v as u32).to_be_bytes().to_vec()
    } else {
        v.to_be_bytes().to_vec()
    }
}
