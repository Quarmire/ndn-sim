//! What the object cases share: drafts, a policy to write under, the wire read independently of
//! `ndn-object` (a Data's full name, a version's `O_WSEQ` and `O_WPREV`, an `OBJECT` encoded by
//! hand), and file-ng's packets as file-ng's DESIGN.md "2. Versions" shapes them.
//!
//! The wire numbers are SHAPES-DATA-CORE §13.2's table; the case reads them itself so that what
//! it asserts does not rest on the codec it checks.

use bytes::{BufMut, Bytes, BytesMut};
use ndn_heap::Name;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, NameComponent};
use sha2::{Digest, Sha256};

use crate::case::Failure;
use crate::objects::{ObjectDraft, Objects, Took};
use crate::world::World;

/// `OBJECT`, the Content of every version.
pub(super) const OBJECT: u64 = 0x0865;
const O_KIND: u64 = 0x0867;
const O_PARENT: u64 = 0x0869;
const O_POLICY: u64 = 0x086B;
const O_WSEQ: u64 = 0x086D;
const O_WPREV: u64 = 0x086F;
const O_INLINE: u64 = 0x0871;
/// The name component type of a version digest.
pub(super) const VERSION_DIGEST: u64 = 162;
/// The keyword component type.
const KEYWORD: u64 = 32;

/// file-ng's `VERSION`, `PARENT`, `ACCESS`, `CHUNKS`, `CHUNK`, `SIZE` (DESIGN.md "2. Versions";
/// draft 0.9 envelope block 0x08C0–0x08FF), and its `ITEM` and `REF` (DESIGN.md "Items").
const FNG_VERSION: u64 = 0x08C1;
const FNG_PARENT: u64 = 0x08C3;
const FNG_ACCESS: u64 = 0x08C5;
const FNG_CHUNKS: u64 = 0x08CF;
const FNG_CHUNK: u64 = 0x08D1;
const FNG_SIZE: u64 = 0x08D3;
const FNG_ITEM: u64 = 0x0881;
const FNG_KIND: u64 = 0x0883;
const FNG_BODY: u64 = 0x0885;
const FNG_REF: u64 = 0x0889;
/// A field of a note's body: field id 2, shape bytes, not critical (`2 << 4`).
const FNG_TEXT_FIELD: u64 = 0x20;

/// A data version (kind 16) of the object `id`, under `policy`, continuing `parents`.
pub(super) fn draft(id: &str, policy: &Name, parents: &[Name], value: Bytes) -> ObjectDraft {
    ObjectDraft {
        id: id.as_bytes().to_vec(),
        readable: vec![id.as_bytes().to_vec()],
        kind: 16,
        parents: parents.to_vec(),
        policy: Some(policy.clone()),
        lane: 0,
        value,
    }
}

/// `n` octets of a value, each from `seed`.
pub(super) fn value(seed: u8, n: usize) -> Bytes {
    Bytes::from(
        (0..n)
            .map(|i| seed.wrapping_add((i % 251) as u8))
            .collect::<Vec<_>>(),
    )
}

/// The device's root policy version, signed and stored: the policy its data versions name.
pub(super) async fn policy(o: &dyn Objects) -> Result<Name, Failure> {
    o.put(ObjectDraft {
        id: b"policy".to_vec(),
        readable: Vec::new(),
        kind: 1,
        parents: Vec::new(),
        policy: None,
        lane: 0,
        value: Bytes::from_static(b"everyone may read"),
    })
    .await
}

/// `o` asks for exactly `name` (and `digest`) until it is answered, as a host asks again when
/// told to.
pub(super) async fn asked(
    w: &World,
    o: &dyn Objects,
    name: &Name,
    digest: Option<[u8; 32]>,
) -> Result<Bytes, Failure> {
    w.retry_later(|| o.ask(name, digest)).await
}

/// How many times a case asks before it takes silence for "nobody serves it": on the faulty
/// network one ask in five is dropped each way, so a holder that would answer is reached by one
/// of eight asks all but about once in two hundred thousand.
const ASKS: u32 = 8;

/// Whether nobody answers `name` (and `digest`) over [`ASKS`] asks.
pub(super) async fn unanswered(
    o: &dyn Objects,
    name: &Name,
    digest: Option<[u8; 32]>,
) -> Result<bool, Failure> {
    for _ in 0..ASKS {
        match o.ask(name, digest).await {
            Ok(_) => return Ok(false),
            Err(e) if e.retry_later() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// `o` fetches the version `name` until it is answered.
pub(super) async fn fetched(w: &World, o: &dyn Objects, name: &Name) -> Result<Took, Failure> {
    w.retry_later(|| o.fetch(name)).await
}

/// `o` reads the value of `name`, fetching what it lacks, until it is complete.
pub(super) async fn valued(w: &World, o: &dyn Objects, name: &Name) -> Result<Bytes, Failure> {
    w.retry_later(|| o.value(name, true)).await
}

/// The Data `wire` decodes as.
pub(super) fn data(wire: &Bytes) -> Result<Data, Failure> {
    Data::decode(wire.clone()).map_err(|e| Failure::new(format!("not a Data: {e}")))
}

/// The implicit SHA-256 digest of `wire`: its full name's last component.
pub(super) fn digest(wire: &Bytes) -> [u8; 32] {
    Sha256::digest(wire).into()
}

/// The full name of `wire`: its Name and its implicit digest.
pub(super) fn full(wire: &Bytes) -> Result<Name, Failure> {
    Ok((*data(wire)?.name)
        .clone()
        .append_implicit_digest(digest(wire)))
}

/// A version Name's object prefix: the Name without its digest.
pub(super) fn object_prefix(version: &Name) -> Name {
    let c = version.components();
    Name::from_components(c[..c.len() - 1].iter().cloned())
}

/// A version Name's object id, root ‖ readable (for a `pol` version, its `pid`): the
/// components between its keyword and its digest.
pub(super) fn pid_of(version: &Name) -> Name {
    let c = version.components();
    let kw = c.iter().position(|x| x.typ == KEYWORD).unwrap_or(0);
    Name::from_components(c[kw + 1..c.len() - 1].iter().cloned())
}

/// Where a version's pieces live: its object prefix, then keyword `piece`.
pub(super) fn pieces_of(version: &Name) -> Name {
    object_prefix(version).append_component(NameComponent::keyword(Bytes::from_static(b"piece")))
}

/// Read the top-level fields of `content`'s one `OBJECT` TLV: (type, value) in order.
fn object_fields(wire: &Bytes) -> Result<Vec<(u64, Bytes)>, Failure> {
    let d = data(wire)?;
    let content = d
        .content()
        .cloned()
        .ok_or_else(|| Failure::new("a version without Content"))?;
    let outer = tlvs(&content)?;
    let [(OBJECT, body)] = outer.as_slice() else {
        return Err(Failure::new("a version whose Content is not one OBJECT"));
    };
    tlvs(body)
}

/// A version's `O_WSEQ` (signer key digest 32 ‖ lane ‖ seq, 42 octets): (lane, seq).
pub(super) fn wseq(wire: &Bytes) -> Result<(u16, u64), Failure> {
    let fields = object_fields(wire)?;
    let v = fields
        .iter()
        .find(|(t, _)| *t == O_WSEQ)
        .map(|(_, v)| v)
        .ok_or_else(|| Failure::new("a version without O_WSEQ"))?;
    if v.len() != 42 {
        return Err(Failure::new(format!("O_WSEQ of {} octets", v.len())));
    }
    let lane = u16::from_be_bytes([v[32], v[33]]);
    let seq = u64::from_be_bytes(v[34..42].try_into().expect("8 octets"));
    Ok((lane, seq))
}

/// A version's `O_WPREV`, the Name it says came before it in its stream, if any.
pub(super) fn wprev(wire: &Bytes) -> Result<Option<Name>, Failure> {
    let fields = object_fields(wire)?;
    fields
        .iter()
        .find(|(t, _)| *t == O_WPREV)
        .map(|(_, v)| Name::decode(v.clone()).map_err(|e| Failure::new(format!("O_WPREV: {e}"))))
        .transpose()
}

/// The `pid` of a version's `O_POLICY`: with the signer's key and the lane, its stream (a
/// `pol` version carries none; its stream is its own `pid`).
pub(super) fn stream_pid(wire: &Bytes) -> Result<Option<Name>, Failure> {
    let fields = object_fields(wire)?;
    fields
        .iter()
        .find(|(t, _)| *t == O_POLICY)
        .map(|(_, v)| {
            Name::decode(v.clone())
                .map(|n| pid_of(&n))
                .map_err(|e| Failure::new(format!("O_POLICY: {e}")))
        })
        .transpose()
}

/// Every TLV of `buf`, in order.
fn tlvs(buf: &Bytes) -> Result<Vec<(u64, Bytes)>, Failure> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let (t, n) = var(buf, at)?;
        at += n;
        let (len, n) = var(buf, at)?;
        at += n;
        let end = at
            .checked_add(len as usize)
            .filter(|e| *e <= buf.len())
            .ok_or_else(|| Failure::new("a TLV longer than its buffer"))?;
        out.push((t, buf.slice(at..end)));
        at = end;
    }
    Ok(out)
}

fn var(buf: &[u8], at: usize) -> Result<(u64, usize), Failure> {
    let short = || Failure::new("a truncated TLV number");
    let first = *buf.get(at).ok_or_else(short)?;
    let width = match first {
        0..=252 => return Ok((u64::from(first), 1)),
        253 => 2,
        254 => 4,
        255 => 8,
    };
    let bytes = buf.get(at + 1..at + 1 + width).ok_or_else(short)?;
    Ok((
        bytes.iter().fold(0, |v, b| (v << 8) | u64::from(*b)),
        1 + width,
    ))
}

fn put_var(out: &mut BytesMut, v: u64) {
    match v {
        0..=252 => out.put_u8(v as u8),
        253..=0xFFFF => {
            out.put_u8(253);
            out.put_u16(v as u16);
        }
        0x1_0000..=0xFFFF_FFFF => {
            out.put_u8(254);
            out.put_u32(v as u32);
        }
        _ => {
            out.put_u8(255);
            out.put_u64(v);
        }
    }
}

/// One TLV.
pub(super) fn tlv(t: u64, value: &[u8]) -> Bytes {
    let mut out = BytesMut::new();
    put_var(&mut out, t);
    put_var(&mut out, value.len() as u64);
    out.put_slice(value);
    out.freeze()
}

/// A NonNegativeInteger in its shortest form.
fn nni(v: u64) -> Vec<u8> {
    match v {
        0..=0xFF => vec![v as u8],
        0x100..=0xFFFF => (v as u16).to_be_bytes().to_vec(),
        0x1_0000..=0xFFFF_FFFF => (v as u32).to_be_bytes().to_vec(),
        _ => v.to_be_bytes().to_vec(),
    }
}

/// A Name's TLV-VALUE: its components' TLVs.
fn name_value(name: &Name) -> Bytes {
    let tlv = name.encode_to_tlv();
    let (_, n) = var(&tlv, 0).expect("a Name TLV");
    let (_, m) = var(&tlv, n).expect("a Name TLV");
    tlv.slice(n + m..)
}

/// An `OBJECT` with an inline value, encoded by hand: `O_KIND`, `O_POLICY` when given, `O_WSEQ`
/// (a signer digest of zeros, `lane`, `seq`), `O_INLINE`.
pub(super) fn object(
    kind: u64,
    policy: Option<&Name>,
    lane: u16,
    seq: u64,
    inline: &[u8],
) -> Bytes {
    signed_object([0; 32], kind, &[], policy, lane, seq, None, inline)
}

/// An `OBJECT` with an inline value, encoded by hand, its fields in type order: `O_KIND`,
/// `O_PARENT` for each of `parents`, `O_POLICY` when given, `O_WSEQ` (`signer` ‖ `lane` ‖
/// `seq`), `O_WPREV` when given, `O_INLINE`.
#[allow(clippy::too_many_arguments)]
pub(super) fn signed_object(
    signer: [u8; 32],
    kind: u64,
    parents: &[Name],
    policy: Option<&Name>,
    lane: u16,
    seq: u64,
    wprev: Option<&Name>,
    inline: &[u8],
) -> Bytes {
    let mut body = BytesMut::new();
    body.put_slice(&tlv(O_KIND, &nni(kind)));
    for p in parents {
        body.put_slice(&tlv(O_PARENT, &name_value(p)));
    }
    if let Some(p) = policy {
        body.put_slice(&tlv(O_POLICY, &name_value(p)));
    }
    let mut ws = signer.to_vec();
    ws.extend_from_slice(&lane.to_be_bytes());
    ws.extend_from_slice(&seq.to_be_bytes());
    body.put_slice(&tlv(O_WSEQ, &ws));
    if let Some(w) = wprev {
        body.put_slice(&tlv(O_WPREV, &name_value(w)));
    }
    body.put_slice(&tlv(O_INLINE, inline));
    tlv(OBJECT, &body)
}

/// The version Name for `prefix` (an object prefix) and `content` (a whole `OBJECT` TLV):
/// `prefix` and component 162 = SHA-256(Name TLV of `prefix` ‖ `content`).
pub(super) fn version_name(prefix: &Name, content: &[u8]) -> Name {
    let mut h = Sha256::new();
    h.update(prefix.encode_to_tlv());
    h.update(content);
    prefix.clone().append_component(NameComponent::new(
        VERSION_DIGEST,
        Bytes::copy_from_slice(&h.finalize()),
    ))
}

/// An object prefix `/<writer>/32=<keyword>/<root>/<readable…>`.
pub(super) fn object_name(writer: &Name, keyword: &str, root: [u8; 16], readable: &[&str]) -> Name {
    let mut n = writer
        .clone()
        .append_component(NameComponent::new(
            KEYWORD,
            Bytes::copy_from_slice(keyword.as_bytes()),
        ))
        .append(root);
    for r in readable {
        n = n.append(r.as_bytes());
    }
    n
}

/// A file-ng item `<ns>/shared/fng/<id>`: `creator`'s namespace and a 12-character id.
pub(super) fn fng_item(creator: &Name, id: &str) -> Name {
    creator
        .clone()
        .append("shared")
        .append("fng")
        .append(id.as_bytes())
}

/// The name every version of a file-ng item shares: `<ns>/shared/fng/<id>/32=v`.
pub(super) fn fng_versions(item: &Name) -> Name {
    item.clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"v")))
}

/// The name every chunk under a file-ng item's prefix shares: `<ns>/shared/fng/32=c`.
pub(super) fn fng_chunks(item: &Name) -> Name {
    let parts = item.components();
    Name::from_components(parts[..parts.len() - 1].iter().cloned())
        .append_component(NameComponent::keyword(Bytes::from_static(b"c")))
}

/// A file-ng `ACCESS { REF { Name } }` naming the access list `acl`.
fn fng_access(acl: &Name) -> Bytes {
    tlv(FNG_ACCESS, &tlv(FNG_REF, &acl.encode_to_tlv()))
}

/// A file-ng `ITEM { KIND { REF { /fng/kinds/note } }, BODY { text } }`.
fn fng_note(text: &[u8]) -> Bytes {
    let kind: Name = "/fng/kinds/note".parse().expect("a Name");
    let mut item = BytesMut::new();
    item.put_slice(&tlv(FNG_KIND, &tlv(FNG_REF, &kind.encode_to_tlv())));
    item.put_slice(&tlv(FNG_BODY, &tlv(FNG_TEXT_FIELD, text)));
    tlv(FNG_ITEM, &item)
}

/// A file-ng version packet's builder: `VERSION { PARENT*, ACCESS, ITEM }` at
/// `/<creator>/<id>/32=v`, a note saying `text`, for the editor's key to sign (Ed25519).
pub(super) fn fng_version(
    item: &Name,
    parents: &[[u8; 32]],
    acl: &Name,
    text: &[u8],
) -> DataBuilder {
    let mut v = BytesMut::new();
    for p in parents {
        v.put_slice(&tlv(FNG_PARENT, p));
    }
    v.put_slice(&fng_access(acl));
    v.put_slice(&fng_note(text));
    DataBuilder::new(fng_versions(item), &tlv(FNG_VERSION, &v))
}

/// A file-ng chunk at `/<creator>/<id>/32=c`, DigestSha256: it verifies by its digest alone.
pub(super) fn fng_chunk(item: &Name, octets: &[u8]) -> Bytes {
    DataBuilder::new(fng_chunks(item), octets).sign_digest_sha256()
}

/// A file-ng version listing `chunks` (each by its implicit digest) of `size` octets:
/// `VERSION { ACCESS, CHUNKS { SIZE, CHUNK* } }`.
pub(super) fn fng_chunked(item: &Name, acl: &Name, size: u64, chunks: &[[u8; 32]]) -> DataBuilder {
    let mut c = BytesMut::new();
    c.put_slice(&tlv(FNG_SIZE, &nni(size)));
    for d in chunks {
        c.put_slice(&tlv(FNG_CHUNK, d));
    }
    let mut v = BytesMut::new();
    v.put_slice(&fng_access(acl));
    v.put_slice(&tlv(FNG_CHUNKS, &c));
    DataBuilder::new(fng_versions(item), &tlv(FNG_VERSION, &v))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hand encoder's TLVs read back by the hand reader; a version Name ends in 32 octets of
    /// type 162.
    #[test]
    fn the_hand_codec_reads_what_it_writes() {
        let policy: Name = "/alice/phone".parse().unwrap();
        let o = object(16, Some(&policy), 3, 9, b"hi");
        let fields = tlvs(&o).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, OBJECT);
        let inner = tlvs(&fields[0].1).unwrap();
        let types: Vec<u64> = inner.iter().map(|(t, _)| *t).collect();
        assert_eq!(types, [O_KIND, O_POLICY, O_WSEQ, O_INLINE]);
        assert_eq!(Name::decode(inner[1].1.clone()).unwrap(), policy);
        let v = version_name(&object_name(&policy, "obj", [7; 16], &["a"]), &o);
        let last = v.components().last().unwrap();
        assert_eq!((last.typ, last.value.len()), (VERSION_DIGEST, 32));
        assert_eq!(var(&[253, 1, 0], 0).unwrap(), (256, 3));
    }
}
