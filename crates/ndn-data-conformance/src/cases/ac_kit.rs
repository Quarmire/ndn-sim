//! What the access cases share (SHAPES-DATA-CORE §13.4): a policy with a list, sealed writes,
//! handing list versions and key packets over by Name (stage 4 has no notices, R4d), reading a
//! sealed version, and the check that nothing opens.

use bytes::Bytes;
use ndn_heap::Name;

use super::po_kit::{fetched, settled, take};
use crate::access::{Access, OpenRead, Reading, SealedWrite};
use crate::case::Failure;
use crate::ensure;
use crate::policy::Policy;
use crate::world::World;

/// How many rounds of "fetch what it wants, try again" a seal or an open may take.
const ROUNDS: usize = 16;

/// `/<person>/32=<keyword>`: where `person`'s list versions (`acl`) or key packets (`key`) lie.
pub(super) fn under(person: &Name, keyword: &'static [u8]) -> Name {
    person
        .clone()
        .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
            keyword,
        )))
}

/// A full name without its implicit digest.
pub(super) fn bare(full: &Name) -> Name {
    match full.components().last() {
        Some(c) if c.typ == ndn_packet::tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(full.components()[..full.len() - 1].iter().cloned())
        }
        _ => full.clone(),
    }
}

/// The version Names `a` holds under `prefix`.
pub(super) fn held(a: &dyn Access, prefix: &Name) -> Vec<Name> {
    let mut out: Vec<Name> = a.held(prefix).iter().map(bare).collect();
    out.dedup();
    out
}

/// The key packets `a` holds under the list version `list`.
pub(super) fn packets(a: &dyn Access, list: &Name) -> Result<Vec<Name>, Failure> {
    let l = ndn_access::ListName::parse(list)
        .map_err(|e| Failure::new(format!("{list} is no list version: {}", e.why)))?;
    Ok(held(a, &l.keys_prefix()))
}

/// The one key packet under the list version `list` that `a` opens.
pub(super) async fn own_packet(a: &dyn Access, list: &Name) -> Result<Name, Failure> {
    let mut mine = Vec::new();
    for k in packets(a, list)? {
        if let Ok(crate::access::UnwrapRead::Opened) = a.unwrap(&k).await {
            mine.push(k);
        }
    }
    match <[Name; 1]>::try_from(mine) {
        Ok([one]) => Ok(one),
        Err(mine) => Err(Failure::new(format!(
            "{} opens {} key packets under {list}",
            a.person(),
            mine.len()
        ))),
    }
}

/// The object prefix `/<O>/32=key/<lid>/<A vd>/<B>` of a key packet Name.
pub(super) fn prefix_of(key_packet: &Name) -> Name {
    Name::from_components(
        key_packet.components()[..key_packet.len() - 1]
            .iter()
            .cloned(),
    )
}
/// `to` takes every list version and key packet of `owner` that `from` holds, by Name: how a
/// key packet reaches a reader at stage 4 (a Name handed over). Returns how many.
pub(super) async fn hand_over(
    w: &World,
    from: &dyn Access,
    to: &dyn Policy,
    owner: &Name,
) -> Result<usize, Failure> {
    let mut n = 0;
    let keywords: [&'static [u8]; 2] = [b"acl", b"key"];
    for kw in keywords {
        for v in held(from, &under(owner, kw)) {
            fetched(w, to, &v).await?;
            settled(w, to, &v).await?;
            n += 1;
        }
    }
    Ok(n)
}

/// A policy `id` of `owner`'s person with `writers`, and its list with `readers`: the policy
/// version the list change made.
pub(super) async fn listed(
    owner: &dyn Policy,
    access: &dyn Access,
    id: &str,
    writers: &[Name],
    readers: &[(Name, Reading)],
) -> Result<Name, Failure> {
    let pv = owner.create(id, writers).await?;
    let made = access.create_list(&pv, readers).await?;
    ensure!(
        made.pending.is_empty(),
        "{} left readers pending: {:?}",
        owner.key(),
        made.pending
    );
    Ok(made.policy)
}

/// `a` seals `text` under `pv` (continuing `parents`), fetching what a first contact wants.
pub(super) async fn sealed(
    w: &World,
    a: &dyn Access,
    p: &dyn Policy,
    pv: &Name,
    parents: &[Name],
    text: &str,
) -> Result<Name, Failure> {
    for _ in 0..ROUNDS {
        match a.put_sealed(pv, parents, 0, text.as_bytes()).await? {
            SealedWrite::Written(v) => return Ok(v),
            SealedWrite::Unproven(want) => {
                for n in &want {
                    fetched(w, p, n).await?;
                }
            }
        }
    }
    Err(Failure::new(format!(
        "{} could not seal under {pv} after {ROUNDS} rounds of fetching",
        p.key()
    )))
}

/// `a`'s plaintext of `v` once it holds `v` and what its open wants; `Err` with the refusal,
/// or naming what it still wants that no fetch by Name gives (a key packet prefix).
pub(super) async fn read(
    w: &World,
    a: &dyn Access,
    p: &dyn Policy,
    v: &Name,
) -> Result<Bytes, Failure> {
    take(w, p, v).await?;
    for _ in 0..ROUNDS {
        match a.open(v).await? {
            OpenRead::Value(b) => return Ok(b),
            OpenRead::Unproven(want) => {
                for n in &want {
                    if ndn_object::VersionName::parse(n.clone()).is_err()
                        && !n.components().iter().any(|c| {
                            c.value.as_ref() == ndn_security::trust_context::TRUST_CONTEXT_KEYWORD
                        })
                    {
                        return Err(Failure::new(format!(
                            "{} opening {v} wants {n}, which no fetch by Name gives",
                            p.key()
                        )));
                    }
                    fetched(w, p, n).await?;
                }
            }
        }
    }
    Err(Failure::new(format!(
        "{} still cannot open {v} after {ROUNDS} rounds of fetching",
        p.key()
    )))
}

/// `a` reads `v` as `text`.
pub(super) async fn reads(
    w: &World,
    a: &dyn Access,
    p: &dyn Policy,
    v: &Name,
    text: &str,
) -> Result<(), Failure> {
    let got = read(w, a, p, v).await?;
    ensure!(
        got.as_ref() == text.as_bytes(),
        "{} opened {v} as {got:?}, not {text:?}",
        p.key()
    );
    Ok(())
}

/// Whether a failure is U4's `unwrap-not-a-reader` (`AskOwner` 8).
pub(super) fn not_a_reader(f: &Failure) -> bool {
    f.kind_is("NotAReader")
}

/// Holding `v`, its list version and every key packet under it (from `owner`), `a` opens
/// nothing: `open` gives no plaintext and each packet's unwrap is `unwrap-not-a-reader`.
pub(super) async fn opens_nothing(
    w: &World,
    a: &dyn Access,
    p: &dyn Policy,
    owner: &dyn Access,
    v: &Name,
) -> Result<(), Failure> {
    hand_over(w, owner, p, &owner.person()).await?;
    // Holding `v` first, so the open below fails for want of a key, not of the version.
    take(w, p, v).await?;
    let got = read(w, a, p, v).await;
    ensure!(got.is_err(), "{} opened {v}: {got:?}", p.key());
    let (list, _) = a.sealed_parts(v).await?;
    let all = packets(a, &list)?;
    ensure!(
        !all.is_empty(),
        "{} holds no key packet under {list}",
        p.key()
    );
    for k in all {
        let u = a.unwrap(&k).await;
        ensure!(
            matches!(&u, Err(f) if not_a_reader(f)),
            "{} unwrapping {k}: {u:?}, not unwrap-not-a-reader",
            p.key()
        );
    }
    Ok(())
}

/// What the root device's re-key run made (RK1–RK7).
pub(super) struct Rekeyed {
    /// `E′`, the person key RK2 made and certified.
    pub new_key: Name,
    /// RK3's checkpoints (the tops), every policy's.
    pub checkpoints: Vec<Name>,
    /// RK4's re-signed key packets and those left out.
    pub reissued: crate::access::ReissuedRead,
    /// RK5's list changes, one per policy with a list.
    pub lists: Vec<crate::access::ListChange>,
}

/// The sim's driver of the owner's re-key on a device revocation (§13.4 RK1–RK7, in order):
/// `root`, its person's root device, revokes `lost`'s key from a loss time it states now, for
/// the policies `policies` (any version of each) its person owns.
///
/// RK1 marks the key; RK2 makes and certifies `E′` (no version lists it yet); RK3 ratifies
/// every policy; RK4 re-signs the key packets the key signed before the loss; RK5 re-versions
/// every list, the owner's packet wrapped to `E′`; RK6 signs `N+1` (the revocation, rotating to
/// `E′`, its manifest the checkpoints by full name) after the last checkpoint; RK7 spreads it
/// to every node and grants `E′` to the person's other devices. Without `notices` lists, key
/// packets and checkpoints reach others as the cases hand them over; with them they are held
/// back from RK3 on and all announced just before `N+1` goes out (P4), `checked` looking on in
/// between.
pub(super) async fn rekey(
    w: &World,
    root: crate::world::Dev,
    lost: crate::world::Dev,
    policies: &[Name],
    notices: Option<&dyn crate::notices::Notices>,
    checked: impl AsyncFnOnce() -> Result<(), Failure>,
) -> Result<Rekeyed, Failure> {
    let (p, a) = (w.policy(root).await?, w.access(root).await?);
    let gone = w.policy(lost).await?;
    // RK1.
    let at = super::po_kit::loss_time();
    p.mark(&gone.key(), at)?;
    // RK2.
    let packets_before = held(&*a, &under(&a.person(), b"key"));
    let new_key = w.rotate_enc(root).await?;
    ensure!(
        !a.held(&new_key).is_empty(),
        "the root holds no certificate of E′ {new_key} after RK2"
    );
    ensure!(
        held(&*a, &under(&a.person(), b"key")) == packets_before,
        "a key packet was made before E′ was certified"
    );
    if let Some(n) = notices {
        n.hold(true);
    }
    // RK3.
    let mut checkpoints = Vec::new();
    for pv in policies {
        let r = p.ratify(pv, &[(gone.key_digest(), at)]).await?;
        checkpoints.extend(r.checkpoints);
    }
    // RK4.
    let reissued = a.reissue(&[(gone.key_digest(), at)]).await?;
    // RK5.
    let lists = a.reversion(&new_key, &[gone.key_digest()]).await?;
    // RK6, RK7: N+1's cut lists the checkpoints by full name, signed after the last of them,
    // and readmits the `pol` and `acl` versions the lost key signed before the bound, so they
    // stay readable as content (D4.7) across nodes holding N+1 (`Access::readmits`).
    let mut tops = Vec::with_capacity(checkpoints.len());
    for top in &checkpoints {
        let wire = p
            .wire(top)?
            .ok_or_else(|| Failure::new(format!("the root holds no checkpoint {top}")))?;
        tops.push(super::ob_kit::full(&wire)?);
    }
    let listed = a.readmits(&[(gone.key_digest(), at)], &tops)?;
    checked().await?;
    if let Some(n) = notices {
        n.hold(false);
        for pv in policies {
            n.announced(pv).await?;
        }
    }
    w.revoke_listing(root, lost, &listed).await?;
    p.refresh().await?;
    Ok(Rekeyed {
        new_key,
        checkpoints,
        reissued,
        lists,
    })
}
