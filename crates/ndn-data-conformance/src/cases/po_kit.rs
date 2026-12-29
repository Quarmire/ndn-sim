//! What the policy cases share: writes, fetching what a verdict wants until it is decided, and
//! the checks every case makes on every device (SHAPES-DATA-CORE §13.3).

use std::sync::Arc;

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;
use crate::policy::{Admission, Edit, Judged, Policy, Write};
use crate::world::World;

/// How many rounds of "fetch what it wants, judge again" a verdict may take before a case calls
/// it stuck: a version's proof wants its policy version, then at most a short chain of links.
const ROUNDS: usize = 32;

/// A person's namespace, `/<p>`.
pub(super) fn person(p: &str) -> Name {
    Name::from_components([ndn_packet::NameComponent::generic(Bytes::copy_from_slice(
        p.as_bytes(),
    ))])
}

/// A data version of `owner`'s object `id` under `policy`, on `lane`, continuing `parents`.
pub(super) fn write(
    owner: &Name,
    id: &str,
    policy: &Name,
    parents: &[Name],
    lane: u16,
    value: &str,
) -> Write {
    Write {
        owner: owner.clone(),
        id: id.to_owned(),
        policy: policy.clone(),
        parents: parents.to_vec(),
        lane,
        value: Bytes::copy_from_slice(value.as_bytes()),
    }
}

/// `p` fetches `name` over the network until it is answered and admits it; a Name it holds
/// already (its own version, or one taken before) it does not ask for.
pub(super) async fn fetched(w: &World, p: &dyn Policy, name: &Name) -> Result<(), Failure> {
    if matches!(p.wire(name), Ok(Some(_))) {
        return Ok(());
    }
    w.retry_later(|| p.fetch(name))
        .await
        .map(|_| ())
        .map_err(|e| Failure {
            detail: format!("{} fetching {name}: {}", p.key(), e.detail),
            ..e
        })
}
/// `p`'s verdict on `name` once it holds what the verdict wants: it judges, fetches every Name
/// an `Unproven` wants, and judges again, until the verdict is `Valid` or `Refused` (or
/// `Unproven` wanting nothing, a spent budget).
pub(super) async fn settled(w: &World, p: &dyn Policy, name: &Name) -> Result<Judged, Failure> {
    let mut wants = Vec::new();
    for _ in 0..ROUNDS {
        match p.judge(name).await {
            Judged::Unproven { want } if !want.is_empty() => {
                for n in &want {
                    fetched(w, p, n).await?;
                }
                wants = want;
            }
            decided => return Ok(decided),
        }
    }
    Err(Failure::new(format!(
        "{name} is still unproven after {ROUNDS} rounds of fetching what it wants: {wants:?}"
    )))
}

/// `p` fetches `name` and every Name its verdict wants: what a device does when told of a
/// version.
pub(super) async fn take(w: &World, p: &dyn Policy, name: &Name) -> Result<Judged, Failure> {
    fetched(w, p, name).await?;
    settled(w, p, name).await
}

/// Every device of `ps` judges `name` as `expect` says, each after fetching what it wants.
pub(super) async fn everywhere(
    w: &World,
    ps: &[&Arc<dyn Policy>],
    name: &Name,
    what: &str,
    expect: impl Fn(&Judged) -> bool,
) -> Result<(), Failure> {
    for p in ps {
        let j = settled(w, &***p, name).await?;
        if !expect(&j) {
            return Err(Failure::new(format!(
                "{} judges {what} {name} {j:?}",
                p.key()
            )));
        }
    }
    Ok(())
}

/// `owner`'s change of `policy` after a refresh (an owner's device merges what it holds).
pub(super) async fn changed(
    owner: &dyn Policy,
    policy: &Name,
    edits: Vec<Edit>,
) -> Result<Name, Failure> {
    owner.refresh().await?;
    owner.change(policy, edits).await
}

/// Whether the verdict is `AskOwner` `n`.
pub(super) fn ask_owner(j: &Judged, n: u8) -> bool {
    j.refused("AskOwner", n)
}

/// The writer's removal is what refused it (`AskOwner` 39, `Removed`).
pub(super) fn removed(j: &Judged) -> bool {
    ask_owner(j, 39)
}

/// The writer's key revocation is what refused it (`AskOwner` 38, `Revoked`).
pub(super) fn revoked(j: &Judged) -> bool {
    ask_owner(j, 38)
}

/// Every permutation of `0..n`, in lexicographic order.
pub(super) fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn go(left: &mut Vec<usize>, at: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if left.is_empty() {
            out.push(at.clone());
            return;
        }
        for i in 0..left.len() {
            let x = left.remove(i);
            at.push(x);
            go(left, at, out);
            at.pop();
            left.insert(i, x);
        }
    }
    let mut out = Vec::new();
    go(&mut (0..n).collect(), &mut Vec::new(), &mut out);
    out
}

/// A loss time an owner states, by the host's clock (the one every validator and every set of
/// marks reads), lying strictly between everything recorded before the call and everything
/// after it: the clock is waited past what it read on entry, read as the loss time, and waited
/// past that.
pub(super) fn loss_time() -> u64 {
    let past = |t: u64| {
        while crate::policy::now_ms() <= t {
            std::thread::yield_now();
        }
    };
    past(crate::policy::now_ms());
    let lost = crate::policy::now_ms();
    past(lost);
    lost
}

/// The version `p`'s key signs by hand at the object prefix `prefix` with `content` (a whole
/// `OBJECT`, as [`signed_object`](super::ob_kit::signed_object) makes it): its Name and wire.
pub(super) async fn signed_by(
    p: &dyn Policy,
    prefix: &Name,
    content: &Bytes,
) -> Result<(Name, Bytes), Failure> {
    let name = super::ob_kit::version_name(prefix, content);
    let wire = p
        .copied_key_signs(ndn_packet::encode::DataBuilder::new(name.clone(), content))
        .await?;
    Ok((name, wire))
}

/// `p` admits `wire` as a forwarder delivered it, and must store it.
pub(super) async fn delivered(p: &dyn Policy, wire: &Bytes) -> Result<(), Failure> {
    match p.admit(wire.clone()).await? {
        Admission::Stored => Ok(()),
        other => Err(Failure::new(format!(
            "{} did not store a delivered copy: {other:?}",
            p.key()
        ))),
    }
}
