//! Pairing, c50 — a pairing code's token is redeemed once: issued, then `invite-redeemed`.
//!
//! (`ndn-rs` `docs/specs/pairing.md` §2.5, §4; SHAPES-R2R3 §2.2, §3.) A code shown on the laptop
//! may be photographed. Every pairing is confirmed on the CA's device, and the code's token is
//! one use: the request that presents it first redeems it when it opens, is approved and issued;
//! any later request presenting the same token, from whatever key, is refused `invite-redeemed`,
//! so the person sees at once that a code was used. The case runs the implementation's own CA in
//! process; it needs no network of the world.
//!
//! The guard: two CHALLENGEs with the same token from two keys end issued, then refused with the
//! stable denial `invite-redeemed`.

use std::time::Duration;

use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::pair::Redeemed;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c50",
    title: "A pairing code's token is redeemed once: issued, then invite-redeemed",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "Two device-approval CHALLENGEs presenting one member code's token, from two keys, \
             the CA's person approving what it shows: the first is issued, the second refused \
             invite-redeemed.",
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
        let [first, second] = pairing
            .redeem_twice(&[0x01; 32], &[0x02; 32])
            .await
            .map_err(|e| Failure::new(format!("the CA did not run: {e}")))?;
        ensure!(
            matches!(first, Redeemed::Issued { .. }),
            "the first request was not issued: {first:?}"
        );
        ensure!(
            second
                == Redeemed::Refused {
                    denial: "invite-redeemed".into()
                },
            "the second request presenting the spent token ended {second:?}, not invite-redeemed"
        );
        Ok(())
    })
}
