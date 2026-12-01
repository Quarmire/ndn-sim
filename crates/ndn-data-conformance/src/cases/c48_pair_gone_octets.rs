//! Pairing, c48 — a spent code's gone mark crosses as the golden octets, for each reason.
//!
//! (SHAPES-R2R3 §2.2, §2.7, §4.) Once a pairing code is redeemed, withdrawn on the laptop or past
//! its expiry, the CA answers its record's name with a signed `PairGone`, and the phone tells the
//! person which (`pair-used`, `pair-withdrawn`, `pair-expired`) as a fact. The case uses no network.
//!
//! The guard: `PairGone` with each reason (1 used, 2 withdrawn, 3 expired) is read as 0x0843 and
//! written back as the octets given; a reason outside the table, a missing certificate, a
//! missing context and an unknown odd field are refused, and an unknown even field is dropped.
//! The context lets the phone judge the certificate against the code's anchor before it reports
//! the reason as a fact.

use std::time::Duration;

use super::pair_kit::{gone, hex, hx, with_field};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::pair::PairRead;
use crate::world::{Plan, World};

const PAIR_GONE: u64 = 0x0843;

pub(super) const CASE: Case = Case {
    id: "c48",
    title: "A spent pairing code's gone mark is read and written as the golden octets",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "PairGone with each reason (used, withdrawn, expired) is read as 0x0843 and written \
             back as given; reason 4, no certificate, no context and an unknown odd field are \
             refused; an unknown even field is dropped.",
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
        for reason in 1..=3 {
            let golden = gone(reason);
            match pairing.read(&golden) {
                PairRead::Record { number, canonical } => {
                    ensure!(
                        number == PAIR_GONE,
                        "reason {reason}: read as {number:#06x}, not PairGone"
                    );
                    ensure!(
                        canonical == golden,
                        "reason {reason}: written back as [{}], not [{}]",
                        hex(&canonical),
                        hex(&golden)
                    );
                }
                other => {
                    return Err(Failure::new(format!(
                        "reason {reason}: [{}] was read as {other:?}",
                        hex(&golden)
                    )));
                }
            }
        }
        let golden = gone(1);
        match pairing.read(&with_field(&golden, 0x0856, b"x")) {
            PairRead::Record { canonical, .. } => ensure!(
                canonical == golden,
                "an unknown even field was kept: [{}]",
                hex(&canonical)
            ),
            other => return Err(Failure::new(format!("an unknown even field: {other:?}"))),
        }
        let refused = [
            ("reason 4", gone(4)),
            ("no certificate", hx("FD0843 04 FD084F 01 01")),
            (
                "no context",
                hx(&format!(
                    "FD0843 4C FD084F 01 01 FD084D 43 {}",
                    super::pair_kit::CERT
                )),
            ),
            ("an unknown odd field", with_field(&golden, 0x0853, b"x")),
        ];
        for (what, octets) in refused {
            ensure!(
                matches!(pairing.read(&octets), PairRead::Refused { .. }),
                "{what} was not refused: [{}]",
                hex(&octets)
            );
        }
        Ok(())
    })
}
