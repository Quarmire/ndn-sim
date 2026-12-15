//! Pairing, c47 — the CA's hint record crosses as the golden octets, and its signed Data too.
//!
//! (SHAPES-R2R3 §2.3, §4; `ndn-rs` `docs/specs/README.md` block 0x0840–0x085F.) The phone fetches
//! `/ann/CA/32=hint/<T>` and must read, field for field, what the laptop's CA wrote: the code's
//! expiry, the role, the mode, the suggested device name, the trust context, the CA certificate and
//! the laptop's link hint. The case uses no network.
//!
//! The guard: the golden `PairHint`, with every field and with the required ones only, is read as
//! a `PairHint` (0x0841) and written back as the octets given; an unknown even field is dropped
//! and an unknown odd one refused, as are a repeated field, a missing one, a role no code offers
//! and trailing octets; and the CA's Data holding the record, signed by the fixed Ed25519 key, is
//! the golden Data to the byte.

use std::time::Duration;

use super::pair_kit::{CA_SEED, T, hex, hint, hint_min, hx, name, signed_hint, with_field};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::pair::PairRead;
use crate::world::{Plan, World};

const PAIR_HINT: u64 = 0x0841;

pub(super) const CASE: Case = Case {
    id: "c47",
    title: "The CA's pairing record is read and written as the golden octets, and signed so",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "The golden PairHint (every field, and the required ones only) is read as 0x0841 and \
             written back as given; a node role (3) is read and written back; unknown even fields \
             are dropped, unknown odd ones, repeats, missing fields, an admin (0) or unknown (4) \
             role and trailing octets refused; the CA's signed Data of it is the golden Data.",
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
        for (what, golden) in [("every field", hint()), ("the required fields", hint_min())] {
            match pairing.read(&golden) {
                PairRead::Record { number, canonical } => {
                    ensure!(
                        number == PAIR_HINT,
                        "{what}: read as {number:#06x}, not PairHint"
                    );
                    ensure!(
                        canonical == golden,
                        "{what}: written back as [{}], not [{}]",
                        hex(&canonical),
                        hex(&golden)
                    );
                }
                other => {
                    return Err(Failure::new(format!(
                        "{what}: [{}] was read as {other:?}",
                        hex(&golden)
                    )));
                }
            }
        }

        let golden = hint();
        match pairing.read(&with_field(&golden, 0x085E, b"later")) {
            PairRead::Record { canonical, .. } => ensure!(
                canonical == golden,
                "an unknown even field was kept: [{}]",
                hex(&canonical)
            ),
            other => return Err(Failure::new(format!("an unknown even field: {other:?}"))),
        }
        let cert_field = {
            let at = golden
                .windows(3)
                .position(|w| w == [0xFD, 0x08, 0x4D])
                .expect("the golden carries PairCaCert");
            golden[at + 4..at + 4 + usize::from(golden[at + 3])].to_vec()
        };
        let mut role_admin = golden.clone();
        let at = golden
            .windows(4)
            .position(|w| w == [0xFD, 0x08, 0x47, 0x01])
            .expect("the golden carries PairRole");
        role_admin[at + 4] = 0;
        let mut role_node = role_admin.clone();
        role_node[at + 4] = 3;
        let mut role_unknown = role_admin.clone();
        role_unknown[at + 4] = 4;
        match pairing.read(&role_node) {
            PairRead::Record { number, canonical } => ensure!(
                number == PAIR_HINT && canonical == role_node,
                "role 3 (node) was written back as [{}], not [{}]",
                hex(&canonical),
                hex(&role_node)
            ),
            other => return Err(Failure::new(format!("role 3 (node): {other:?}"))),
        }
        let mut trailing = golden.clone();
        trailing.push(0);
        let refused = [
            (
                "an unknown odd field",
                with_field(&golden, 0x0855, b"later"),
            ),
            ("PairCaCert twice", with_field(&golden, 0x084D, &cert_field)),
            ("role 0", role_admin),
            ("role 4", role_unknown),
            ("an octet after the record", trailing),
            ("PairUntil alone", hx("FD0841 07 FD0845 04 6955B900")),
        ];
        for (what, octets) in refused {
            ensure!(
                matches!(pairing.read(&octets), PairRead::Refused { .. }),
                "{what} was not refused: [{}]",
                hex(&octets)
            );
        }

        let token: [u8; 16] = hx(T).try_into().expect("16 octets");
        let at = ndn_pair_code::hint_name(&name("/ann/CA"), &token);
        let data = pairing
            .sign(&at, &golden, &CA_SEED, &name("/ann/CA/KEY/k1"))
            .await
            .map_err(Failure::new)?;
        ensure!(
            data == signed_hint(),
            "the signed record is [{}], not [{}]",
            hex(&data),
            hex(&signed_hint())
        );
        Ok(())
    })
}
