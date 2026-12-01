//! Devices, c51 — `ca/issued-list` names each key's one state, with the signed value it was
//! judged by, and no `revoked` boolean.
//!
//! (`ndn-rs` `docs/specs/mgmt-trust.md`, Issued certificates; `personal-namespace.md` §7 step 3;
//! SHAPES-R4R5 §1.3.) A panel shows "lapsed at 3 Jan, by this device's clock": every state but
//! `revoked` carries the signed instant the clock was placed against, and `revoked` carries who
//! revoked it. A listing that said only `revoked: false` would let a lapsed or replaced key read
//! as good. The case pairs one device at the implementation's own CA and reads the listing.
//!
//! The guard: every entry has a `state` object tagged by its own `state` field with one of the
//! seven values, carrying that value's fields (instants as integers), and no entry has
//! `revoked`; only a version revokes (`by.kind` `version`), the CA's record alone is
//! `ca-revoked` (its Data is still accepted, so it is a key to end); the paired device is
//! listed `valid`.

use std::time::Duration;

use serde_json::Value;

use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c51",
    title: "ca/issued-list names each key's one state with its signed instant, no revoked bool",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "After one device pairs at the implementation's CA, every ca/issued-list entry \
             carries a state tagged valid, renewing, key-to-end, ca-revoked, replaced, lapsed or \
             revoked (by a version) with that state's signed fields, none carries revoked, and \
             the paired key is valid.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

/// The fields each state carries: integers (signed instants, a version), then names.
fn fields(state: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match state {
        "valid" => (&["until"], &[]),
        "renewing" => (&["until"], &[]),
        "lapsed" => (&["at"], &[]),
        "key-to-end" => (&["lapsed_at", "held_before"], &[]),
        "ca-revoked" => (&["held_before"], &[]),
        "replaced" => (&["enrolled", "held_before"], &["by"]),
        "revoked" => (&[], &[]),
        _ => return None,
    })
}

fn check_state(key: &str, state: &Value) -> Result<(), Failure> {
    let tag = state
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::new(format!("{key}: its state is not tagged: {state}")))?;
    let (numbers, names) =
        fields(tag).ok_or_else(|| Failure::new(format!("{key}: unknown state {tag:?}")))?;
    for field in numbers {
        ensure!(
            state.get(*field).is_some_and(Value::is_u64),
            "{key}: state {tag} does not carry its signed {field}: {state}"
        );
    }
    for field in names {
        ensure!(
            state.get(*field).is_some_and(Value::is_string),
            "{key}: state {tag} does not name {field}: {state}"
        );
    }
    if tag == "revoked" {
        let by = state
            .get("by")
            .and_then(|b| b.get("kind"))
            .and_then(Value::as_str);
        ensure!(
            by == Some("version") && state["by"].get("version").is_some_and(Value::is_u64),
            "{key}: revoked by no named version: {state}"
        );
    }
    Ok(())
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let pairing = w.pair_records()?;
        let listed = pairing
            .listed_after_pairing(&[0x03; 32])
            .await
            .map_err(|e| Failure::new(format!("the CA did not run: {e}")))?;
        let cas = listed
            .issued
            .as_array()
            .ok_or_else(|| Failure::new(format!("ca/issued-list is no list: {}", listed.issued)))?;
        let mut entries = 0;
        let mut paired_valid = false;
        for ca in cas {
            let certificates = ca
                .get("certificates")
                .and_then(Value::as_array)
                .ok_or_else(|| Failure::new(format!("a CA lists no certificates: {ca}")))?;
            for entry in certificates {
                entries += 1;
                let key = entry.get("key").and_then(Value::as_str).unwrap_or("?");
                ensure!(
                    entry.get("revoked").is_none(),
                    "{key}: the entry still carries a revoked boolean: {entry}"
                );
                let state = entry
                    .get("state")
                    .ok_or_else(|| Failure::new(format!("{key}: no state: {entry}")))?;
                check_state(key, state)?;
                if key.contains("/member/phone/KEY/") && state["state"] == "valid" {
                    paired_valid = true;
                }
            }
        }
        ensure!(
            entries > 0,
            "ca/issued-list listed no key after a device paired"
        );
        ensure!(
            paired_valid,
            "the paired device is not listed valid: {}",
            listed.issued
        );
        Ok(())
    })
}
