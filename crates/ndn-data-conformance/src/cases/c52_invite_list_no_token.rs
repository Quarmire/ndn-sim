//! Invites, c52 — no `ca/invite-list` entry carries a token, a pairing code's or an invite's.
//!
//! (`ndn-rs` `docs/specs/mgmt-trust.md`, Invites; `pairing.md` §2 "Open codes"; SHAPES-R4R5 §4.)
//! A code or an invite link is shown once, when it is made. The CA keeps only the token's hash, so
//! a listing cannot leak what is not stored; pairing codes are listed among the invites, marked by
//! `pairing`. The case makes a member code and a member invite at the implementation's own CA,
//! pairs one device by the code, and reads the listing.
//!
//! The guard: the listing holds the used code (marked `pairing`, `redeemed`) and the open
//! invite, and no entry, at any depth, has a `token`, `link` or `code` field.

use std::time::Duration;

use serde_json::Value;

use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Plan, World};

pub(super) const CASE: Case = Case {
    id: "c52",
    title: "No ca/invite-list entry carries a token, a pairing code's or an invite's",
    slice: 9,
    needs: &[Feature::PairRecords],
    model: &[],
    guards: "After a member code is used and a member invite made at the implementation's CA, \
             ca/invite-list lists both, the code marked pairing and redeemed, and no entry has a \
             token, link or code field.",
    budget: Duration::from_secs(60),
    plan,
    run,
};

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

/// The first field named a secret's, at any depth of `v`.
fn secret_field(v: &Value) -> Option<String> {
    match v {
        Value::Object(map) => map.iter().find_map(|(k, v)| {
            if matches!(k.as_str(), "token" | "link" | "code") {
                Some(k.clone())
            } else {
                secret_field(v)
            }
        }),
        Value::Array(items) => items.iter().find_map(secret_field),
        _ => None,
    }
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let pairing = w.pair_records()?;
        let listed = pairing
            .listed_after_pairing(&[0x04; 32])
            .await
            .map_err(|e| Failure::new(format!("the CA did not run: {e}")))?;
        let cas = listed.invites.as_array().ok_or_else(|| {
            Failure::new(format!("ca/invite-list is no list: {}", listed.invites))
        })?;
        let mut code_used = false;
        let mut invite_open = false;
        for ca in cas {
            let invites = ca
                .get("invites")
                .and_then(Value::as_array)
                .ok_or_else(|| Failure::new(format!("a CA lists no invites: {ca}")))?;
            for entry in invites {
                if let Some(field) = secret_field(entry) {
                    return Err(Failure::new(format!(
                        "an invite entry carries the secret field {field:?}: {entry}"
                    )));
                }
                let state = entry
                    .get("state")
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                if entry.get("pairing").is_some_and(|p| !p.is_null()) {
                    code_used |= state.contains("redeemed");
                } else {
                    invite_open |= state.contains("outstanding");
                }
            }
        }
        ensure!(
            code_used,
            "the used pairing code is not listed redeemed: {}",
            listed.invites
        );
        ensure!(
            invite_open,
            "the open invite is not listed outstanding: {}",
            listed.invites
        );
        Ok(())
    })
}
