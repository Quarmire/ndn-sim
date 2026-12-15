//! Objects, ob3b — a `pol` keyword over a data kind is refused.
//!
//! A copy of Alice's key signs two versions the case encodes by hand, each with a matching
//! digest component: one named with keyword `obj` and `O_KIND` 16 (a data kind), and one the
//! same but named with keyword `pol`. Bob admits the first, so the hand encoding is a version
//! `ndn-object` takes, and refuses the second `BadKind` (fix the request), storing nothing at
//! its Name.
//!
//! The guard: a version's keyword and its kind agree; a policy name over a data kind is never
//! admitted.
//!
//! Devices: alice's phone, bob's phone.

use std::time::Duration;

use ndn_packet::encode::DataBuilder;

use super::ob_kit::{object, object_name, policy, version_name};
use crate::case::{Case, CaseFuture, Failure};
use crate::ensure;
use crate::feature::Feature;
use crate::objects::Took;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "ob3b",
    title: "A pol keyword over a data kind is refused",
    slice: 9,
    needs: &[Feature::Objects],
    model: &[],
    guards: "A validly signed version named with keyword pol whose O_KIND is a data kind is \
             refused BadKind and not stored, while the same version named obj is admitted.",
    budget: Duration::from_secs(300),
    plan,
    run,
};

const ALICE: Dev = Dev(0);
const BOB: Dev = Dev(1);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.objects_only();
    p.device("alice", "phone");
    p.device("bob", "phone");
    p
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        let alice = w.objects(ALICE).await?;
        let bob = w.objects(BOB).await?;
        let pol = policy(&*alice).await?;
        bob.admit(
            alice
                .local(&pol)?
                .ok_or_else(|| Failure::new("Alice does not hold her policy"))?,
        )?;

        let content = object(16, Some(&pol), 7, 1, b"a data value");
        let root = [0x5a; 16];
        let mut made = Vec::new();
        for keyword in ["obj", "pol"] {
            let name = version_name(&object_name(&alice.writer(), keyword, root, &[]), &content);
            let wire = alice
                .copied_key_signs(DataBuilder::new(name.clone(), &content))
                .await?;
            made.push((name, wire));
        }
        let [(obj, obj_wire), (pol_named, pol_wire)] = &made[..] else {
            unreachable!("two keywords");
        };

        let took = bob.admit(obj_wire.clone())?;
        ensure!(
            took == Took::New(obj.clone()),
            "Bob did not admit the obj version encoded by hand: {took:?}"
        );
        let refused = bob
            .admit(pol_wire.clone())
            .err()
            .ok_or_else(|| Failure::new("Bob admitted a pol keyword over a data kind"))?;
        ensure!(
            refused.next_is("FixRequest") && refused.kind_is("BadKind"),
            "Bob refused it otherwise: {refused} ({:?}, {:?})",
            refused.next,
            refused.kind
        );
        ensure!(
            bob.copies(pol_named)?.is_empty() && bob.local(pol_named)?.is_none(),
            "Bob stored the refused version"
        );
        Ok(())
    })
}
