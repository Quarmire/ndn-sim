//! Channels, c42 — a device's own `get` gives its own emission, with no receiver and no network.
//!
//! (channel.md 17.11, the local feed.) Alice creates her space and takes it live twice, once with
//! `Prompt` and once with `Verified`, then emits one message. Nobody asked her channel, so there
//! is no receiver, no session and no checkpoint.
//!
//! The guard: each of her own streams gives her the message once, as her own emission (the same
//! path and payload) and as nothing a sender sent; the `Verified` stream gives it without a
//! checkpoint, since this node made it in process.

use std::time::Duration;

use bytes::Bytes;

use super::channel_kit::space;
use super::kit::{n, private};
use crate::case::{Case, CaseFuture, Failure};
use crate::channel::{ChannelEvent, ChannelItems, ChannelTrust};
use crate::ensure;
use crate::feature::Feature;
use crate::world::{Dev, Plan, World};

pub(super) const CASE: Case = Case {
    id: "c42",
    title: "A device's own get gives its own emission, with no receiver",
    slice: 8,
    needs: &[Feature::Channels],
    model: &[],
    guards: "A device that takes its space live and emits into it is given its own message by \
             its own stream, once, as its own emission and not as a sender's message, with no \
             receiver asking its channel; a stream that insists on a signed checkpoint gives it \
             at once, since the device made it in process.",
    budget: Duration::from_secs(600),
    plan,
    run,
};

const ALICE: Dev = Dev(0);

/// How long a stream is given to tell the emission: it is in process, so it is at once.
const WAIT: Duration = Duration::from_secs(5);

fn plan() -> Plan {
    let mut p = Plan::new();
    p.device("alice", "laptop");
    p
}

/// What `stream` told within [`WAIT`], once something came.
async fn told(w: &World, stream: &mut dyn ChannelItems) -> Vec<ChannelEvent> {
    let mut all = Vec::new();
    let mut waited = Duration::ZERO;
    while all.is_empty() && waited < WAIT {
        w.sleep(Duration::from_millis(50)).await;
        waited += Duration::from_millis(50);
        all.extend(stream.drain());
    }
    // Anything more that is on its way comes with it.
    w.sleep(Duration::from_millis(200)).await;
    all.extend(stream.drain());
    all
}

fn run(w: &World) -> CaseFuture<'_> {
    Box::pin(async move {
        w.gesture();
        w.spaces(ALICE).create(&space(), private(&[], &[])).await?;
        let tx = w.channels(ALICE).await?;
        let mut prompt = tx.live(&space(), ChannelTrust::Prompt).await?;
        let mut verified = tx.live(&space(), ChannelTrust::Verified).await?;
        tx.emit(&space(), &n("/cursor"), Bytes::from_static(b"mine"))
            .await?;
        for (what, stream) in [("Prompt", &mut prompt), ("Verified", &mut verified)] {
            let events = told(w, &mut **stream).await;
            ensure!(
                events.len() == 1,
                "alice's {what} stream told {events:?}, not her one emission"
            );
            match &events[0] {
                ChannelEvent::Own { path, bytes } => ensure!(
                    *path == n("/cursor") && bytes[..] == *b"mine",
                    "alice's {what} stream gave {path} {bytes:?}, not her emission /cursor \"mine\""
                ),
                other => {
                    return Err(Failure::new(format!(
                        "alice's {what} stream told {other:?}, not her own emission"
                    )));
                }
            }
        }
        Ok::<(), Failure>(())
    })
}
