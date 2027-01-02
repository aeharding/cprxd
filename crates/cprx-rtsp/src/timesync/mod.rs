// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync / NTP UDP client & responder (`docs/WIRE_SPEC.md` §12 & Vector 8).

mod cadence;
mod protocol;
#[cfg(test)]
mod tests;
mod worker;

pub use cadence::{TimeSyncBoostHandle, TimeSyncConfig};
pub use protocol::{PT_TIMESYNC_REQ, encode_timesync_response, mono_ns_to_ntp, now_mono_ns};
pub(crate) use worker::{TimeSyncPeer, spawn_keepalive_sink, spawn_timesync_with_config};
