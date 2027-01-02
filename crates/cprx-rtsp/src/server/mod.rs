// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room AirPlay CarPlay RTSP/1.0 Control Server (`docs/WIRE_SPEC.md` §§7–8).

mod auth;
mod callbacks;
mod command;
mod connection;
mod control;
mod listener;
mod modes;
mod phase;
mod setup;
#[cfg(test)]
mod tests;

use std::time::Duration;

pub use callbacks::{
    AudioStreamPorts, AudioStreamSetup, DisableBluetoothAction, RtspCallbacks, ScreenStreamSetup,
};
pub use control::{
    ActiveSessionControl, AudioOutputReadyTransition, AudioReadyWireAction, HostChangeModesOutcome,
    HostChangeModesStatus,
};
pub use listener::spawn_rtsp_server;
pub use modes::WireModesState;

pub(crate) const RTSP_LIVE_IDLE_LIMIT: Duration = Duration::from_secs(30);
pub(crate) const RTSP_HANDSHAKE_IDLE_LIMIT: Duration = Duration::from_secs(20);
pub(crate) const RTSP_PREAUTH_IDLE_LIMIT: Duration = Duration::from_secs(30);
pub(crate) const RTSP_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const RTSP_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
