// SPDX-License-Identifier: GPL-3.0-or-later
//! Head-unit-agnostic `v=1` Control & Metadata NDJSON IPC server (`docs/IPC_V1.md` §3).
//!
//! `cprxd` binds Unix `SOCK_STREAM` at `/run/cprxd/control.sock` (`0660`, symlink-safe unlink,
//! parent run directory `0750`) and serves up to 4 concurrent clients (e.g. primary head-unit UI
//! + one-shot diagnostic/management CLI tools).

mod schema;
mod server;
mod wire;

#[cfg(test)]
mod tests;

#[cfg(any(feature = "sim", test))]
pub use schema::{BorrowReason, TimeObservationSource};
pub use schema::{
    CallDirection, CallStatus, CarPlayCallState, CarPlayHidAction, CarPlayManeuverType,
    CarPlayRouteGuidance, CarPlayRouteState, DistanceUnits, Entity, HidInputMode,
    MainAudioModeSnapshot, ModeChangeRequest, ModeStateSnapshot, ModeTransferType,
    NmeaSentenceMask, OemIconDescriptor, ResourceConstraint, ResourceTransfer, ScreenModeSnapshot,
    SpeechMode, SpeechState,
};
#[cfg(test)]
pub use schema::{GnssFix, GnssFixQuality, KinematicsSentenceMask, PositionSentenceMask};
pub use server::{
    ControlServer, GpsDgramServer, clear_carplay_incoming, ensure_run_dir, touch_carplay_incoming,
};
#[cfg(test)]
pub use wire::{
    CONTINUITY_API_VERSION, ContinuityEnvelope, ContinuityMessage, MAX_IPC_LINE_BYTES, hello_event,
};
pub use wire::{ContinuityCommand, ContinuityEvent};
