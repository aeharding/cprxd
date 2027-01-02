// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed `RtspSessionPhase` lifecycle state machine, timeout policy, and address/URI helpers.

use super::{RTSP_HANDSHAKE_IDLE_LIMIT, RTSP_LIVE_IDLE_LIMIT, RTSP_PREAUTH_IDLE_LIMIT};
use crate::rtsp_wire::{SessionLiveness, StopReason};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

/// Compile-time-checked RTSP control session lifecycle phase.
///
/// Replaces scattered `shared_secret` / `session_installed` / `session_live` booleans so:
/// - `SETUP`, `RECORD`, `FLUSH`, `PAUSE`, `TEARDOWN`, `/command`, `/feedback`, and parameter
///   methods cannot execute without a verified HAP `shared_secret`,
/// - `session_live` cannot be entered without an installed verified session, and
/// - idle timeout classification (`preauth_idle_timeout`, `handshake_idle_timeout`,
///   `keepalive_timeout`) is exhaustive by phase.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RtspSessionPhase {
    /// Unauthenticated TCP connection prior to HAP Pair-Verify M4 (`30 s` pre-auth cap).
    PreAuth,
    /// HAP Pair-Verify M4 succeeded, control socket encrypted, and `ActiveSessionControl`
    /// installed; awaiting initial `SETUP` + `RECORD` (`20 s` handshake idle cap).
    Verified { shared_secret: [u8; 32] },
    /// `RECORD` succeeded and CarPlay session is live (`30 s` multi-channel liveness cap).
    Live { shared_secret: [u8; 32] },
}

impl fmt::Debug for RtspSessionPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreAuth => f.write_str("RtspSessionPhase::PreAuth"),
            Self::Verified { .. } => f
                .debug_struct("RtspSessionPhase::Verified")
                .field("shared_secret", &"<redacted>")
                .finish(),
            Self::Live { .. } => f
                .debug_struct("RtspSessionPhase::Live")
                .field("shared_secret", &"<redacted>")
                .finish(),
        }
    }
}

impl RtspSessionPhase {
    /// Returns `true` once HAP Pair-Verify has installed this connection into `ActiveSessionControl`.
    pub const fn is_installed(&self) -> bool {
        !matches!(self, Self::PreAuth)
    }

    /// Returns `true` once `RECORD` has promoted this session to live media/HID streaming.
    #[cfg(test)]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. })
    }

    /// Returns the negotiated HAP shared secret if verified or live.
    pub const fn shared_secret(&self) -> Option<[u8; 32]> {
        match *self {
            Self::PreAuth => None,
            Self::Verified { shared_secret } | Self::Live { shared_secret } => Some(shared_secret),
        }
    }

    /// Returns the HAP shared secret iff the connection is both verified/live AND stream-encrypted.
    pub const fn authorized_secret(&self, is_encrypted: bool) -> Option<[u8; 32]> {
        if !is_encrypted {
            return None;
        }
        self.shared_secret()
    }

    /// Advances `PreAuth -> Verified` (or updates the key in-place without downgrading `Live`).
    pub fn on_pair_verified(&mut self, shared_secret: [u8; 32]) {
        *self = match *self {
            Self::PreAuth | Self::Verified { .. } => Self::Verified { shared_secret },
            Self::Live { .. } => Self::Live { shared_secret },
        };
    }

    /// Advances `Verified -> Live`, returning `true` only on the first transition so
    /// `on_session_live` and initial `on_modes_changed` fire exactly once.
    pub fn on_record_ok(&mut self) -> bool {
        match *self {
            Self::Verified { shared_secret } => {
                *self = Self::Live { shared_secret };
                true
            }
            Self::PreAuth | Self::Live { .. } => false,
        }
    }

    /// Evaluates the phase-specific idle timeout against multi-channel session liveness.
    pub fn check_idle_timeout(
        &self,
        liveness: &SessionLiveness,
        now: Instant,
    ) -> Option<&'static str> {
        match self {
            Self::PreAuth => (liveness.rtsp_idle(now) >= RTSP_PREAUTH_IDLE_LIMIT)
                .then_some("preauth_idle_timeout"),
            Self::Verified { .. } => (liveness.rtsp_idle(now) >= RTSP_HANDSHAKE_IDLE_LIMIT)
                .then_some("handshake_idle_timeout"),
            Self::Live { .. } => (liveness.idle_since_any(now) >= RTSP_LIVE_IDLE_LIMIT)
                .then_some("keepalive_timeout"),
        }
    }

    /// Resolves the canonical final disconnect reason reported at session teardown.
    pub fn resolve_disconnect_reason(
        disconnect_reason: Option<&'static str>,
        stop_reason: StopReason,
        daemon_stopping: bool,
    ) -> &'static str {
        if let Some(reason) = disconnect_reason {
            if stop_reason != StopReason::None && matches!(reason, "read_error" | "write_error") {
                stop_reason.as_str()
            } else {
                reason
            }
        } else if stop_reason != StopReason::None {
            stop_reason.as_str()
        } else if daemon_stopping {
            StopReason::DaemonShutdown.as_str()
        } else {
            "eof"
        }
    }
}

pub(super) fn extract_uri_path(uri: &str) -> &str {
    if uri == "*" {
        return "*";
    }
    if let Some(rest) = uri.strip_prefix("rtsp://") {
        if let Some(pos) = rest.find('/') {
            return &rest[pos..];
        }
        return "/";
    }
    uri
}

pub(super) fn resolve_peer_ip_scope(peer_addr: SocketAddr, iface_index: u32) -> (IpAddr, u32) {
    match peer_addr {
        SocketAddr::V4(v4) => (IpAddr::V4(*v4.ip()), 0u32),
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                (IpAddr::V4(v4), 0u32)
            } else {
                let is_ll = (v6.ip().segments()[0] & 0xffc0) == 0xfe80;
                let scope = if !is_ll {
                    0
                } else if v6.scope_id() != 0 {
                    v6.scope_id()
                } else {
                    iface_index
                };
                (IpAddr::V6(*v6.ip()), scope)
            }
        }
    }
}
