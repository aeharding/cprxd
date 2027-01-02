// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RTSP/1.0 message framing (plaintext & HAP encrypted), multi-channel session
//! liveness tracking, and socket QoS helpers.

mod conn;
mod liveness;
mod socket;
#[cfg(test)]
mod tests;

pub use conn::{
    MAX_RTSP_BODY_BYTES, MAX_RTSP_HEADER_BYTES, RtspConn, RtspRequest, RtspResponse,
    encode_rtsp_request,
};
pub use liveness::{
    SessionLiveness, SessionLivenessSnapshot, SessionStopSignal, StopReason, normalize_ip,
};
pub(crate) use socket::bind_dual_stack_udp_qos;
pub use socket::{
    EventTcpInfo, TCP_KEEPCNT_PROBES, TCP_KEEPIDLE_SECS, TCP_KEEPINTVL_SECS, TCP_USER_TIMEOUT_MS,
    bind_dual_stack_tcp_qos, query_event_tcp_info, set_socket_qos, set_tcp_keepalive,
    set_tcp_quickack,
};
