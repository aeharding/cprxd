// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-connection RTSP/1.0 state-driven request dispatcher.

use super::auth::{
    AuthContext, handle_auth_setup, handle_info, handle_options, handle_pair_setup,
    handle_pair_verify,
};
use super::callbacks::RtspCallbacks;
use super::command::{CommandContext, WifiIap2Channel, handle_command};
use super::control::ActiveSessionControl;
use super::listener::{PollFdResult, RtspAcceptContext, poll_fd_readable_or_wake};
use super::modes::WireModesState;
use super::phase::{RtspSessionPhase, extract_uri_path, resolve_peer_ip_scope};
use super::setup::{SetupContext, handle_setup};
use super::{RTSP_READ_TIMEOUT, RTSP_WRITE_TIMEOUT};
use crate::bplist::{self, Plist};
use crate::events::ReverseEventSender;
use crate::rtsp_wire::{
    RtspConn, RtspRequest, RtspResponse, SessionLiveness, SessionStopSignal, StopReason,
    set_socket_qos, set_tcp_keepalive, set_tcp_quickack,
};
use crate::timesync::TimeSyncBoostHandle;
use cprx_hap::pair_setup::PairSetupSession;
use cprx_hap::pair_verify::PairVerifySession;
use cprx_hap::store::PairingStore;
use cprx_iap2::control::Iap2ControlSession;
use cprx_mfi::MfiProvider;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(super) enum DispatchAction {
    Continue,
    Break(Option<&'static str>),
}

enum PollWait {
    Readable,
    Continue,
    Break(&'static str),
}

pub(super) struct RtspConnection {
    conn: RtspConn,
    peer_addr: SocketAddr,
    peer_ip: IpAddr,
    peer_scope: u32,
    store: Arc<Mutex<PairingStore>>,
    mfi: Option<Arc<dyn MfiProvider>>,
    cb: Arc<dyn RtspCallbacks>,
    session_ctl: ActiveSessionControl,
    sess_stop: Arc<SessionStopSignal>,
    daemon_stop: Arc<AtomicBool>,
    pair_setup: PairSetupSession,
    pair_verify: PairVerifySession,
    phase: RtspSessionPhase,
    session_id: Option<u64>,
    verified_controller_id: Option<String>,
    info_advertised_audio_unready: bool,
    event_tx: Option<ReverseEventSender>,
    timesync_boost: Option<TimeSyncBoostHandle>,
    device_name: Option<String>,
    modes: Arc<Mutex<WireModesState>>,
    liveness: Arc<SessionLiveness>,
    wifi_iap2: WifiIap2Channel,
}

impl RtspConnection {
    pub(super) fn new(stream: TcpStream, peer_addr: SocketAddr, ctx: &RtspAcceptContext) -> Self {
        let warn_sockopt = |opt: &str, res: io::Result<()>| {
            if let Err(e) = res {
                ctx.cb
                    .on_log_warn(&format!("RTSP_SOCKOPT_FAILED: opt={opt} err={e}"));
            }
        };
        warn_sockopt("nonblocking", stream.set_nonblocking(false));
        warn_sockopt("nodelay", stream.set_nodelay(true));
        // Generous read/write timeouts so transient 2.4 GHz congestion never splits HAP records.
        warn_sockopt(
            "read_timeout",
            stream.set_read_timeout(Some(RTSP_READ_TIMEOUT)),
        );
        warn_sockopt(
            "write_timeout",
            stream.set_write_timeout(Some(RTSP_WRITE_TIMEOUT)),
        );
        warn_sockopt("keepalive", set_tcp_keepalive(stream.as_raw_fd()));
        warn_sockopt("quickack", set_tcp_quickack(stream.as_raw_fd()));
        // Linux `accept(2)` inherits `IP_TOS`/`IPV6_TCLASS` (`0xC0`) from the listener but resets
        // `SO_PRIORITY` to `0` on child sockets (and `ip_tos2prio` maps DSCP CS6 `0xC0` to
        // `TC_PRIO_BESTEFFORT`). Always apply `AC_VO` (`0xC0`, `SO_PRIORITY=6`) on RTSP Control
        // regardless of `CPRX_EV_AC_VO` (which only controls Reverse Event TCP).
        warn_sockopt("qos_ac_vo", set_socket_qos(stream.as_raw_fd(), 0xC0));

        let (peer_ip, peer_scope) = resolve_peer_ip_scope(peer_addr, ctx.iface_index);
        let wifi_iap2_ctrl = ctx.cb.wifi_iap2_config().map(Iap2ControlSession::new);

        Self {
            conn: RtspConn::new(stream),
            peer_addr,
            peer_ip,
            peer_scope,
            store: Arc::clone(&ctx.store),
            mfi: ctx.mfi.clone(),
            cb: Arc::clone(&ctx.cb),
            session_ctl: ctx.session_ctl.clone(),
            sess_stop: Arc::new(SessionStopSignal::new()),
            daemon_stop: Arc::clone(&ctx.daemon_stop),
            pair_setup: PairSetupSession::new(),
            pair_verify: PairVerifySession::new(),
            phase: RtspSessionPhase::PreAuth,
            session_id: None,
            verified_controller_id: None,
            info_advertised_audio_unready: false,
            event_tx: None,
            timesync_boost: None,
            device_name: None,
            modes: Arc::new(Mutex::new(WireModesState::initial())),
            liveness: Arc::new(SessionLiveness::new(Instant::now())),
            wifi_iap2: WifiIap2Channel::new(wifi_iap2_ctrl),
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.conn.raw_fd()
    }

    fn auth_ctx(&mut self) -> AuthContext<'_> {
        AuthContext {
            conn: &mut self.conn,
            peer_addr: self.peer_addr,
            peer_ip: self.peer_ip,
            store: &self.store,
            mfi: self.mfi.as_deref(),
            cb: self.cb.as_ref(),
            session_ctl: &self.session_ctl,
            wifi_iap2_link: self.wifi_iap2.shared_link(),
            modes: &self.modes,
            sess_stop: &self.sess_stop,
            pair_setup: &mut self.pair_setup,
            pair_verify: &mut self.pair_verify,
            phase: &mut self.phase,
            session_id: &mut self.session_id,
            verified_controller_id: &mut self.verified_controller_id,
            info_advertised_audio_unready: &mut self.info_advertised_audio_unready,
            liveness: &self.liveness,
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> DispatchAction {
        if self.conn.write_all_rtsp(bytes).is_err() {
            DispatchAction::Break(Some("write_error"))
        } else {
            DispatchAction::Continue
        }
    }

    fn require_authorized(&mut self, cseq: &str) -> Result<[u8; 32], DispatchAction> {
        if let Some(secret) = self.phase.authorized_secret(self.conn.is_encrypted()) {
            return Ok(secret);
        }
        let resp = RtspResponse::status(470, "Connection Authorization Required", cseq);
        Err(self.write_bytes(&resp.encode()))
    }

    fn poll_until_readable(&self) -> PollWait {
        if self.conn.has_buffered_data() {
            return PollWait::Readable;
        }
        match poll_fd_readable_or_wake(self.conn.raw_fd(), self.sess_stop.wake_fd(), 250) {
            PollFdResult::Woken | PollFdResult::Interrupted => PollWait::Continue,
            PollFdResult::Timeout => {
                if let Some(reason) = self
                    .phase
                    .check_idle_timeout(&self.liveness, Instant::now())
                {
                    PollWait::Break(reason)
                } else {
                    PollWait::Continue
                }
            }
            PollFdResult::Error => PollWait::Break("poll_error"),
            PollFdResult::Ready(revents) => {
                if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0
                    && (revents & libc::POLLIN) == 0
                {
                    PollWait::Break("poll_error")
                } else {
                    PollWait::Readable
                }
            }
        }
    }

    fn handle_setup_req(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        let secret = match self.require_authorized(cseq) {
            Ok(s) => s,
            Err(action) => return action,
        };
        let req_pl = match bplist::decode(&req.body) {
            Ok(pl) => pl,
            Err(e) => {
                self.cb.on_log_warn(&format!(
                    "RTSP_SETUP_DECODE_ERR: cseq={cseq} body_len={} err={e}",
                    req.body.len()
                ));
                return self.write_bytes(&RtspResponse::status(400, "Bad Request", cseq).encode());
            }
        };
        let mut ctx = SetupContext {
            peer_ip: self.peer_ip,
            peer_scope: self.peer_scope,
            secret,
            device_name: &mut self.device_name,
            event_tx: &mut self.event_tx,
            timesync_boost: &mut self.timesync_boost,
            session_ctl: &self.session_ctl,
            sess_stop: &self.sess_stop,
            liveness: &self.liveness,
            cb: &self.cb,
        };
        match handle_setup(&req_pl, &mut ctx) {
            Ok(resp_pl) => {
                let body = bplist::encode(&resp_pl).unwrap_or_default();
                let resp = RtspResponse::ok(cseq, Some("application/x-apple-binary-plist"), body);
                self.write_bytes(&resp.encode())
            }
            Err(e) => {
                self.cb
                    .on_log_warn(&format!("RTSP_SETUP_FAILED: cseq={cseq} err={e}"));
                let _ = self.conn.write_all_rtsp(
                    &RtspResponse::status(500, "Internal Server Error", cseq).encode(),
                );
                DispatchAction::Break(Some("setup_failed"))
            }
        }
    }

    fn handle_record(&mut self, cseq: &str) -> DispatchAction {
        if let Err(action) = self.require_authorized(cseq) {
            return action;
        }
        if self.sess_stop.is_stopped() || self.cb.should_suppress_incoming_session() {
            let resp = RtspResponse::status(503, "Service Unavailable", cseq);
            let _ = self.conn.write_all_rtsp(&resp.encode());
            let reason = (!self.sess_stop.is_stopped()).then_some("reconnect_suppressed");
            return DispatchAction::Break(reason);
        }
        // Write `RECORD 200 OK` FIRST before triggering session callbacks so peer can
        // immediately proceed to `SETUP Screen` with zero delay.
        let resp = RtspResponse::ok(cseq, None, Vec::new());
        if self.conn.write_all_rtsp(&resp.encode()).is_err() {
            return DispatchAction::Break(Some("write_error"));
        }
        if self.phase.on_record_ok() {
            let tx = self.event_tx.clone().unwrap_or_default();
            let (hold_action, initial_modes) = self.session_ctl.on_session_record_live(
                &self.sess_stop,
                &self.modes,
                self.info_advertised_audio_unready,
            );
            self.cb
                .on_session_live(self.session_id.unwrap_or(0), self.device_name.clone(), tx);
            if let Some(action) = hold_action {
                self.cb.on_main_audio_hold(&format!(
                    "trigger=session_live action={}",
                    action.as_str()
                ));
            }
            self.cb.on_modes_changed(&initial_modes);
        }
        DispatchAction::Continue
    }

    fn handle_command_req(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        if let Err(action) = self.require_authorized(cseq) {
            return action;
        }
        let mut reject_reason = None;
        let mut ctx = CommandContext {
            session_id: self.session_id.unwrap_or(0),
            verified_controller_id: self.verified_controller_id.as_deref(),
            peer_ip: self.peer_ip,
            modes: &self.modes,
            session_ctl: &self.session_ctl,
            sess_stop: &self.sess_stop,
            event_tx: &self.event_tx,
            timesync_boost: self.timesync_boost.as_ref(),
            wifi_iap2: &mut self.wifi_iap2,
            mfi: self.mfi.as_deref(),
            cb: self.cb.as_ref(),
            reject_reason: &mut reject_reason,
        };
        let resp_pl = handle_command(req, &mut ctx);
        let body = bplist::encode(&resp_pl).unwrap_or_default();
        let resp = RtspResponse::ok(cseq, Some("application/x-apple-binary-plist"), body);
        let action = self.write_bytes(&resp.encode());
        if let Some(reason) = reject_reason {
            return DispatchAction::Break(Some(reason));
        }
        action
    }

    fn handle_teardown(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        if let Err(action) = self.require_authorized(cseq) {
            return action;
        }
        let mut full_teardown = true;
        if !req.body.is_empty()
            && let Ok(pl) = bplist::decode(&req.body)
            && let Some(streams) = pl.get("streams").and_then(Plist::as_array)
            && !streams.is_empty()
        {
            full_teardown = false;
            for s in streams {
                let stype = s.get("type").and_then(Plist::as_u64).unwrap_or(0) as u8;
                match stype {
                    110 => {
                        if let Some(ref boost) = self.timesync_boost {
                            boost.set_screen_active(false);
                        }
                        self.cb.on_teardown_screen();
                    }
                    100..=102 => self.cb.on_teardown_audio(stype),
                    _ => {}
                }
            }
        }
        let resp = RtspResponse::ok(cseq, None, Vec::new());
        let _ = self.conn.write_all_rtsp(&resp.encode());
        if full_teardown {
            DispatchAction::Break(Some("teardown"))
        } else {
            DispatchAction::Continue
        }
    }

    fn handle_get_parameter(&mut self, req: &RtspRequest, cseq: &str) -> DispatchAction {
        if let Err(action) = self.require_authorized(cseq) {
            return action;
        }
        let wants_vol = std::str::from_utf8(&req.body).is_ok_and(|s| {
            s.lines()
                .any(|line| line.trim().eq_ignore_ascii_case("volume"))
        });
        let resp = if wants_vol {
            RtspResponse::ok(
                cseq,
                Some("text/parameters"),
                b"volume: 0.000000\r\n".to_vec(),
            )
        } else {
            RtspResponse::ok(cseq, None, Vec::new())
        };
        self.write_bytes(&resp.encode())
    }

    fn handle_authorized_ok(&mut self, cseq: &str, flush_audio: bool) -> DispatchAction {
        if let Err(action) = self.require_authorized(cseq) {
            return action;
        }
        if flush_audio {
            self.cb.on_flush_audio();
        }
        let resp = RtspResponse::ok(cseq, None, Vec::new());
        self.write_bytes(&resp.encode())
    }

    fn handle_unsupported(
        &mut self,
        method: &str,
        uri: &str,
        req: &RtspRequest,
        cseq: &str,
    ) -> DispatchAction {
        let m_safe: String = method
            .chars()
            .take(32)
            .map(|c| if c.is_ascii_graphic() { c } else { '_' })
            .collect();
        let u_safe: String = uri
            .chars()
            .take(64)
            .map(|c| if c.is_ascii_graphic() { c } else { '_' })
            .collect();
        self.cb.on_log_warn(&format!(
            "RTSP_METHOD_UNSUPPORTED: method={m_safe} uri={u_safe} cseq={cseq} body_len={}",
            req.body.len()
        ));
        let resp = RtspResponse::status(501, "Not Implemented", cseq);
        self.write_bytes(&resp.encode())
    }

    fn dispatch_request(&mut self, req: &RtspRequest) -> DispatchAction {
        let cseq = req.cseq().to_string();
        let path = extract_uri_path(&req.uri);
        self.cb.on_log_info(&format!(
            "RTSP RX {} {} (CSeq={}, body={}B, enc={})",
            req.method,
            path,
            cseq,
            req.body.len(),
            self.conn.is_encrypted()
        ));

        match (req.method.as_str(), path) {
            ("OPTIONS", _) => handle_options(&mut self.conn, &cseq),
            ("POST", "/pair-setup") => handle_pair_setup(&mut self.auth_ctx(), req, &cseq),
            ("POST", "/pair-verify") => handle_pair_verify(&mut self.auth_ctx(), req, &cseq),
            ("POST", "/auth-setup") => handle_auth_setup(&mut self.auth_ctx(), req, &cseq),
            ("GET" | "POST", "/info") => handle_info(&mut self.auth_ctx(), req, &cseq),
            ("SETUP", _) => self.handle_setup_req(req, &cseq),
            ("RECORD", _) => self.handle_record(&cseq),
            ("FLUSH" | "FLUSHBUFFERED", _) => self.handle_authorized_ok(&cseq, true),
            ("PAUSE" | "SET_PARAMETER", _) | ("POST", "/feedback") => {
                self.handle_authorized_ok(&cseq, false)
            }
            ("POST", "/command") => self.handle_command_req(req, &cseq),
            ("TEARDOWN", _) => self.handle_teardown(req, &cseq),
            ("GET_PARAMETER", _) => self.handle_get_parameter(req, &cseq),
            ("POST", _) => self.handle_authorized_ok(&cseq, false),
            (method, uri) => self.handle_unsupported(method, uri, req, &cseq),
        }
    }

    pub(super) fn run(mut self) {
        self.cb.on_rtsp_accepted(&self.peer_addr.to_string());
        self.cb.on_log_info(&format!(
            "RTSP TCP client connected from {}",
            self.peer_addr
        ));

        let mut disconnect_reason: Option<&'static str> = None;

        while !self.sess_stop.is_stopped() && !self.daemon_stop.load(Ordering::Relaxed) {
            if !self.phase.is_installed() && self.cb.should_suppress_incoming_session() {
                self.cb.on_rtsp_suppressed(&self.peer_addr.to_string());
                disconnect_reason = Some("reconnect_suppressed");
                break;
            }
            match self.poll_until_readable() {
                PollWait::Readable => {}
                PollWait::Continue => continue,
                PollWait::Break(reason) => {
                    disconnect_reason = Some(reason);
                    break;
                }
            }

            let req = match self.conn.read_request() {
                Ok(Some(r)) => {
                    self.liveness.record_rtsp(Instant::now());
                    r
                }
                Ok(None) => break,
                Err(cprx_hap::HapError::Io(ref e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    // `poll(POLLIN)` already reported readable data; a 10 s read timeout mid-request or
                    // mid-HAP-record leaves the stream boundary desynchronized -> always disconnect.
                    disconnect_reason = Some("read_timeout");
                    break;
                }
                Err(e) => {
                    self.cb.on_log_info(&format!("RTSP read error: {e}"));
                    disconnect_reason = Some("read_error");
                    break;
                }
            };

            if let DispatchAction::Break(reason) = self.dispatch_request(&req) {
                disconnect_reason = reason;
                break;
            }
        }

        self.teardown(disconnect_reason);
    }

    fn teardown(self, disconnect_reason: Option<&'static str>) {
        let final_reason = RtspSessionPhase::resolve_disconnect_reason(
            disconnect_reason,
            self.sess_stop.reason(),
            self.daemon_stop.load(Ordering::Relaxed),
        );

        // Clean teardown of session resources (only if this connection owned the active session).
        self.sess_stop.trigger(StopReason::None);
        if let Some(boost) = self.timesync_boost {
            boost.clear();
        }
        if let Some(tx) = self.event_tx {
            tx.close();
        }
        let session_installed = self.phase.is_installed();
        if session_installed && self.session_ctl.clear_if_same(&self.sess_stop) {
            self.cb.on_teardown_screen();
            self.cb.on_teardown_audio(100);
            self.cb.on_teardown_audio(101);
            self.cb.on_teardown_audio(102);
            self.cb
                .on_session_liveness_summary(final_reason, self.liveness.snapshot(Instant::now()));
            self.cb
                .on_session_ended(self.session_id.unwrap_or(0), final_reason);
        }
        self.cb.on_rtsp_closed(session_installed);
    }
}
