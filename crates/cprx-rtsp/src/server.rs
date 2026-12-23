// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room AirPlay CarPlay RTSP/1.0 Control Server (`docs/WIRE_SPEC.md` §§7–8).

use crate::bplist::{self, Plist};
use crate::events::{
    EventPriority, EventTelemetryCallback, ReverseEventSender, spawn_reverse_event_channel,
};
use crate::info::{AccessoryInfoConfig, build_info_plist, encode_airplay_txt_record};
use crate::rtsp_wire::{
    RtspConn, RtspRequest, RtspResponse, SessionLiveness, SessionLivenessSnapshot,
    SessionStopSignal, StopReason, bind_dual_stack_tcp_qos, normalize_ip, set_socket_qos,
    set_tcp_keepalive, set_tcp_quickack,
};
use crate::timesync::{
    TimeSyncBoostHandle, TimeSyncConfig, spawn_keepalive_sink, spawn_timesync_with_config,
};
use cprx_hap::auth_setup::handle_auth_setup;
use cprx_hap::hkdf::derive_control_keys;
use cprx_hap::pair_setup::PairSetupSession;
use cprx_hap::pair_verify::PairVerifySession;
use cprx_hap::store::PairingStore;
use cprx_hap::stream::HapStreamCipher;
use cprx_hap::tlv8;
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::control::{Iap2ControlSession, Iap2Event, Iap2SessionConfig};
use cprx_iap2::link::{Iap2Link, LinkStreamParser};
use cprx_mfi::MfiProvider;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const RTSP_LIVE_IDLE_LIMIT: Duration = Duration::from_secs(30);
pub const RTSP_HANDSHAKE_IDLE_LIMIT: Duration = Duration::from_secs(20);
pub const RTSP_PREAUTH_IDLE_LIMIT: Duration = Duration::from_secs(30);
pub const RTSP_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const RTSP_WRITE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct ScreenStreamSetup {
    pub stream_connection_id: u64,
    pub latency_ms: Option<u64>,
    pub raw_keys: Vec<String>,
    pub shared_secret: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct AudioStreamSetup {
    pub stream_type: u8, // 100, 101, 102
    pub stream_connection_id: u64,
    pub audio_format: u64,
    pub audio_type: String,
    pub audio_latency_ms: u64,
    pub input: bool,
    pub spf: u32,
    pub ct: Option<u64>,
    pub audio_buffer_size: Option<u64>,
    pub raw_keys: Vec<String>,
    pub peer_ip: IpAddr,
    pub peer_scope_id: u32,
    pub peer_data_port: Option<u16>,
    pub peer_control_port: Option<u16>,
    pub shared_secret: [u8; 32],
}

/// Local UDP ports returned by [`RtspCallbacks::on_setup_audio`] and encoded into the RTSP
/// `SETUP` stream response dictionary (`dataPort`, plus `controlPort` when bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioStreamPorts {
    pub data_port: u16,
    pub control_port: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireModesState {
    pub screen_entity: u8,
    pub screen_permanent: u8,
    pub main_audio_entity: u8,
    pub main_audio_permanent: u8,
    pub speech_entity: u8,
    pub speech_mode: i8,
    pub phone_call_entity: u8,
    pub turn_by_turn_entity: u8,
}

impl WireModesState {
    pub fn initial() -> Self {
        Self {
            screen_entity: 1,
            screen_permanent: 1,
            main_audio_entity: 2,
            main_audio_permanent: 2,
            speech_entity: 0,
            speech_mode: -1,
            phone_call_entity: 0,
            turn_by_turn_entity: 0,
        }
    }

    pub fn update_from_plist(&mut self, params: &Plist) {
        if let Some(resources) = params.get("resources").and_then(Plist::as_array) {
            for r in resources {
                let rid = r.get("resourceID").and_then(Plist::as_u64).unwrap_or(0);
                let tt = r
                    .get("transferType")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let ent = r.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                let perm = r
                    .get("permanentEntity")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let apply_res = |e: &mut u8, p: &mut u8| {
                    if let Some(t) = tt {
                        // Inbound changeModes is from Controller (entity = 1)
                        match t {
                            1 => {
                                *e = 1;
                                *p = 1;
                            }
                            2 => {
                                *e = 2;
                                *p = 2;
                            }
                            3 => {
                                *e = 1;
                            }
                            4 => {
                                *e = *p;
                            }
                            _ => {}
                        }
                    }
                    if let Some(v) = ent {
                        *e = v;
                    }
                    if let Some(v) = perm {
                        *p = v;
                    }
                };
                match rid {
                    1 => apply_res(&mut self.screen_entity, &mut self.screen_permanent),
                    2 => apply_res(&mut self.main_audio_entity, &mut self.main_audio_permanent),
                    _ => {}
                }
            }
        }
        if let Some(states) = params.get("appStates").and_then(Plist::as_array) {
            for s in states {
                let sid = s.get("appStateID").and_then(Plist::as_u64).unwrap_or(0);
                let ent = s.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                match sid {
                    1 => {
                        if let Some(e) = ent {
                            self.speech_entity = e;
                        }
                        if let Some(sm) = s.get("speechMode").and_then(Plist::as_i64) {
                            self.speech_mode = sm as i8;
                        }
                    }
                    2 => {
                        if let Some(e) = ent {
                            self.phone_call_entity = e;
                        }
                    }
                    3 => {
                        if let Some(e) = ent {
                            self.turn_by_turn_entity = e;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn to_plist(&self) -> Plist {
        Plist::dict(vec![
            (
                "resources",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.screen_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.screen_permanent)),
                        ),
                    ]),
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.main_audio_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.main_audio_permanent)),
                        ),
                    ]),
                ]),
            ),
            (
                "appStates",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.speech_entity))),
                        ("speechMode", Plist::Int(i64::from(self.speech_mode))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.phone_call_entity))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(3)),
                        ("entity", Plist::UInt(u64::from(self.turn_by_turn_entity))),
                    ]),
                ]),
            ),
        ])
    }
}

/// Callbacks wired by `cprxd` to connect RTSP session events to Media, HID, BlueZ, and Continuity IPC.
pub trait RtspCallbacks: Send + Sync + 'static {
    fn info_config(&self) -> AccessoryInfoConfig;
    fn info_bplist_bytes(&self) -> Arc<[u8]> {
        let info = build_info_plist(&self.info_config());
        bplist::encode(&info).unwrap_or_default().into()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig>;
    fn ev_ac_vo(&self) -> bool;
    /// When `true` (`CPRX_EV_STOP_WAIT=1`), caps Reverse Event `POST /command` to strict
    /// 1-in-flight stop-and-wait; when `false` (default), pipelines up to 6 in-flight commands
    /// in strict FIFO wire order so rapid Commander rotary spins stream without RTT stalls.
    fn ev_stop_wait(&self) -> bool {
        false
    }
    /// Adaptive RTCP TimeSync cadence configuration for wireless radio keep-awake.
    fn timesync_config(&self) -> TimeSyncConfig {
        TimeSyncConfig::default()
    }
    fn oem_return_take_screen(&self) -> bool;
    /// Optional pollable wakeup notifier signaled immediately whenever an outbound HID command
    /// receives `200 OK` on the Reverse Event TCP channel.
    fn hid_ack_wake(&self) -> Option<Arc<WakeNotifier>> {
        None
    }

    /// Returns `true` when incoming CarPlay RTSP/AirPlay connections MUST be refused
    /// (e.g. while `SetPairingMode { active: true }` or a post-`DisconnectSession` hold is active).
    fn should_suppress_incoming_session(&self) -> bool {
        false
    }
    /// Returns `true` when incoming RTSP connections from a specific normalized peer IP MUST be
    /// refused (e.g. a disconnected/forgotten phone still lingering on Wi-Fi while connecting
    /// another phone).
    fn should_suppress_incoming_peer(&self, _peer_ip: IpAddr) -> bool {
        false
    }
    /// Returns `true` when `POST /pair-setup` (creating a new HAP pairing) is authorized (e.g.
    /// during an active Bluetooth iAP2 handoff window). Defaults to `true` for standalone
    /// harnesses; `cprxd` enforces BT-backed authorization so forgotten phones on Wi-Fi can never
    /// silently re-pair.
    fn allow_pair_setup(&self) -> bool {
        true
    }
    fn on_pair_setup_denied(&self, _peer: &str) {}
    /// Returns `true` when a HAP Pair-Verify authenticated `controller_id` from `peer_ip` is
    /// allowed to take over CarPlay (rejects suppressed phones or non-target phones during a
    /// targeted `ConnectSession`).
    fn should_allow_verified_controller(&self, _controller_id: &str, _peer_ip: IpAddr) -> bool {
        true
    }
    fn on_verified_session_peer(&self, _controller_id: &str, _peer_ip: IpAddr) {}
    fn on_rtsp_suppressed(&self, _peer: &str) {}

    fn on_rtsp_accepted(&self, _peer: &str) {}
    fn on_rtsp_closed(&self, _session_installed: bool) {}
    fn on_pair_verify_ok(&self, _controller_id: &str) {}
    fn on_pair_verify_failed(&self, reason: &str);
    fn on_auth_setup_ok(&self) {}
    fn on_info_sent(&self, _bytes: usize) {}
    fn on_rtsp_setup_start(&self, device_name: Option<&str>);
    fn on_session_live(&self, device_name: Option<String>, event_tx: ReverseEventSender);
    fn on_session_liveness_summary(&self, _reason: &str, _snap: SessionLivenessSnapshot) {}
    fn on_session_ended(&self, reason: &str);

    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16>;
    fn on_teardown_screen(&self);

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts>;
    fn on_teardown_audio(&self, stream_type: u8);
    fn on_flush_audio(&self);
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64);
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64);

    fn on_modes_changed(&self, modes: &WireModesState);
    fn on_oem_return_icon(&self, modes: &WireModesState);
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8);
    fn on_disable_bluetooth(&self, device_id: &str);
    fn on_wifi_iap2_event(&self, event: Iap2Event);
    fn on_log_info(&self, msg: &str);
    /// Always-on warning/failure diagnostic callback (visible even when `CPRX_VERBOSE=0`).
    fn on_log_warn(&self, msg: &str) {
        self.on_log_info(msg);
    }
    /// Always-on Reverse Event TCP channel telemetry (`HID_EVENT_CADENCE`, `HID_SLOW_ACK`).
    fn on_event_telemetry(&self, _tag: &str, _detail: &str) {}
}

/// Active session handle for external commands (Continuity `DisconnectSession`, `SendLocation`, etc.).
#[derive(Clone, Default)]
pub struct ActiveSessionControl {
    inner: Arc<Mutex<Option<ActiveSessionInner>>>,
}

struct ActiveSessionInner {
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    event_tx: Option<ReverseEventSender>,
    timesync_boost: Option<TimeSyncBoostHandle>,
    wifi_iap2_link: Arc<Mutex<Option<Iap2Link>>>,
}

impl ActiveSessionControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.as_ref().is_some_and(|a| !a.stop.is_stopped()))
            .unwrap_or(false)
    }

    pub fn disconnect_active(&self) {
        self.disconnect_with_reason(StopReason::IpcDisconnect);
    }

    pub fn disconnect_for_shutdown(&self) {
        self.disconnect_with_reason(StopReason::DaemonShutdown);
    }

    fn disconnect_with_reason(&self, reason: StopReason) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = *guard
        {
            // Keep `inner` populated until the session thread wins `clear_if_same(&sess_stop)`
            // so `handle_rtsp_connection` executes full screen/audio/session teardown cleanly.
            active.stop.trigger(reason);
            if let Some(tx) = active.event_tx.take() {
                tx.close();
            }
            if let Some(boost) = active.timesync_boost.take() {
                boost.clear();
            }
        }
    }

    /// Records Screen TCP video/keepalive activity on the currently active session's liveness tracker.
    pub fn record_screen_activity(&self) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = *guard
        {
            active.liveness.record_screen(Instant::now());
        }
    }

    /// Returns a snapshot of the currently active session's multi-channel liveness counters.
    pub fn liveness_snapshot(&self) -> Option<SessionLivenessSnapshot> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|a| a.liveness.snapshot(Instant::now())))
    }

    /// Drains the current session's TimeSync RTT window as `(avg_us, max_us)` for `SCREEN_CADENCE`.
    pub fn take_timesync_rtt_window(&self) -> Option<(u32, u32)> {
        self.inner.lock().ok().and_then(|g| {
            g.as_ref()
                .and_then(|a| a.liveness.take_timesync_rtt_window())
        })
    }

    pub fn event_sender(&self) -> Option<ReverseEventSender> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|a| a.event_tx.clone()))
    }

    /// Starts in-session Wi-Fi iAP2 by initializing the link state and sending `IAP2_DETECT`.
    pub fn start_wifi_iap2(&self) {
        let Ok(guard) = self.inner.lock() else {
            return;
        };
        let Some(ref active) = *guard else {
            return;
        };
        let Some(ref tx) = active.event_tx else {
            return;
        };
        if let Ok(mut link_g) = active.wifi_iap2_link.lock()
            && link_g.is_none()
        {
            let mut link = Iap2Link::new(0x01);
            let det = link.start_detect();
            if tx.send_iap2_message(&det) {
                *link_g = Some(link);
            }
        }
    }

    /// Sends an iAP2 Control Session payload (e.g. `LocationInformation 0xFFFB`) over Wi-Fi `iAPSendMessage`.
    ///
    /// Checks both Reverse Event queue headroom (`can_queue_iap2()`) AND `Iap2Link` unacked window
    /// headroom (`unacked_count() < max_outstanding`) strictly BEFORE advancing `link.tx_seq`,
    /// guaranteeing zero link-sequence gaps under backpressure.
    pub fn send_wifi_iap2_csm(&self, csm_bytes: &[u8]) -> Result<(), &'static str> {
        let (tx, wifi_iap2_link) = {
            let Ok(guard) = self.inner.lock() else {
                return Err("session_lock_poisoned");
            };
            let Some(ref active) = *guard else {
                return Err("no_active_session");
            };
            if active.stop.is_stopped() {
                return Err("session_stopping");
            }
            let Some(ref tx) = active.event_tx else {
                return Err("no_event_tx");
            };
            (tx.clone(), Arc::clone(&active.wifi_iap2_link))
        };
        if !tx.can_queue_iap2() {
            return Err("event_iap2_queue_full_or_closed");
        }
        let framed = {
            let Ok(mut link_g) = wifi_iap2_link.lock() else {
                return Err("iap2_link_lock_poisoned");
            };
            let Some(ref mut link) = *link_g else {
                return Err("iap2_not_started");
            };
            if link.phase() != cprx_iap2::link::LinkPhase::Open {
                return Err("iap2_not_open");
            }
            if !link.can_send_more() {
                return Err("iap2_window_full");
            }
            link.send_control_payload(csm_bytes)
        };
        if tx.send_iap2_message(&framed) {
            Ok(())
        } else {
            Err("event_queue_closed")
        }
    }

    /// Installs a newly verified session. Returns `true` if a prior active session was replaced.
    fn install(
        &self,
        stop: Arc<SessionStopSignal>,
        liveness: Arc<SessionLiveness>,
        wifi_iap2_link: Arc<Mutex<Option<Iap2Link>>>,
    ) -> bool {
        if let Ok(mut guard) = self.inner.lock() {
            let replaced = if let Some(prev) = guard.take() {
                prev.stop.trigger(StopReason::SessionReplaced);
                if let Some(tx) = prev.event_tx {
                    tx.close();
                }
                if let Some(boost) = prev.timesync_boost {
                    boost.clear();
                }
                true
            } else {
                false
            };
            *guard = Some(ActiveSessionInner {
                stop,
                liveness,
                event_tx: None,
                timesync_boost: None,
                wifi_iap2_link,
            });
            return replaced;
        }
        false
    }

    fn set_event_tx(&self, tx: ReverseEventSender) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = *guard
        {
            active.event_tx = Some(tx);
        }
    }

    fn set_timesync_boost(&self, boost: TimeSyncBoostHandle) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = *guard
        {
            active.timesync_boost = Some(boost);
        }
    }

    /// Triggers a bounded TimeSync radio keep-awake boost on the active session.
    pub fn boost_timesync(&self, dur: Duration) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = *guard
            && let Some(ref boost) = active.timesync_boost
        {
            boost.boost_for(dur);
        }
    }

    /// Updates the duplex speech keep-awake flag on the active session's TimeSync loop.
    pub fn set_timesync_speech_active(&self, active_speech: bool) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = *guard
            && let Some(ref boost) = active.timesync_boost
        {
            boost.set_speech_active(active_speech);
        }
    }

    fn clear_if_same(&self, stop: &Arc<SessionStopSignal>) -> bool {
        if let Ok(mut guard) = self.inner.lock()
            && guard.as_ref().is_some_and(|a| Arc::ptr_eq(&a.stop, stop))
        {
            if let Some(prev) = guard.take()
                && let Some(boost) = prev.timesync_boost
            {
                boost.clear();
            }
            return true;
        }
        false
    }
}

/// Spawns the AirPlay CarPlay RTSP/1.0 TCP server on `[::]:port` (dual-stack IPv6+IPv4).
pub fn spawn_rtsp_server(
    port: u16,
    iface_index: u32,
    store: Arc<Mutex<PairingStore>>,
    mfi: Option<Arc<dyn MfiProvider>>,
    cb: Arc<dyn RtspCallbacks>,
    session_ctl: ActiveSessionControl,
    daemon_stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let listener = bind_dual_stack_tcp_qos(port, Some(0xC0))?;
    listener.set_nonblocking(true)?;

    thread::Builder::new()
        .name("cprx-rtsp-accept".into())
        .spawn(move || {
            while !daemon_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        let norm_ip = normalize_ip(peer_addr.ip());
                        if cb.should_suppress_incoming_session()
                            || cb.should_suppress_incoming_peer(norm_ip)
                        {
                            cb.on_rtsp_suppressed(&peer_addr.to_string());
                            drop(stream);
                            continue;
                        }
                        // Defer `session_ctl.install(...)` until AFTER HAP Pair-Verify M4 succeeds
                        // so an unauthenticated TCP connection cannot hijack or kill an active session.
                        let sess_stop = Arc::new(SessionStopSignal::new());
                        let wifi_link = Arc::new(Mutex::new(None));

                        let store_c = Arc::clone(&store);
                        let mfi_c = mfi.clone();
                        let cb_c = Arc::clone(&cb);
                        let ctl_c = session_ctl.clone();
                        let dstop_c = Arc::clone(&daemon_stop);

                        if let Err(e) =
                            thread::Builder::new()
                                .name("cprx-rtsp-sess".into())
                                .spawn(move || {
                                    handle_rtsp_connection(
                                        stream,
                                        peer_addr,
                                        iface_index,
                                        store_c,
                                        mfi_c,
                                        cb_c,
                                        ctl_c,
                                        wifi_link,
                                        sess_stop,
                                        dstop_c,
                                    );
                                })
                        {
                            cb.on_log_info(&format!("spawn cprx-rtsp-sess failed: {e}"));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let mut pfd = libc::pollfd {
                            fd: listener.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let _ = unsafe { libc::poll(&mut pfd, 1, 250) };
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        })?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_rtsp_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    iface_index: u32,
    store: Arc<Mutex<PairingStore>>,
    mfi: Option<Arc<dyn MfiProvider>>,
    cb: Arc<dyn RtspCallbacks>,
    session_ctl: ActiveSessionControl,
    wifi_iap2_link: Arc<Mutex<Option<Iap2Link>>>,
    sess_stop: Arc<SessionStopSignal>,
    daemon_stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    // Generous read/write timeouts so transient 2.4 GHz congestion never splits HAP records
    let _ = stream.set_read_timeout(Some(RTSP_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RTSP_WRITE_TIMEOUT));
    set_tcp_keepalive(stream.as_raw_fd());
    set_tcp_quickack(stream.as_raw_fd());
    if cb.ev_ac_vo() {
        set_socket_qos(stream.as_raw_fd(), 0xC0); // WMM AC_VO (DSCP CS6) for fast RTSP startup
    }

    let (peer_ip, peer_scope) = match peer_addr {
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
    };

    cb.on_rtsp_accepted(&peer_addr.to_string());
    cb.on_log_info(&format!("RTSP TCP client connected from {peer_addr}"));

    let mut conn = RtspConn::new(stream);
    let mut pair_setup = PairSetupSession::new();
    let mut pair_verify = PairVerifySession::new();
    let mut shared_secret: Option<[u8; 32]> = None;
    let mut session_installed = false;
    let mut event_tx: Option<ReverseEventSender> = None;
    let mut timesync_boost: Option<TimeSyncBoostHandle> = None;
    let mut device_name: Option<String> = None;
    let mut modes = WireModesState::initial();
    let mut session_live = false;
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let mut wifi_iap2_parser = LinkStreamParser::default();
    let mut wifi_iap2_ctrl: Option<Iap2ControlSession> =
        cb.wifi_iap2_config().map(Iap2ControlSession::new);

    let mut disconnect_reason: Option<&'static str> = None;

    while !sess_stop.is_stopped() && !daemon_stop.load(Ordering::Relaxed) {
        if !session_installed && cb.should_suppress_incoming_session() {
            cb.on_rtsp_suppressed(&peer_addr.to_string());
            disconnect_reason = Some("reconnect_suppressed");
            break;
        }
        if !conn.has_buffered_data() {
            let mut pfd = libc::pollfd {
                fd: conn.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
            if prc == 0 {
                let now = Instant::now();
                // Multi-channel liveness watchdog once session is live (30 s across RTSP,
                // keepAlivePort UDP, TimeSync, Screen TCP, and Event ACKs), 20 s post-Pair-Verify
                // handshake cap, and 30 s pre-auth cap (gives humans time to tap "Allow CarPlay").
                let timed_out = if session_live {
                    liveness.idle_since_any(now) >= RTSP_LIVE_IDLE_LIMIT
                } else if session_installed {
                    liveness.rtsp_idle(now) >= RTSP_HANDSHAKE_IDLE_LIMIT
                } else {
                    liveness.rtsp_idle(now) >= RTSP_PREAUTH_IDLE_LIMIT
                };
                if timed_out {
                    disconnect_reason = Some(if session_live {
                        "keepalive_timeout"
                    } else if session_installed {
                        "handshake_idle_timeout"
                    } else {
                        "preauth_idle_timeout"
                    });
                    break;
                }
                continue;
            }
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                disconnect_reason = Some("poll_error");
                break;
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                disconnect_reason = Some("poll_error");
                break;
            }
        }

        let req = match conn.read_request() {
            Ok(Some(r)) => {
                liveness.record_rtsp(Instant::now());
                r
            }
            Ok(None) => {
                break;
            }
            Err(cprx_hap::HapError::Io(ref e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                // `poll(POLLIN)` already reported readable data; a 10 s read timeout mid-request or
                // mid-HAP-record leaves the stream boundary desynchronized -> ALWAYS disconnect!
                disconnect_reason = Some("read_timeout");
                break;
            }
            Err(e) => {
                cb.on_log_info(&format!("RTSP read error: {e}"));
                disconnect_reason = Some("read_error");
                break;
            }
        };

        let cseq = req.cseq().to_string();
        let path = extract_uri_path(&req.uri);
        cb.on_log_info(&format!(
            "RTSP RX {} {} (CSeq={}, body={}B, enc={})",
            req.method,
            path,
            cseq,
            req.body.len(),
            conn.is_encrypted()
        ));

        match (req.method.as_str(), path) {
            ("OPTIONS", _) => {
                let mut resp = RtspResponse::ok(&cseq, None, Vec::new());
                resp.headers.push((
                    "Public".into(),
                    "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT, GET_PARAMETER, SET_PARAMETER".into(),
                ));
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("POST", "/pair-setup") => {
                if cb.should_suppress_incoming_session()
                    || cb.should_suppress_incoming_peer(peer_ip)
                {
                    cb.on_rtsp_suppressed(&peer_addr.to_string());
                    let resp = RtspResponse::status(503, "Service Unavailable", &cseq);
                    let _ = conn.write_all_rtsp(&resp.encode());
                    disconnect_reason = Some("reconnect_suppressed");
                    break;
                }
                if !cb.allow_pair_setup() {
                    cb.on_pair_setup_denied(&peer_addr.to_string());
                    let resp = RtspResponse::status(503, "Service Unavailable", &cseq);
                    let _ = conn.write_all_rtsp(&resp.encode());
                    disconnect_reason = Some("pair_setup_unauthorized");
                    break;
                }
                let mut st = store.lock().unwrap_or_else(|p| p.into_inner());
                st.sync_from_disk();
                let body = match pair_setup.handle(&req.body, &mut st) {
                    Ok((resp_tlv, completed)) => {
                        if completed {
                            cb.on_log_info("HAP Pair-Setup M6 completed & persisted");
                        }
                        resp_tlv
                    }
                    Err(e) => {
                        cb.on_log_info(&format!("Pair-Setup error: {e}"));
                        tlv8::encode_error(2, tlv8::ERR_UNKNOWN)
                    }
                };
                let resp = RtspResponse::ok(&cseq, Some("application/octet-stream"), body);
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("POST", "/pair-verify") => {
                if cb.should_suppress_incoming_session()
                    || cb.should_suppress_incoming_peer(peer_ip)
                {
                    cb.on_rtsp_suppressed(&peer_addr.to_string());
                    let resp = RtspResponse::status(503, "Service Unavailable", &cseq);
                    let _ = conn.write_all_rtsp(&resp.encode());
                    disconnect_reason = Some("reconnect_suppressed");
                    break;
                }
                let mut st = store.lock().unwrap_or_else(|p| p.into_inner());
                st.sync_from_disk();
                let (body, verified) = match pair_verify.handle(&req.body, &st) {
                    Ok((resp_tlv, res)) => {
                        if res.is_none()
                            && let Ok(items) = tlv8::decode(&resp_tlv)
                            && tlv8::find(&items, tlv8::TAG_ERROR).is_some()
                        {
                            cb.on_pair_verify_failed("controller auth rejected");
                        }
                        (resp_tlv, res)
                    }
                    Err(e) => {
                        cb.on_pair_verify_failed(&format!("{e}"));
                        (tlv8::encode_error(4, tlv8::ERR_AUTHENTICATION), None)
                    }
                };
                drop(st);

                // Re-check suppression & per-controller access right before sending M4 +
                // installing session (closes TOCTOU and blocks multi-phone Wi-Fi hijack!).
                if let Some(ref res) = verified
                    && (cb.should_suppress_incoming_session()
                        || cb.should_suppress_incoming_peer(peer_ip)
                        || !cb.should_allow_verified_controller(&res.controller_id, peer_ip))
                {
                    cb.on_rtsp_suppressed(&peer_addr.to_string());
                    let resp = RtspResponse::status(503, "Service Unavailable", &cseq);
                    let _ = conn.write_all_rtsp(&resp.encode());
                    disconnect_reason = Some("reconnect_suppressed");
                    break;
                }

                // M4 MUST be sent in plaintext, THEN immediately upgrade socket to HAP Control keys!
                let resp = RtspResponse::ok(&cseq, Some("application/octet-stream"), body);
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
                if let Some(res) = verified {
                    cb.on_verified_session_peer(&res.controller_id, peer_ip);
                    cb.on_pair_verify_ok(&res.controller_id);
                    cb.on_log_info(&format!(
                        "HAP Pair-Verify succeeded for controller {}",
                        res.controller_id
                    ));
                    shared_secret = Some(res.shared_secret);
                    conn.upgrade_hap(HapStreamCipher::new(derive_control_keys(
                        &res.shared_secret,
                    )));
                    let replaced = session_ctl.install(
                        Arc::clone(&sess_stop),
                        Arc::clone(&liveness),
                        Arc::clone(&wifi_iap2_link),
                    );
                    if replaced {
                        cb.on_teardown_screen();
                        cb.on_teardown_audio(100);
                        cb.on_teardown_audio(101);
                        cb.on_teardown_audio(102);
                    }
                    session_installed = true;
                }
            }
            ("POST", "/auth-setup") => {
                let mut auth_ok = false;
                let resp = if let Some(ref m) = mfi {
                    match handle_auth_setup(&req.body, m.as_ref()) {
                        Ok(out) => {
                            auth_ok = true;
                            RtspResponse::ok(&cseq, Some("application/octet-stream"), out)
                        }
                        Err(e) => {
                            cb.on_log_info(&format!("auth-setup error: {e}"));
                            RtspResponse::status(470, "Connection Authorization Required", &cseq)
                        }
                    }
                } else {
                    RtspResponse::status(503, "Service Unavailable", &cseq)
                };
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
                if auth_ok {
                    cb.on_auth_setup_ok();
                }
            }
            ("GET" | "POST", "/info") => {
                let wants_txt_airplay = !req.body.is_empty()
                    && bplist::decode(&req.body).ok().is_some_and(|pl| {
                        pl.get("qualifier")
                            .and_then(Plist::as_array)
                            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("txtAirPlay")))
                    });
                let (body_len, resp_bytes) = if wants_txt_airplay {
                    let txt = encode_airplay_txt_record(&cb.info_config());
                    let body = bplist::encode(&Plist::dict(vec![("txtAirPlay", Plist::Data(txt))]))
                        .unwrap_or_default();
                    let len = body.len();
                    let bytes = RtspResponse::encode_ok_slice(
                        &cseq,
                        Some("application/x-apple-binary-plist"),
                        &body,
                    );
                    (len, bytes)
                } else {
                    let body = cb.info_bplist_bytes();
                    let len = body.len();
                    let bytes = RtspResponse::encode_ok_slice(
                        &cseq,
                        Some("application/x-apple-binary-plist"),
                        &body,
                    );
                    (len, bytes)
                };
                if conn.write_all_rtsp(&resp_bytes).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
                cb.on_info_sent(body_len);
            }
            ("SETUP", _) => {
                let Some(secret) = shared_secret.filter(|_| conn.is_encrypted()) else {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                };
                let req_pl = match bplist::decode(&req.body) {
                    Ok(pl) => pl,
                    Err(e) => {
                        cb.on_log_warn(&format!(
                            "RTSP_SETUP_DECODE_ERR: cseq={cseq} body_len={} err={e}",
                            req.body.len()
                        ));
                        if conn
                            .write_all_rtsp(
                                &RtspResponse::status(400, "Bad Request", &cseq).encode(),
                            )
                            .is_err()
                        {
                            disconnect_reason = Some("write_error");
                            break;
                        }
                        continue;
                    }
                };
                let resp_pl = handle_setup(
                    &req_pl,
                    peer_ip,
                    peer_scope,
                    secret,
                    &mut device_name,
                    &mut event_tx,
                    &mut timesync_boost,
                    &session_ctl,
                    &sess_stop,
                    &liveness,
                    &cb,
                );
                let body = bplist::encode(&resp_pl).unwrap_or_default();
                let resp = RtspResponse::ok(&cseq, Some("application/x-apple-binary-plist"), body);
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("RECORD", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                if sess_stop.is_stopped() || cb.should_suppress_incoming_session() {
                    let resp = RtspResponse::status(503, "Service Unavailable", &cseq);
                    let _ = conn.write_all_rtsp(&resp.encode());
                    if !sess_stop.is_stopped() {
                        disconnect_reason = Some("reconnect_suppressed");
                    }
                    break;
                }
                // Write `RECORD 200 OK` FIRST before triggering session callbacks so iOS can
                // immediately proceed to `SETUP Screen` with zero delay!
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
                if !session_live {
                    session_live = true;
                    let tx = event_tx.clone().unwrap_or_default();
                    cb.on_session_live(device_name.clone(), tx);
                    cb.on_modes_changed(&modes);
                }
            }
            ("FLUSH" | "FLUSHBUFFERED", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                cb.on_flush_audio();
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("PAUSE", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("POST", "/feedback") => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("POST", "/command") => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                let resp_pl = handle_command(
                    &req,
                    &mut modes,
                    &event_tx,
                    timesync_boost.as_ref(),
                    &wifi_iap2_link,
                    &mut wifi_iap2_parser,
                    &mut wifi_iap2_ctrl,
                    mfi.as_deref(),
                    cb.as_ref(),
                );
                let body = bplist::encode(&resp_pl).unwrap_or_default();
                let resp = RtspResponse::ok(&cseq, Some("application/x-apple-binary-plist"), body);
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("TEARDOWN", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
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
                            110 => cb.on_teardown_screen(),
                            100..=102 => cb.on_teardown_audio(stype),
                            _ => {}
                        }
                    }
                }
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                let _ = conn.write_all_rtsp(&resp.encode());
                if full_teardown {
                    disconnect_reason = Some("teardown");
                    break;
                }
            }
            ("GET_PARAMETER", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                let wants_vol = std::str::from_utf8(&req.body).is_ok_and(|s| {
                    s.lines()
                        .any(|line| line.trim().eq_ignore_ascii_case("volume"))
                });
                let resp = if wants_vol {
                    RtspResponse::ok(
                        &cseq,
                        Some("text/parameters"),
                        b"volume: 0.000000\r\n".to_vec(),
                    )
                } else {
                    RtspResponse::ok(&cseq, None, Vec::new())
                };
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            ("SET_PARAMETER" | "POST", _) => {
                if !conn.is_encrypted() || shared_secret.is_none() {
                    let resp =
                        RtspResponse::status(470, "Connection Authorization Required", &cseq);
                    if conn.write_all_rtsp(&resp.encode()).is_err() {
                        disconnect_reason = Some("write_error");
                        break;
                    }
                    continue;
                }
                let resp = RtspResponse::ok(&cseq, None, Vec::new());
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
            (method, uri) => {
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
                cb.on_log_warn(&format!(
                    "RTSP_METHOD_UNSUPPORTED: method={m_safe} uri={u_safe} cseq={cseq} body_len={}",
                    req.body.len()
                ));
                let resp = RtspResponse::status(501, "Not Implemented", &cseq);
                if conn.write_all_rtsp(&resp.encode()).is_err() {
                    disconnect_reason = Some("write_error");
                    break;
                }
            }
        }
    }

    let stop_reason = sess_stop.reason();
    let final_reason = if let Some(reason) = disconnect_reason {
        if stop_reason != StopReason::None && matches!(reason, "read_error" | "write_error") {
            stop_reason.as_str()
        } else {
            reason
        }
    } else if stop_reason != StopReason::None {
        stop_reason.as_str()
    } else if daemon_stop.load(Ordering::Relaxed) {
        StopReason::DaemonShutdown.as_str()
    } else {
        "eof"
    };

    // Clean teardown of session resources (ONLY if this connection owned the active session!)
    sess_stop.trigger(StopReason::None);
    if let Some(boost) = timesync_boost {
        boost.clear();
    }
    if let Some(tx) = event_tx {
        tx.close();
    }
    if session_installed && session_ctl.clear_if_same(&sess_stop) {
        cb.on_teardown_screen();
        cb.on_teardown_audio(100);
        cb.on_teardown_audio(101);
        cb.on_teardown_audio(102);
        cb.on_session_liveness_summary(final_reason, liveness.snapshot(Instant::now()));
        cb.on_session_ended(final_reason);
    }
    cb.on_rtsp_closed(session_installed);
}

fn extract_sanitized_plist_keys(pl: &Plist) -> Vec<String> {
    let mut keys: Vec<String> = match pl {
        Plist::Dict(entries) => entries
            .iter()
            .take(32)
            .map(|(k, _)| {
                k.chars()
                    .take(48)
                    .map(|c| {
                        if c.is_ascii_graphic() && c != ',' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect()
            })
            .collect(),
        _ => Vec::new(),
    };
    keys.sort();
    keys
}

#[allow(clippy::too_many_arguments)]
fn handle_setup(
    req_pl: &Plist,
    peer_ip: IpAddr,
    peer_scope: u32,
    secret: [u8; 32],
    device_name: &mut Option<String>,
    event_tx: &mut Option<ReverseEventSender>,
    timesync_boost: &mut Option<TimeSyncBoostHandle>,
    session_ctl: &ActiveSessionControl,
    sess_stop: &Arc<SessionStopSignal>,
    liveness: &Arc<SessionLiveness>,
    cb: &Arc<dyn RtspCallbacks>,
) -> Plist {
    let ts_cfg = cb.timesync_config().sanitized();
    // Case 1: Stream SETUP (contains "streams" array)
    if let Some(streams) = req_pl.get("streams").and_then(Plist::as_array) {
        let mut resp_streams = Vec::with_capacity(streams.len());

        for s in streams {
            let stype = s.get("type").and_then(Plist::as_u64).unwrap_or(0) as u8;
            let conn_id_val = s
                .get("streamConnectionID")
                .cloned()
                .unwrap_or(Plist::UInt(0));
            let conn_id_u64 = conn_id_val
                .as_u64()
                .or_else(|| conn_id_val.as_i64().map(|v| v as u64))
                .unwrap_or(0);

            match stype {
                110 => {
                    if let Some(ref boost) = *timesync_boost {
                        boost.boost_for(ts_cfg.boost_duration());
                    }
                    let raw_keys = extract_sanitized_plist_keys(s);
                    let all_keys = raw_keys.join(",");
                    let screen_setup = ScreenStreamSetup {
                        stream_connection_id: conn_id_u64,
                        latency_ms: s.get("latencyMs").and_then(Plist::as_u64),
                        raw_keys,
                        shared_secret: secret,
                    };
                    match cb.on_setup_screen(screen_setup) {
                        Ok(data_port) => {
                            resp_streams.push(Plist::dict(vec![
                                ("type", Plist::UInt(110)),
                                ("dataPort", Plist::UInt(u64::from(data_port))),
                                ("streamConnectionID", conn_id_val),
                            ]));
                        }
                        Err(e) => cb.on_log_warn(&format!(
                            "SETUP_SCREEN_FAILED: stream_type=110 all_keys={all_keys} err={e}"
                        )),
                    }
                }
                100..=102 => {
                    let raw_keys = extract_sanitized_plist_keys(s);
                    let all_keys = raw_keys.join(",");
                    let audio_format = s.get("audioFormat").and_then(Plist::as_u64).unwrap_or(0);
                    let audio_type = s
                        .get("audioType")
                        .and_then(Plist::as_str)
                        .unwrap_or("default")
                        .to_string();
                    let ct = s.get("ct").and_then(Plist::as_u64);
                    let input = s.get("input").and_then(Plist::as_bool).unwrap_or(false);
                    if stype == 100
                        && (input || audio_type == "speechRecognition" || audio_type == "telephony")
                        && let Some(ref boost) = *timesync_boost
                    {
                        boost.boost_for(ts_cfg.boost_duration());
                    }
                    let setup = AudioStreamSetup {
                        stream_type: stype,
                        stream_connection_id: conn_id_u64,
                        audio_format,
                        audio_type: audio_type.clone(),
                        audio_latency_ms: s
                            .get("audioLatencyMs")
                            .or_else(|| s.get("latencyMs"))
                            .and_then(Plist::as_u64)
                            .unwrap_or(50),
                        input,
                        spf: s.get("spf").and_then(Plist::as_u64).unwrap_or(0) as u32,
                        ct,
                        audio_buffer_size: s.get("audioBufferSize").and_then(Plist::as_u64),
                        raw_keys,
                        peer_ip,
                        peer_scope_id: peer_scope,
                        peer_data_port: s.get("dataPort").and_then(Plist::as_u64).map(|p| p as u16),
                        peer_control_port: s
                            .get("controlPort")
                            .and_then(Plist::as_u64)
                            .map(|p| p as u16),
                        shared_secret: secret,
                    };
                    match cb.on_setup_audio(setup) {
                        Ok(ports) => {
                            let mut entry = vec![
                                ("type", Plist::UInt(u64::from(stype))),
                                ("dataPort", Plist::UInt(u64::from(ports.data_port))),
                            ];
                            if let Some(ctrl_port) = ports.control_port {
                                entry.push(("controlPort", Plist::UInt(u64::from(ctrl_port))));
                            }
                            entry.push(("streamConnectionID", conn_id_val));
                            resp_streams.push(Plist::dict(entry));
                        }
                        Err(e) => cb.on_log_warn(&format!(
                            "SETUP_AUDIO_FAILED: stream_type={stype} audio_type={audio_type:?} format=0x{audio_format:x} ct={ct:?} all_keys={all_keys} err={e}"
                        )),
                    }
                }
                other => {
                    let all_keys = extract_sanitized_plist_keys(s).join(",");
                    let audio_format = s.get("audioFormat").and_then(Plist::as_u64).unwrap_or(0);
                    let ct = s.get("ct").and_then(Plist::as_u64);
                    cb.on_log_warn(&format!(
                        "SETUP_STREAM_UNKNOWN: stream_type={other} format=0x{audio_format:x} ct={ct:?} all_keys={all_keys}"
                    ));
                }
            }
        }
        return Plist::dict(vec![("streams", Plist::Array(resp_streams))]);
    }

    // Case 2: Initial Session SETUP
    if let Some(name) = req_pl.get("name").and_then(Plist::as_str) {
        *device_name = Some(name.to_string());
    }
    cb.on_rtsp_setup_start(device_name.as_deref());

    let peer_timing_port = req_pl
        .get("timingPort")
        .and_then(Plist::as_u64)
        .unwrap_or(0) as u16;

    let cb_ev = Arc::clone(cb);
    let on_event_log: EventTelemetryCallback =
        Arc::new(move |tag, detail| cb_ev.on_event_telemetry(tag, detail));
    let event_port = match spawn_reverse_event_channel(
        secret,
        cb.ev_ac_vo(),
        cb.ev_stop_wait(),
        Arc::clone(sess_stop),
        Arc::clone(liveness),
        cb.hid_ack_wake(),
        Some(on_event_log),
    ) {
        Ok((p, tx)) => {
            session_ctl.set_event_tx(tx.clone());
            *event_tx = Some(tx);
            p
        }
        Err(_) => 0,
    };

    let cb_ts = Arc::clone(cb);
    let boost = TimeSyncBoostHandle::new();
    let timing_port = spawn_timesync_with_config(
        peer_ip,
        peer_scope,
        peer_timing_port,
        Arc::clone(sess_stop),
        Arc::clone(liveness),
        ts_cfg,
        boost.clone(),
        move |msg| cb_ts.on_log_info(msg),
    )
    .unwrap_or(0);
    if timing_port > 0 {
        cb.on_event_telemetry("TIMESYNC_CADENCE", &ts_cfg.format_summary());
        session_ctl.set_timesync_boost(boost.clone());
        *timesync_boost = Some(boost);
    }

    let keep_alive_port =
        spawn_keepalive_sink(peer_ip, Arc::clone(sess_stop), Arc::clone(liveness)).unwrap_or(0);

    let mut resp = vec![
        ("eventPort", Plist::UInt(u64::from(event_port))),
        ("timingPort", Plist::UInt(u64::from(timing_port))),
    ];
    if keep_alive_port > 0 {
        resp.push(("keepAlivePort", Plist::UInt(u64::from(keep_alive_port))));
    }
    if let Some(req_feats) = req_pl.get("features").and_then(Plist::as_array) {
        let supported: Vec<Plist> = req_feats
            .iter()
            .filter_map(|f| f.as_str())
            .filter(|s| matches!(*s, "vocoderInfo" | "enhancedRequestCarUI"))
            .map(|s| Plist::String(s.to_string()))
            .collect();
        if !supported.is_empty() {
            resp.push(("enabledFeatures", Plist::Array(supported)));
        }
    }
    Plist::dict(resp)
}

fn apply_modes_update(
    modes: &mut WireModesState,
    params: Option<&Plist>,
    timesync_boost: Option<&TimeSyncBoostHandle>,
    cb: &dyn RtspCallbacks,
) {
    if let Some(p) = params {
        let prev_speech = modes.speech_entity != 0;
        modes.update_from_plist(p);
        let cur_speech = modes.speech_entity != 0;
        if let Some(boost) = timesync_boost {
            boost.set_speech_active(cur_speech);
            if !prev_speech && cur_speech {
                boost.boost_for(cb.timesync_config().sanitized().boost_duration());
            }
        }
        cb.on_modes_changed(modes);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_command(
    req: &RtspRequest,
    modes: &mut WireModesState,
    event_tx: &Option<ReverseEventSender>,
    timesync_boost: Option<&TimeSyncBoostHandle>,
    wifi_iap2_link: &Arc<Mutex<Option<Iap2Link>>>,
    wifi_iap2_parser: &mut LinkStreamParser,
    wifi_iap2_ctrl: &mut Option<Iap2ControlSession>,
    mfi: Option<&dyn MfiProvider>,
    cb: &dyn RtspCallbacks,
) -> Plist {
    let Ok(pl) = bplist::decode(&req.body) else {
        return Plist::dict(vec![("status", Plist::Int(0))]);
    };
    let cmd_type = pl.get("type").and_then(Plist::as_str).unwrap_or("");
    let params = pl.get("params");

    match cmd_type {
        "modesChanged" => {
            apply_modes_update(modes, params, timesync_boost, cb);
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "changeModes" => {
            apply_modes_update(modes, params, timesync_boost, cb);
            Plist::dict(vec![
                ("status", Plist::Int(0)),
                ("params", modes.to_plist()),
            ])
        }
        "requestUI" => {
            // iPhone -> Accessory: user tapped the OEM Return Icon inside CarPlay!
            if cb.oem_return_take_screen()
                && let Some(tx) = event_tx
            {
                let take_screen = Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(1)),
                        ("transferType", Plist::UInt(1)), // Take
                        ("transferPriority", Plist::UInt(500)), // UserInitiated
                        ("takeConstraint", Plist::UInt(100)), // Anytime
                        ("borrowConstraint", Plist::UInt(100)),
                    ])]),
                )]);
                if !tx.send_command("changeModes", take_screen, EventPriority::Control) {
                    cb.on_log_warn("OEM_RETURN_TAKE_SCREEN_DROP: reverse event channel closed");
                }
            }
            cb.on_oem_return_icon(modes);
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "hidSetInputMode" => {
            if let Some(p) = params {
                let uuid = p.get("uuid").and_then(Plist::as_str).unwrap_or("");
                let mode = p.get("hidInputMode").and_then(Plist::as_u64).unwrap_or(0) as u8;
                cb.on_hid_set_input_mode(uuid, mode);
            }
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "duckAudio" => {
            // AirPlay `duckAudio` sends `volume` in dB attenuation (-144..0 dB, default -14 dB).
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(-14.0);
            let dur = params
                .and_then(|p| {
                    p.get("durationMs").and_then(Plist::as_f64).or_else(|| {
                        p.get("durationSecs")
                            .and_then(Plist::as_f64)
                            .map(|s| s * 1000.0)
                    })
                })
                .unwrap_or(500.0);
            cb.on_duck_audio(vol_db, dur);
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "unduckAudio" => {
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(0.0);
            let dur = params
                .and_then(|p| {
                    p.get("durationMs").and_then(Plist::as_f64).or_else(|| {
                        p.get("durationSecs")
                            .and_then(Plist::as_f64)
                            .map(|s| s * 1000.0)
                    })
                })
                .unwrap_or(500.0);
            cb.on_unduck_audio(vol_db, dur);
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "flushAudio" => {
            cb.on_flush_audio();
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "disableBluetooth" => {
            let dev_id = params
                .and_then(|p| p.get("deviceID"))
                .and_then(Plist::as_str)
                .unwrap_or("");
            cb.on_disable_bluetooth(dev_id);
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        "iAPSendMessage" => {
            if let (Some(data), Some(tx), Some(ctrl), Some(mfi_prov)) = (
                params.and_then(|p| p.get("data")).and_then(Plist::as_data),
                event_tx.as_ref(),
                wifi_iap2_ctrl.as_mut(),
                mfi,
            ) {
                let mut link_guard = wifi_iap2_link.lock().unwrap_or_else(|p| p.into_inner());
                let link = link_guard.get_or_insert_with(|| Iap2Link::new(0x01));

                // Never echo IAP2_DETECT back in a loop; LinkStreamParser + link.on_item(Detect)
                // transitions cleanly from Detecting -> SynSent (sending Link SYN once).
                wifi_iap2_parser.push(data);
                while let Some(item) = wifi_iap2_parser.next_item() {
                    let (link_tx, csm_opt) = link.on_item(item);
                    for raw in link_tx {
                        if !tx.send_iap2_message(&raw) {
                            cb.on_log_warn(
                                "WIFI_IAP2_TX_DROP: reverse event channel closed (link)",
                            );
                        }
                    }
                    if let Some(csm_bytes) = csm_opt {
                        match ctrl.handle_message(&csm_bytes, mfi_prov) {
                            Ok((replies, events)) => {
                                for r in replies {
                                    let framed = link.send_control_payload(&r);
                                    if !tx.send_iap2_message(&framed) {
                                        cb.on_log_warn(
                                            "WIFI_IAP2_TX_DROP: reverse event channel closed (csm)",
                                        );
                                    }
                                }
                                for ev in events {
                                    cb.on_wifi_iap2_event(ev);
                                }
                            }
                            Err(e) => {
                                cb.on_log_warn(&format!("WIFI_IAP2_CSM_ERR: {e}"));
                            }
                        }
                    }
                }
            }
            Plist::dict(vec![("status", Plist::Int(0))])
        }
        _ => Plist::dict(vec![("status", Plist::Int(0))]),
    }
}

fn extract_uri_path(uri: &str) -> &str {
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

/// Converts a high-level mode transfer request into an AirPlay `/command changeModes` plist.
/// Constraint values are exact AirPlay wire constants (`100` Anytime, `500` UserInitiated, `1000` Never).
pub fn build_change_modes_plist(
    screen_transfer: Option<(u8, u16, u16)>,
    audio_transfer: Option<(u8, u16, u16)>,
    turn_by_turn: Option<u8>,
    phone_call: Option<u8>,
    speech: Option<(u8, i8)>,
) -> Plist {
    let mut resources = Vec::new();
    if let Some((tt, tc, bc)) = screen_transfer {
        resources.push(Plist::dict(vec![
            ("resourceID", Plist::UInt(1)),
            ("transferType", Plist::UInt(u64::from(tt))),
            ("transferPriority", Plist::UInt(500)),
            ("takeConstraint", Plist::UInt(u64::from(tc))),
            ("borrowConstraint", Plist::UInt(u64::from(bc))),
        ]));
    }
    if let Some((tt, tc, bc)) = audio_transfer {
        resources.push(Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(u64::from(tt))),
            ("transferPriority", Plist::UInt(500)),
            ("takeConstraint", Plist::UInt(u64::from(tc))),
            ("borrowConstraint", Plist::UInt(u64::from(bc))),
        ]));
    }
    let mut app_states = Vec::new();
    if let Some((ent, sm)) = speech {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(1)),
            ("entity", Plist::UInt(u64::from(ent))),
            ("speechMode", Plist::Int(i64::from(sm))),
        ]));
    }
    if let Some(ent) = phone_call {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(2)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    if let Some(ent) = turn_by_turn {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(3)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    let mut entries = Vec::new();
    if !resources.is_empty() {
        entries.push(("resources", Plist::Array(resources)));
    }
    if !app_states.is_empty() {
        entries.push(("appStates", Plist::Array(app_states)));
    }
    Plist::dict(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_change_modes_updates_screen_and_audio_ownership() {
        let mut m = WireModesState::initial();
        assert_eq!(m.main_audio_entity, 2); // Accessory initially

        // Controller requests Take MainAudio (transferType=1)
        let req = Plist::dict(vec![(
            "resources",
            Plist::Array(vec![Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(1)),
            ])]),
        )]);
        m.update_from_plist(&req);
        assert_eq!(m.main_audio_entity, 1);
        assert_eq!(m.main_audio_permanent, 1);

        // Controller requests Untake MainAudio (transferType=2)
        let untake = Plist::dict(vec![(
            "resources",
            Plist::Array(vec![Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(2)),
            ])]),
        )]);
        m.update_from_plist(&untake);
        assert_eq!(m.main_audio_entity, 2);
        assert_eq!(m.main_audio_permanent, 2);

        // Controller borrows MainAudio (transferType=3), then unborrows (transferType=4)
        let borrow = Plist::dict(vec![(
            "resources",
            Plist::Array(vec![Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(3)),
            ])]),
        )]);
        m.update_from_plist(&borrow);
        assert_eq!(m.main_audio_entity, 1);
        assert_eq!(m.main_audio_permanent, 2);

        let unborrow = Plist::dict(vec![(
            "resources",
            Plist::Array(vec![Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(4)),
            ])]),
        )]);
        m.update_from_plist(&unborrow);
        assert_eq!(m.main_audio_entity, 2);
        assert_eq!(m.main_audio_permanent, 2);
    }

    #[test]
    fn handle_setup_screen_and_audio_extract_diagnostic_keys_and_buffer_metadata() {
        use std::net::Ipv4Addr;

        struct CaptureCb {
            captured_screen: Mutex<Option<ScreenStreamSetup>>,
            captured_audio: Mutex<Option<AudioStreamSetup>>,
        }
        impl RtspCallbacks for CaptureCb {
            fn info_config(&self) -> AccessoryInfoConfig {
                unreachable!()
            }
            fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
                None
            }
            fn ev_ac_vo(&self) -> bool {
                true
            }
            fn oem_return_take_screen(&self) -> bool {
                false
            }
            fn on_pair_verify_failed(&self, _reason: &str) {}
            fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}
            fn on_session_live(&self, _device_name: Option<String>, _tx: ReverseEventSender) {}
            fn on_session_ended(&self, _reason: &str) {}
            fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
                *self.captured_screen.lock().unwrap() = Some(setup);
                Ok(50000)
            }
            fn on_teardown_screen(&self) {}
            fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
                let want_ctrl = setup.stream_type == 102 || setup.peer_control_port.is_some();
                *self.captured_audio.lock().unwrap() = Some(setup);
                Ok(AudioStreamPorts {
                    data_port: 50102,
                    control_port: want_ctrl.then_some(50103),
                })
            }
            fn on_teardown_audio(&self, _stream_type: u8) {}
            fn on_flush_audio(&self) {}
            fn on_duck_audio(&self, _v: f64, _d: f64) {}
            fn on_unduck_audio(&self, _v: f64, _d: f64) {}
            fn on_modes_changed(&self, _m: &WireModesState) {}
            fn on_oem_return_icon(&self, _m: &WireModesState) {}
            fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
            fn on_disable_bluetooth(&self, _id: &str) {}
            fn on_wifi_iap2_event(&self, _ev: Iap2Event) {}
            fn on_log_info(&self, _msg: &str) {}
        }

        let cap = Arc::new(CaptureCb {
            captured_screen: Mutex::new(None),
            captured_audio: Mutex::new(None),
        });
        let cb: Arc<dyn RtspCallbacks> = cap.clone();
        let req = Plist::dict(vec![(
            "streams",
            Plist::Array(vec![
                Plist::dict(vec![
                    ("type", Plist::UInt(110)),
                    ("streamConnectionID", Plist::UInt(99)),
                    ("latencyMs", Plist::UInt(90)),
                    ("timestampRawNs", Plist::Bool(true)),
                ]),
                Plist::dict(vec![
                    ("type", Plist::UInt(102)),
                    ("streamConnectionID", Plist::UInt(77)),
                    ("audioFormat", Plist::UInt(0x40_0000)),
                    ("audioType", Plist::String("media".into())),
                    ("spf", Plist::UInt(1024)),
                    ("ct", Plist::UInt(4)),
                    ("audioBufferSize", Plist::UInt(131_072)),
                    ("latencyMs", Plist::UInt(80)),
                    ("dataPort", Plist::UInt(6000)),
                    ("controlPort", Plist::UInt(6001)),
                ]),
            ]),
        )]);
        let mut dev_name = None;
        let mut event_tx = None;
        let mut ts_boost = Some(TimeSyncBoostHandle::new());
        let ctl = ActiveSessionControl::new();
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));

        let resp = handle_setup(
            &req,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            [0x11; 32],
            &mut dev_name,
            &mut event_tx,
            &mut ts_boost,
            &ctl,
            &stop,
            &liveness,
            &cb,
        );
        assert!(
            ts_boost.as_ref().unwrap().is_boosted(Instant::now()),
            "SETUP type=110 must boost TimeSync keep-awake cadence"
        );
        let resp_streams = resp.get("streams").and_then(Plist::as_array).unwrap();
        assert_eq!(resp_streams.len(), 2);
        assert_eq!(
            resp_streams[1].get("dataPort").and_then(Plist::as_u64),
            Some(50102)
        );
        assert_eq!(
            resp_streams[1].get("controlPort").and_then(Plist::as_u64),
            Some(50103),
            "MainHighAudio stream_type=102 SETUP response must include controlPort"
        );
        let got_scr = cap
            .captured_screen
            .lock()
            .unwrap()
            .clone()
            .expect("captured screen setup");
        assert_eq!(got_scr.stream_connection_id, 99);
        assert_eq!(got_scr.latency_ms, Some(90));
        assert_eq!(
            got_scr.raw_keys,
            vec!["latencyMs", "streamConnectionID", "timestampRawNs", "type"]
        );

        let got = cap
            .captured_audio
            .lock()
            .unwrap()
            .clone()
            .expect("captured audio setup");
        assert_eq!(got.stream_type, 102);
        assert_eq!(got.ct, Some(4));
        assert_eq!(got.audio_buffer_size, Some(131_072));
        assert_eq!(got.audio_latency_ms, 80);
        assert_eq!(got.peer_data_port, Some(6000));
        assert_eq!(got.peer_control_port, Some(6001));
        assert_eq!(
            got.raw_keys,
            vec![
                "audioBufferSize",
                "audioFormat",
                "audioType",
                "controlPort",
                "ct",
                "dataPort",
                "latencyMs",
                "spf",
                "streamConnectionID",
                "type",
            ]
        );
    }

    #[test]
    fn send_wifi_iap2_csm_enforces_unacked_window_without_tx_seq_gaps() {
        use cprx_iap2::control::Iap2ControlSession;
        use cprx_iap2::link::{CTRL_ACK, CTRL_SYN, LinkPacket, LinkSyncPayload, ParsedLinkItem};

        let mut link = Iap2Link::new(0x10);
        let _ = link.start_detect();
        let _ = link.on_item(ParsedLinkItem::Detect);
        // Negotiate max_outstanding = 2 via peer SYN|ACK
        let peer_lsp = LinkSyncPayload {
            max_outstanding: 2,
            ..LinkSyncPayload::default()
        };
        let peer_syn_ack = LinkPacket {
            control: CTRL_SYN | CTRL_ACK,
            seq: 0x40,
            ack: 0x10,
            session_id: 0,
            payload: peer_lsp.encode(),
        };
        let _ = link.on_item(ParsedLinkItem::Packet(peer_syn_ack));
        assert_eq!(link.max_outstanding(), 2);
        assert!(link.can_send_more());

        let link_arc = Arc::new(Mutex::new(Some(link)));
        let ctl = ActiveSessionControl::new();
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let tx = ReverseEventSender::new();
        ctl.install(stop, liveness, Arc::clone(&link_arc));
        ctl.set_event_tx(tx);

        let csm =
            Iap2ControlSession::encode_location_information(&["$GPHDT,180.5,T*39\r\n".to_string()]);
        // Window = 2 -> first 2 packets succeed (seq 0x11, 0x12)
        assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
        assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
        assert_eq!(
            link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
            2
        );

        // 3rd packet MUST fail closed with iap2_window_full WITHOUT advancing tx_seq!
        assert_eq!(ctl.send_wifi_iap2_csm(&csm), Err("iap2_window_full"));
        assert_eq!(
            link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
            2
        );

        // Peer cumulative ACK for 0x12 drains window -> next packet succeeds cleanly!
        let ack_pkt = LinkPacket {
            control: CTRL_ACK,
            seq: 0x40,
            ack: 0x12,
            session_id: 0,
            payload: Vec::new(),
        };
        let _ = link_arc
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .on_item(ParsedLinkItem::Packet(ack_pkt));
        assert_eq!(
            link_arc.lock().unwrap().as_ref().unwrap().unacked_count(),
            0
        );
        assert_eq!(ctl.send_wifi_iap2_csm(&csm), Ok(()));
    }

    #[test]
    fn handle_setup_logs_audio_failure_and_unknown_stream_type_via_warn_callback() {
        use std::net::Ipv4Addr;

        struct WarnCaptureCb {
            infos: Mutex<Vec<String>>,
            warns: Mutex<Vec<String>>,
        }
        impl RtspCallbacks for WarnCaptureCb {
            fn info_config(&self) -> AccessoryInfoConfig {
                unreachable!()
            }
            fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
                None
            }
            fn ev_ac_vo(&self) -> bool {
                true
            }
            fn oem_return_take_screen(&self) -> bool {
                false
            }
            fn on_pair_verify_failed(&self, _reason: &str) {}
            fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}
            fn on_session_live(&self, _device_name: Option<String>, _tx: ReverseEventSender) {}
            fn on_session_ended(&self, _reason: &str) {}
            fn on_setup_screen(&self, _setup: ScreenStreamSetup) -> io::Result<u16> {
                Err(io::Error::other("vpu busy"))
            }
            fn on_teardown_screen(&self) {}
            fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported audioFormat bitmask 0x{:x}", setup.audio_format),
                ))
            }
            fn on_teardown_audio(&self, _stream_type: u8) {}
            fn on_flush_audio(&self) {}
            fn on_duck_audio(&self, _v: f64, _d: f64) {}
            fn on_unduck_audio(&self, _v: f64, _d: f64) {}
            fn on_modes_changed(&self, _m: &WireModesState) {}
            fn on_oem_return_icon(&self, _m: &WireModesState) {}
            fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
            fn on_disable_bluetooth(&self, _id: &str) {}
            fn on_wifi_iap2_event(&self, _ev: Iap2Event) {}
            fn on_log_info(&self, msg: &str) {
                self.infos.lock().unwrap().push(msg.to_string());
            }
            fn on_log_warn(&self, msg: &str) {
                self.warns.lock().unwrap().push(msg.to_string());
            }
        }

        let cap = Arc::new(WarnCaptureCb {
            infos: Mutex::new(Vec::new()),
            warns: Mutex::new(Vec::new()),
        });
        let cb: Arc<dyn RtspCallbacks> = cap.clone();
        let req = Plist::dict(vec![(
            "streams",
            Plist::Array(vec![
                Plist::dict(vec![
                    ("type", Plist::UInt(100)),
                    ("streamConnectionID", Plist::UInt(11)),
                    ("audioFormat", Plist::UInt(0)),
                    ("audioType", Plist::String("media".into())),
                    ("ct", Plist::UInt(2)),
                ]),
                Plist::dict(vec![
                    ("type", Plist::UInt(96)),
                    ("streamConnectionID", Plist::UInt(12)),
                    ("audioFormat", Plist::UInt(0x8000)),
                    ("ct", Plist::UInt(1)),
                ]),
            ]),
        )]);

        let mut dev_name = None;
        let mut event_tx = None;
        let mut ts_boost = None;
        let ctl = ActiveSessionControl::new();
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));

        let resp = handle_setup(
            &req,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            [0x22; 32],
            &mut dev_name,
            &mut event_tx,
            &mut ts_boost,
            &ctl,
            &stop,
            &liveness,
            &cb,
        );
        assert!(
            resp.get("streams")
                .and_then(Plist::as_array)
                .unwrap()
                .is_empty()
        );
        assert!(
            cap.infos.lock().unwrap().is_empty(),
            "SETUP audio failures must NOT be hidden in suppressed INFO"
        );
        let warns = cap.warns.lock().unwrap();
        assert!(
            warns.iter().any(|w| {
                w.contains("SETUP_AUDIO_FAILED:")
                    && w.contains("stream_type=100")
                    && w.contains("format=0x0")
                    && w.contains("ct=Some(2)")
                    && w.contains("all_keys=audioFormat,audioType,ct,streamConnectionID,type")
            }),
            "expected SETUP_AUDIO_FAILED warn with full metadata, got: {warns:?}"
        );
        assert!(
            warns.iter().any(|w| {
                w.contains("SETUP_STREAM_UNKNOWN:")
                    && w.contains("stream_type=96")
                    && w.contains("format=0x8000")
                    && w.contains("ct=Some(1)")
                    && w.contains("all_keys=audioFormat,ct,streamConnectionID,type")
            }),
            "expected SETUP_STREAM_UNKNOWN warn with full metadata, got: {warns:?}"
        );
    }

    #[test]
    fn handle_command_and_speech_setup_drive_timesync_boost_and_speech_state() {
        use std::net::Ipv4Addr;

        struct NoopCb;
        impl RtspCallbacks for NoopCb {
            fn info_config(&self) -> AccessoryInfoConfig {
                unreachable!()
            }
            fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
                None
            }
            fn ev_ac_vo(&self) -> bool {
                true
            }
            fn oem_return_take_screen(&self) -> bool {
                false
            }
            fn on_pair_verify_failed(&self, _reason: &str) {}
            fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}
            fn on_session_live(&self, _device_name: Option<String>, _tx: ReverseEventSender) {}
            fn on_session_ended(&self, _reason: &str) {}
            fn on_setup_screen(&self, _setup: ScreenStreamSetup) -> io::Result<u16> {
                Ok(50110)
            }
            fn on_setup_audio(&self, _setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
                Ok(AudioStreamPorts {
                    data_port: 50100,
                    control_port: None,
                })
            }
            fn on_teardown_screen(&self) {}
            fn on_teardown_audio(&self, _stream_type: u8) {}
            fn on_flush_audio(&self) {}
            fn on_duck_audio(&self, _volume_db: f64, _duration_ms: f64) {}
            fn on_unduck_audio(&self, _volume_db: f64, _duration_ms: f64) {}
            fn on_modes_changed(&self, _modes: &WireModesState) {}
            fn on_oem_return_icon(&self, _modes: &WireModesState) {}
            fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
            fn on_disable_bluetooth(&self, _device_id: &str) {}
            fn on_wifi_iap2_event(&self, _event: Iap2Event) {}
            fn on_log_info(&self, _msg: &str) {}
        }

        let cb: Arc<dyn RtspCallbacks> = Arc::new(NoopCb);
        let boost = TimeSyncBoostHandle::new();
        let mut modes = WireModesState::initial();
        let event_tx = None;
        let wifi_link = Arc::new(Mutex::new(None));
        let mut parser = LinkStreamParser::default();
        let mut ctrl = None;

        // 1) modesChanged speech_entity 0 -> 1 sets speech_active=true AND boosts TimeSync!
        let siri_on = Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "appStates",
                    Plist::Array(vec![Plist::dict(vec![
                        ("appStateID", Plist::UInt(1)),
                        ("entity", Plist::UInt(1)),
                        ("speechMode", Plist::Int(1)),
                    ])]),
                )]),
            ),
        ]);
        let req_on = RtspRequest {
            method: "POST".into(),
            uri: "/command".into(),
            headers: vec![("CSeq".into(), "1".into())],
            body: bplist::encode(&siri_on).unwrap(),
        };
        let _ = handle_command(
            &req_on,
            &mut modes,
            &event_tx,
            Some(&boost),
            &wifi_link,
            &mut parser,
            &mut ctrl,
            None,
            cb.as_ref(),
        );
        assert!(boost.is_speech_active());
        assert!(boost.is_boosted(Instant::now()));

        // 2) modesChanged speech_entity 1 -> 0 clears speech_active cleanly
        let siri_off = Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "appStates",
                    Plist::Array(vec![Plist::dict(vec![
                        ("appStateID", Plist::UInt(1)),
                        ("entity", Plist::UInt(0)),
                        ("speechMode", Plist::Int(-1)),
                    ])]),
                )]),
            ),
        ]);
        let req_off = RtspRequest {
            method: "POST".into(),
            uri: "/command".into(),
            headers: vec![("CSeq".into(), "2".into())],
            body: bplist::encode(&siri_off).unwrap(),
        };
        let _ = handle_command(
            &req_off,
            &mut modes,
            &event_tx,
            Some(&boost),
            &wifi_link,
            &mut parser,
            &mut ctrl,
            None,
            cb.as_ref(),
        );
        assert!(!boost.is_speech_active());

        // 3) SETUP type=100 audioType=speechRecognition (duplex) boosts a fresh TimeSync handle!
        let mut ts_boost2 = Some(TimeSyncBoostHandle::new());
        let speech_setup = Plist::dict(vec![(
            "streams",
            Plist::Array(vec![Plist::dict(vec![
                ("type", Plist::UInt(100)),
                ("streamConnectionID", Plist::UInt(77)),
                ("audioType", Plist::String("speechRecognition".into())),
                ("audioFormat", Plist::UInt(0x2000_0000)),
                ("input", Plist::Bool(true)),
            ])]),
        )]);
        let mut dev_name = None;
        let mut ev_tx = None;
        let ctl = ActiveSessionControl::new();
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let _ = handle_setup(
            &speech_setup,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            [0x33; 32],
            &mut dev_name,
            &mut ev_tx,
            &mut ts_boost2,
            &ctl,
            &stop,
            &liveness,
            &cb,
        );
        assert!(
            ts_boost2.as_ref().unwrap().is_boosted(Instant::now()),
            "duplex speechRecognition SETUP type=100 must trigger TimeSync boost"
        );
    }
}
