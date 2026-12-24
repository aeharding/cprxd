// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

mod bt_map;
mod coex;
mod continuity;
mod hid_sink;
mod info_cache;
mod location;
mod phone_time;
mod rtsp_callbacks;
#[cfg(test)]
mod tests;

pub use continuity::{ContinuityOutbox, spawn_continuity_loop};
#[cfg(feature = "sim")]
pub(crate) use hid_sink::format_send_hid_detail;
pub use hid_sink::{DaemonMixerCallbacks, HidBridgeSink};
pub use rtsp_callbacks::DaemonRtspCallbacks;
#[cfg(feature = "sim")]
pub(crate) use rtsp_callbacks::map_iap2_maneuver;

use self::bt_map::{BtControllerMap, map_path_for_homekit};
use self::coex::BtCoexController;
use self::hid_sink::{HID_WARN_LOG_INTERVAL, HidLogLimits};
pub(crate) use self::location::{LocationForwarder, format_nmea_kinds};
use self::phone_time::PhoneTimeTracker;
use crate::config::EnvConfig;
use crate::ipc::{
    CarPlayManeuverType, CarPlayRouteState, ContinuityCommand, ContinuityEvent, Entity,
    ModeChangeRequest, ModeTransferType, PhoneTimeSample, ResourceTransfer, SpeechMode,
    TimeObservationSource,
};
use crate::log;
use crate::oem_icons::ValidatedOemIcon;
use crate::{cprx_err, cprx_life};
use cprx_hap::store::PairingStore;
use cprx_hid::descriptors::DISPLAY_MAIN_UUID;
use cprx_hid::pll::VideoFramePll;
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::bt_cache::{format_mac, parse_mac, read_bt_last};
use cprx_iap2::control::LocationMask;
use cprx_media::mixer::AudioMixerHandle;
use cprx_media::rtp_audio::RtpAudioStreamHandle;
use cprx_media::screen::ScreenStreamHandle;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::rtsp_wire::normalize_ip;
use cprx_rtsp::server::{ActiveSessionControl, WireModesState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type InfoCacheEntry = ((bool, String, String, String, u32), Arc<[u8]>);
type RouteGuidanceLogSig = (
    CarPlayRouteState,
    CarPlayManeuverType,
    Option<u16>,
    Option<i16>,
    Option<String>,
    Option<String>,
);
#[cfg(test)]
type LocationTxHook = Arc<dyn Fn(&[u8]) -> Result<(), &'static str> + Send + Sync>;

const ROUTE_GUIDANCE_INITIAL_RAW_FRAMES: u32 = 8;
const ROUTE_GUIDANCE_LOG_MIN_INTERVAL: Duration = Duration::from_secs(2);
const MAX_TRACKED_UNHANDLED_IAP2_MSGS: usize = 64;

#[derive(Debug, Default)]
pub(super) struct RouteGuidanceLogState {
    frames_seen: u32,
    last_logged_at: Option<Instant>,
    last_sig: Option<RouteGuidanceLogSig>,
    unhandled_msg_ids: Vec<u16>,
}

impl RouteGuidanceLogState {
    fn reset(&mut self) {
        self.frames_seen = 0;
        self.last_logged_at = None;
        self.last_sig = None;
        self.unhandled_msg_ids.clear();
    }

    /// Returns `(should_log, include_raw_summary)`:
    /// - First 8 frames of each session ALWAYS log including `raw=[...]`.
    /// - Subsequent frames log on state/maneuver/angle/road transition OR every `>= 2.0 s`.
    fn on_route_guidance(&mut self, now: Instant, sig: RouteGuidanceLogSig) -> (bool, bool) {
        self.frames_seen = self.frames_seen.saturating_add(1);
        let in_initial = self.frames_seen <= ROUTE_GUIDANCE_INITIAL_RAW_FRAMES;
        let changed = self.last_sig.as_ref() != Some(&sig);
        let periodic = self
            .last_logged_at
            .is_none_or(|t| now.saturating_duration_since(t) >= ROUTE_GUIDANCE_LOG_MIN_INTERVAL);
        if in_initial || changed || periodic {
            self.last_logged_at = Some(now);
            self.last_sig = Some(sig);
            (true, in_initial)
        } else {
            false_pair()
        }
    }

    fn on_cached_maneuver(&mut self) -> bool {
        if self.frames_seen < ROUTE_GUIDANCE_INITIAL_RAW_FRAMES {
            self.frames_seen = self.frames_seen.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn on_unhandled_msg(&mut self, msg_id: u16) -> bool {
        if self.unhandled_msg_ids.contains(&msg_id)
            || self.unhandled_msg_ids.len() >= MAX_TRACKED_UNHANDLED_IAP2_MSGS
        {
            return false;
        }
        self.unhandled_msg_ids.push(msg_id);
        true
    }
}

#[inline]
fn false_pair() -> (bool, bool) {
    (false, false)
}

pub const DEFAULT_PAIRING_MODE_TIMEOUT: Duration = Duration::from_secs(180);
/// Authorization window after a fresh Bluetooth iAP2 `AclConnected` / `WifiCredentialsSent`
/// during which `POST /pair-setup` (creating a new HAP pairing) is permitted over Wi-Fi.
/// Prevents forgotten phones lingering on the AP from silently re-pairing without Bluetooth!
pub const BT_HANDOFF_AUTH_WINDOW: Duration = Duration::from_secs(120);
/// Affinity window for an explicit `ConnectSession { bt_mac: Some(mac) }` or post-creds handoff
/// preventing a different phone lingering on Wi-Fi from hijacking the connect attempt (covers
/// human dwell time on iOS's first-time `"Use CarPlay?"` consent sheet).
pub const CONNECT_TARGET_WINDOW: Duration = Duration::from_secs(120);
/// Post-`WifiCredentialsSent` outbound BT paging pause for a phone that is NOT yet HAP-paired
/// (prevents `cprxd` from re-paging and tearing down BT ACL while iOS shows `"Use CarPlay?"`).
pub const POST_CREDS_PAUSE_UNPAIRED: Duration = Duration::from_secs(45);
/// Post-`WifiCredentialsSent` outbound BT paging pause for an already-HAP-paired phone.
pub const POST_CREDS_PAUSE_PAIRED: Duration = Duration::from_secs(20);
/// Number of 200 ms ticks (`10 s`) before `cprx-coex-handoff` calmly restores `bt_coex_state=1`
/// if Wi-Fi CarPlay has not started yet (without waking or re-triggering BT paging).
const POST_CREDS_CONNECT_WATCHDOG_TICKS: u32 = 50;

/// Selects the post-`WifiCredentialsSent` BT paging pause duration:
/// `45 s` for first-time unpaired phones (protecting iOS's `"Use CarPlay?"` modal),
/// `20 s` for already-HAP-paired reconnects.
pub const fn post_creds_paging_pause_duration(is_hap_paired: bool) -> Duration {
    if is_hap_paired {
        POST_CREDS_PAUSE_PAIRED
    } else {
        POST_CREDS_PAUSE_UNPAIRED
    }
}

#[derive(Clone, Debug)]
struct SuppressedPeer {
    bt_mac: Option<String>,
    controller_id: Option<String>,
    peer_ips: Vec<IpAddr>,
}

impl SuppressedPeer {
    fn matches_mac_or_cid(&self, bt_mac: Option<&str>, controller_id: Option<&str>) -> bool {
        (bt_mac.is_some() && self.bt_mac.as_deref() == bt_mac)
            || match (self.controller_id.as_deref(), controller_id) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            }
    }

    fn add_ip(&mut self, ip: IpAddr) {
        if !self.peer_ips.contains(&ip) {
            while self.peer_ips.len() >= 8 {
                self.peer_ips.remove(0);
            }
            self.peer_ips.push(ip);
        }
    }
}

#[derive(Clone, Debug)]
struct ConnectTarget {
    bt_mac: String,
    deadline: Instant,
    #[allow(dead_code)]
    wifi_creds_sent: bool,
}

#[derive(Default)]
struct PeerAccessPolicy {
    bt_handoff_auth_until: Option<Instant>,
    suppressed_peers: Vec<SuppressedPeer>,
    connect_target: Option<ConnectTarget>,
}

impl PeerAccessPolicy {
    fn prune_expired(&mut self) {
        if self
            .bt_handoff_auth_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.bt_handoff_auth_until = None;
        }
        if self
            .connect_target
            .as_ref()
            .is_some_and(|t| Instant::now() >= t.deadline)
        {
            self.connect_target = None;
        }
    }

    fn has_bt_handoff_auth(&self) -> bool {
        self.bt_handoff_auth_until
            .is_some_and(|until| Instant::now() < until)
    }

    fn active_connect_target(&self) -> Option<&ConnectTarget> {
        self.connect_target
            .as_ref()
            .filter(|t| Instant::now() < t.deadline)
    }

    fn record_suppressed(
        &mut self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        if bt_mac.is_none() && controller_id.is_none() && peer_ip.is_none() {
            return;
        }
        let norm_ip = peer_ip.map(normalize_ip);
        if let Some(existing) = self.suppressed_peers.iter_mut().find(|p| {
            p.matches_mac_or_cid(bt_mac.as_deref(), controller_id.as_deref())
                || norm_ip.is_some_and(|ip| p.peer_ips.contains(&ip))
        }) {
            if bt_mac.is_some() {
                existing.bt_mac = bt_mac;
            }
            if controller_id.is_some() {
                existing.controller_id = controller_id;
            }
            if let Some(ip) = norm_ip {
                existing.add_ip(ip);
            }
            return;
        }
        while self.suppressed_peers.len() >= 16 {
            self.suppressed_peers.remove(0);
        }
        let mut peer_ips = Vec::new();
        if let Some(ip) = norm_ip {
            peer_ips.push(ip);
        }
        self.suppressed_peers.push(SuppressedPeer {
            bt_mac,
            controller_id,
            peer_ips,
        });
    }

    fn release_peer(&mut self, bt_mac: Option<&str>, controller_id: Option<&str>) {
        self.suppressed_peers
            .retain(|p| !p.matches_mac_or_cid(bt_mac, controller_id));
    }

    fn is_bt_mac_suppressed(&self, bt_mac: &str) -> bool {
        self.suppressed_peers
            .iter()
            .any(|p| p.bt_mac.as_deref() == Some(bt_mac))
    }

    fn is_controller_suppressed(&self, controller_id: &str) -> bool {
        self.suppressed_peers.iter().any(|p| {
            p.controller_id
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(controller_id))
        })
    }

    fn is_ip_suppressed(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        self.suppressed_peers
            .iter()
            .any(|p| p.peer_ips.contains(&norm))
    }
}

#[derive(Default)]
struct PostCredsRfcommState {
    armed_gen: Option<u32>,
    closed: bool,
}

/// Generation-keyed `Condvar` rendezvous synchronizing `cprx-iap2-bt`'s RFCOMM close with
/// `cprx-coex-handoff`'s BlueZ `Device1.Disconnect()` call (eliminates blind sleep coupling).
#[derive(Default)]
pub(crate) struct PostCredsRfcommWaiter {
    state: Mutex<PostCredsRfcommState>,
    cvar: Condvar,
}

impl PostCredsRfcommWaiter {
    pub fn arm(&self, gen_id: u32) {
        if let Ok(mut g) = self.state.lock() {
            g.armed_gen = Some(gen_id);
            g.closed = false;
            self.cvar.notify_all();
        }
    }

    pub fn notify_closed(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.closed = true;
            self.cvar.notify_all();
        }
    }

    pub fn notify_all(&self) {
        if let Ok(_g) = self.state.lock() {
            self.cvar.notify_all();
        }
    }

    /// Waits up to `cap` for the RFCOMM channel armed at `my_gen` to close, or until
    /// `should_abort()` becomes `true`. Returns `true` iff close was explicitly signaled.
    pub fn wait_until_closed<F>(&self, my_gen: u32, cap: Duration, mut should_abort: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let start = Instant::now();
        let Ok(mut g) = self.state.lock() else {
            return false;
        };
        loop {
            if g.armed_gen == Some(my_gen) && g.closed {
                return true;
            }
            if g.armed_gen != Some(my_gen) || should_abort() {
                return false;
            }
            let rem = cap.saturating_sub(start.elapsed());
            if rem.is_zero() {
                return false;
            }
            let step = rem.min(Duration::from_millis(50));
            let Ok((next_g, _)) = self.cvar.wait_timeout(g, step) else {
                return false;
            };
            g = next_g;
        }
    }
}

/// RAII guard tracking active `post_wifi_creds` BT RFCOMM-close / ACL `LMP_DETACH` teardown.
/// Uses a reference-counted `AtomicU32` (never 64-bit) so overlapping handoffs or panic-unwind
/// paths can never prematurely clear another active detach or leave the guard stuck.
#[allow(dead_code)]
pub(crate) struct PostCredsDetachGuard {
    counter: Arc<AtomicU32>,
}

impl PostCredsDetachGuard {
    #[allow(dead_code)]
    fn acquire(counter: Arc<AtomicU32>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for PostCredsDetachGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Outcome of coordinating Wi-Fi/BT radio handoff on `_carplay-ctrl._tcp` mDNS discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MdnsCtrlHandoffAction {
    /// `true` when `mdns_ctrl_found` deferred `bt_coex_state=0` and skipped duplicate
    /// `Device1.Disconnect()` because `post_wifi_creds` is actively awaiting `LMP_DETACH`.
    pub deferred_for_post_creds_detach: bool,
    /// `Some(mac_opt)` when an async `disconnect_bt_acl_keep_cache(mac_opt)` was dispatched;
    /// `None` when skipped (deferred, throttled, BT disconnect disabled, or suppressed-peer guard).
    pub bt_acl_disconnect_dispatched: Option<Option<String>>,
}

fn wire_entity_str(v: u8) -> &'static str {
    match v {
        1 => "ctrl",
        2 => "acc",
        _ => "none",
    }
}

fn ipc_entity_str(e: Entity) -> &'static str {
    match e {
        Entity::Controller => "ctrl",
        Entity::Accessory => "acc",
    }
}

fn format_resource_transfer(tr: ResourceTransfer) -> String {
    let verb = match tr.transfer {
        ModeTransferType::Take => "take",
        ModeTransferType::Borrow => "borrow",
        ModeTransferType::Unborrow => "unborrow",
    };
    format!("{verb}:{}", ipc_entity_str(tr.entity))
}

/// Formats a compact single-line summary of inbound `WireModesState` ownership for `LIFE` logging.
pub(super) fn format_wire_modes_summary(m: &WireModesState) -> String {
    format!(
        "screen={}(perm={}) main_audio={}(perm={}) speech={}({}) call={} tbt={}",
        wire_entity_str(m.screen_entity),
        wire_entity_str(m.screen_permanent),
        wire_entity_str(m.main_audio_entity),
        wire_entity_str(m.main_audio_permanent),
        wire_entity_str(m.speech_entity),
        m.speech_mode,
        wire_entity_str(m.phone_call_entity),
        wire_entity_str(m.turn_by_turn_entity),
    )
}

/// Formats a compact single-line summary of an outbound host `ContinuityCommand::ChangeModes`.
pub(super) fn format_mode_change_request_summary(req: &ModeChangeRequest) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(s) = req.screen {
        parts.push(format!("screen={}", format_resource_transfer(s)));
    }
    if let Some(a) = req.main_audio {
        parts.push(format!("main_audio={}", format_resource_transfer(a)));
    }
    if let Some(sp) = req.speech {
        match sp {
            Some(s) => {
                let mode = match s.mode {
                    SpeechMode::Speaking => "speaking",
                    SpeechMode::Recognizing => "recognizing",
                };
                parts.push(format!("speech={}:{mode}", ipc_entity_str(s.entity)));
            }
            None => parts.push("speech=clear".to_string()),
        }
    }
    if let Some(call) = req.phone_call {
        let v = call.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("call={v}"));
    }
    if let Some(tbt) = req.turn_by_turn {
        let v = tbt.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("tbt={v}"));
    }
    if parts.is_empty() {
        "empty".to_string()
    } else {
        parts.join(" ")
    }
}

pub struct SharedRuntimeState {
    pub cfg: EnvConfig,
    #[allow(dead_code)]
    pub stop: Arc<AtomicBool>,
    pub wifi_mac_upper: Mutex<String>,
    pub wifi_bssid: Mutex<[u8; 6]>,
    pub bt_mac_upper: Mutex<String>,
    pub bt_mac_bytes: Mutex<[u8; 6]>,
    pub night_mode: AtomicBool,
    pub nav_gain_db: Mutex<f32>,
    pub nav_split: Mutex<(bool, bool)>,
    pub oem_label: Mutex<String>,
    pub oem_icons: Mutex<Vec<ValidatedOemIcon>>,
    pub oem_icons_gen: AtomicU32,
    pub info_cache: Mutex<Option<InfoCacheEntry>>,
    pub location_active: AtomicBool,
    pub location_mask: Mutex<LocationMask>,
    location_fwd: Mutex<LocationForwarder>,
    #[cfg(test)]
    pub(super) location_tx_hook: Mutex<Option<LocationTxHook>>,
    pub pll: Arc<VideoFramePll>,
    pub hid_wake: Option<Arc<WakeNotifier>>,
    pub hid_session_reset: AtomicBool,
    hid_first_touch: AtomicBool,
    hid_first_knob: AtomicBool,
    hid_log_limits: Mutex<HidLogLimits>,
    pub screen_handle: Mutex<Option<ScreenStreamHandle>>,
    pub audio_mixer: Mutex<Option<AudioMixerHandle>>,
    pub audio_streams: Mutex<Vec<RtpAudioStreamHandle>>,
    pub session_ctl: ActiveSessionControl,
    #[cfg(test)]
    pub(super) mock_session_active: AtomicBool,
    #[cfg(test)]
    pub(super) mdns_boost_count: AtomicU32,
    pub session_gen: AtomicU32,
    pub continuity_out: ContinuityOutbox,
    pub store: Arc<Mutex<PairingStore>>,
    pub(super) bt_controller_map: Mutex<BtControllerMap>,
    pub(super) last_bt_peer_mac: Mutex<Option<(String, Instant)>>,
    #[cfg(target_os = "linux")]
    pub mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    pub ctrl_inviter: Mutex<Option<CarPlayCtrlInviter>>,
    bt_coex: BtCoexController,
    pub(crate) post_creds_rfcomm: PostCredsRfcommWaiter,
    bt_post_creds_detach_in_flight: Arc<AtomicU32>,
    last_ctrl_bt_disc: Mutex<Option<Instant>>,
    last_detach_defer_log: Mutex<Option<Instant>>,
    disconnect_cmd_active: AtomicBool,
    user_disconnected: AtomicBool,
    /// Shared host audio-output readiness flag (`true` by default; `false` during silent pre-wake
    /// so active BT phone calls defer CarPlay handoff until speakers power on or the call ends).
    pub audio_output_ready: Arc<AtomicBool>,
    bt_call_active: AtomicBool,
    peer_access: Mutex<PeerAccessPolicy>,
    active_session_peer: Mutex<Option<(String, IpAddr)>>,
    last_suppress_log: Mutex<Option<Instant>>,
    live_device_name: Mutex<Option<String>>,
    last_logged_modes: Mutex<Option<WireModesState>>,
    route_guidance_log: Mutex<RouteGuidanceLogState>,
    phone_time: Mutex<PhoneTimeTracker>,
    mfi_provider: Mutex<Option<Arc<dyn cprx_mfi::MfiProvider>>>,
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    pub bt_ctl: Mutex<Option<cprx_iap2::bluez::dbus_impl::BluezControl>>,
}

impl SharedRuntimeState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: EnvConfig,
        stop: Arc<AtomicBool>,
        wifi_mac_upper: String,
        wifi_bssid: [u8; 6],
        bt_mac_upper: String,
        bt_mac_bytes: [u8; 6],
        store: Arc<Mutex<PairingStore>>,
        session_ctl: ActiveSessionControl,
    ) -> Arc<Self> {
        let oem_label = cfg.oem_icon_label.clone();
        let coex_mode = cfg.bt_coex_mode.clone();
        let init_nav_split = cfg.bose_nav_split;
        let init_audio_output_ready = !cfg.start_audio_output_unready;
        let map_path = map_path_for_homekit(&cfg.homekit_path);
        let initial_bt_map = match BtControllerMap::load(&map_path) {
            Ok(m) => m,
            Err(e) => {
                cprx_err!(
                    "BT_CONTROLLER_MAP initial load failed ({}): {e}",
                    map_path.display()
                );
                BtControllerMap::default()
            }
        };
        let hid_wake = match WakeNotifier::new() {
            Ok(w) => Some(Arc::new(w)),
            Err(e) => {
                cprx_err!("HID WakeNotifier init failed (falling back to poll): {e}");
                None
            }
        };
        Arc::new(Self {
            cfg,
            stop,
            wifi_mac_upper: Mutex::new(wifi_mac_upper),
            wifi_bssid: Mutex::new(wifi_bssid),
            bt_mac_upper: Mutex::new(bt_mac_upper),
            bt_mac_bytes: Mutex::new(bt_mac_bytes),
            night_mode: AtomicBool::new(false),
            nav_gain_db: Mutex::new(0.0),
            nav_split: Mutex::new((init_nav_split, false)),
            oem_label: Mutex::new(oem_label),
            oem_icons: Mutex::new(Vec::new()),
            oem_icons_gen: AtomicU32::new(0),
            info_cache: Mutex::new(None),
            location_active: AtomicBool::new(false),
            location_mask: Mutex::new(LocationMask::default()),
            location_fwd: Mutex::new(LocationForwarder::default()),
            #[cfg(test)]
            location_tx_hook: Mutex::new(None),
            pll: Arc::new(VideoFramePll::new()),
            hid_wake,
            hid_session_reset: AtomicBool::new(false),
            hid_first_touch: AtomicBool::new(false),
            hid_first_knob: AtomicBool::new(false),
            hid_log_limits: Mutex::new(HidLogLimits::default()),
            screen_handle: Mutex::new(None),
            audio_mixer: Mutex::new(None),
            audio_streams: Mutex::new(Vec::new()),
            session_ctl,
            #[cfg(test)]
            mock_session_active: AtomicBool::new(false),
            #[cfg(test)]
            mdns_boost_count: AtomicU32::new(0),
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::new(),
            store,
            bt_controller_map: Mutex::new(initial_bt_map),
            last_bt_peer_mac: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            ctrl_inviter: Mutex::new(None),
            bt_coex: BtCoexController::new(coex_mode),
            post_creds_rfcomm: PostCredsRfcommWaiter::default(),
            bt_post_creds_detach_in_flight: Arc::new(AtomicU32::new(0)),
            last_ctrl_bt_disc: Mutex::new(None),
            last_detach_defer_log: Mutex::new(None),
            disconnect_cmd_active: AtomicBool::new(false),
            user_disconnected: AtomicBool::new(false),
            audio_output_ready: Arc::new(AtomicBool::new(init_audio_output_ready)),
            bt_call_active: AtomicBool::new(false),
            peer_access: Mutex::new(PeerAccessPolicy::default()),
            active_session_peer: Mutex::new(None),
            last_suppress_log: Mutex::new(None),
            live_device_name: Mutex::new(None),
            last_logged_modes: Mutex::new(None),
            route_guidance_log: Mutex::new(RouteGuidanceLogState::default()),
            phone_time: Mutex::new(PhoneTimeTracker::default()),
            mfi_provider: Mutex::new(None),
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            bt_ctl: Mutex::new(None),
        })
    }

    pub fn set_mfi_provider(&self, mfi: Arc<dyn cprx_mfi::MfiProvider>) {
        if let Ok(mut g) = self.mfi_provider.lock() {
            *g = Some(mfi);
        }
    }

    /// Records an inbound `WireModesState` snapshot and returns `true` iff it represents a new
    /// session baseline or an actual mode transition (prevents duplicate `LIFE` log spam).
    pub(super) fn record_modes_transition(&self, modes: &WireModesState) -> bool {
        if let Ok(mut g) = self.last_logged_modes.lock() {
            if g.as_ref() == Some(modes) {
                return false;
            }
            *g = Some(modes.clone());
            true
        } else {
            false
        }
    }

    pub(super) fn clear_logged_modes(&self) {
        if let Ok(mut g) = self.last_logged_modes.lock() {
            *g = None;
        }
    }

    pub(super) fn reset_route_guidance_log(&self) {
        if let Ok(mut g) = self.route_guidance_log.lock() {
            g.reset();
        }
    }

    pub(super) fn should_log_route_guidance(
        &self,
        route_state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
        maneuver_raw_code: Option<u16>,
        junction_exit_angle_deg: Option<i16>,
        road_name: Option<&str>,
        current_road_name: Option<&str>,
    ) -> (bool, bool) {
        let sig = (
            route_state,
            maneuver,
            maneuver_raw_code,
            junction_exit_angle_deg,
            road_name.map(str::to_string),
            current_road_name.map(str::to_string),
        );
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_route_guidance(Instant::now(), sig))
            .unwrap_or((false, false))
    }

    pub(super) fn should_log_cached_route_maneuver(&self) -> bool {
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_cached_maneuver())
            .unwrap_or(false)
    }

    pub(super) fn should_log_unhandled_iap2_msg(&self, msg_id: u16) -> bool {
        self.route_guidance_log
            .lock()
            .map(|mut g| g.on_unhandled_msg(msg_id))
            .unwrap_or(false)
    }

    /// Lock-free fast-path retry to persist `mfi-cert.bin` once storage transitions from
    /// early-boot read-only (`EROFS`) to read-write. No-op once already persisted or cached.
    pub fn try_persist_mfi_cert_cache(&self) {
        let mfi = self.mfi_provider.lock().ok().and_then(|g| g.clone());
        if let Some(mfi) = mfi
            && mfi.try_persist_cert_cache()
        {
            cprx_life!("MFI_CERT_CACHE_SAVED", "path={:?}", self.cfg.mfi_cert_cache);
        }
    }

    pub fn reset_hid_session_flags(&self) {
        self.hid_first_touch.store(false, Ordering::Release);
        self.hid_first_knob.store(false, Ordering::Release);
    }

    /// Flags `hid_session_reset` and immediately wakes the HID bridge thread via `eventfd`/pipe.
    pub fn mark_hid_session_reset(&self) {
        self.hid_session_reset.store(true, Ordering::Release);
        if let Some(ref w) = self.hid_wake {
            w.signal();
        }
    }

    /// Wakes all eventfd/pipe/condvar-blocked worker loops (`cprx-hid-dgram`, `cprx-control`,
    /// `cprx-alsa-mix`, `cprx-coex-handoff`) immediately after `stop` is raised during shutdown.
    pub fn signal_shutdown_wakes(&self) {
        if let Some(ref w) = self.hid_wake {
            w.signal();
        }
        self.continuity_out.signal_wake();
        self.post_creds_rfcomm.notify_all();
        if let Some(m) = self.audio_mixer() {
            m.signal_wake();
        }
    }

    #[allow(dead_code)]
    pub fn notify_post_creds_rfcomm_closed(&self) {
        self.post_creds_rfcomm.notify_closed();
    }

    /// Records the most recently active Bluetooth peer MAC so the subsequent HAP Pair-Verify
    /// can persist a 1:1 `bt_mac -> controller_id` mapping in `bt-controller-map.txt`, AND arms
    /// the bounded BT handoff authorization window allowing `POST /pair-setup` for this phone.
    ///
    /// Defense-in-depth (`P1-1`): if an explicit `connect_target` is active for a *different*
    /// phone outside a pairing window, refuses to release the non-target phone or arm `pair-setup`.
    #[allow(dead_code)]
    pub fn record_bt_peer_mac(&self, peer_mac: &str) {
        let Some(bytes) = parse_mac(peer_mac) else {
            return;
        };
        let norm = format_mac(&bytes);
        let in_pairing = self.bt_coex.is_bt_pairing();
        let mapped_cid = self.lookup_controller_for_mac(&norm);
        let rejected_target = {
            let Ok(mut policy) = self.peer_access.lock() else {
                return;
            };
            policy.prune_expired();
            if !in_pairing
                && let Some(target) = policy.active_connect_target()
                && target.bt_mac != norm
            {
                Some(target.bt_mac.clone())
            } else {
                policy.release_peer(Some(&norm), mapped_cid.as_deref());
                policy.bt_handoff_auth_until = Some(Instant::now() + BT_HANDOFF_AUTH_WINDOW);
                if let Some(ref mut target) = policy.connect_target
                    && target.bt_mac == norm
                {
                    target.deadline = Instant::now() + CONNECT_TARGET_WINDOW;
                }
                None
            }
        };
        if let Some(target_mac) = rejected_target {
            cprx_life!(
                "BT_PEER_MISMATCH_IGNORED",
                "peer_mac={norm} target_mac={target_mac} source=acl_connected"
            );
            return;
        }
        if let Ok(mut g) = self.last_bt_peer_mac.lock() {
            *g = Some((norm.clone(), Instant::now()));
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.refresh_connect_target(&norm);
        }
    }

    pub fn lookup_mac_for_controller(&self, controller_id: &str) -> Option<String> {
        let map = self.bt_controller_map.lock().ok()?;
        map.lookup_mac_for_controller(controller_id)
    }

    pub fn lookup_controller_for_mac(&self, bt_mac: &str) -> Option<String> {
        let map = self.bt_controller_map.lock().ok()?;
        map.lookup_by_mac(bt_mac)
    }

    /// Returns `true` iff at least one paired controller in `PairingStore` is NOT currently
    /// suppressed (so displacing the sole paired phone via "Pair New Phone" leaves 0 eligible
    /// paired controllers until a fresh BT handoff arrives or the user explicitly reconnects it).
    pub fn has_eligible_paired_controllers(&self) -> bool {
        let cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        if cids.is_empty() {
            return false;
        }
        self.peer_access
            .lock()
            .map(|p| cids.iter().any(|cid| !p.is_controller_suppressed(cid)))
            .unwrap_or(false)
    }

    /// Returns `true` iff `POST /pair-setup` (creating a new HAP controller pairing) is authorized:
    /// requires an active fresh BT iAP2 handoff window and no active pairing/disconnect suppression.
    pub fn is_pair_setup_allowed(&self) -> bool {
        if self.is_mdns_autoconnect_suppressed() {
            return false;
        }
        self.peer_access
            .lock()
            .map(|p| p.has_bt_handoff_auth())
            .unwrap_or(false)
    }

    /// Returns `true` when `cprx-mdns` should actively advertise `_airplay._tcp` and browse for
    /// `_carplay-ctrl._tcp` peers: requires idle session, no global suppression, no pre-ACC
    /// active-call deferral, AND either at least one unsuppressed paired HAP controller or an
    /// active fresh BT iAP2 handoff window.
    #[allow(dead_code)]
    pub fn can_advertise_mdns(&self) -> bool {
        !self.session_ctl.is_active()
            && !self.is_mdns_autoconnect_suppressed()
            && !self.is_call_hijack_deferred()
            && (self.has_eligible_paired_controllers() || self.is_pair_setup_allowed())
    }

    /// Returns `true` when `CarPlayCtrlInviter` MUST suppress outbound `/ctrl-int/1/connect`
    /// invitations (pairing/disconnect suppression, pre-ACC active-call deferral, or zero eligible
    /// paired controllers without a fresh BT handoff).
    #[allow(dead_code)]
    pub fn should_suppress_ctrl_invite(&self) -> bool {
        self.is_mdns_autoconnect_suppressed()
            || self.is_call_hijack_deferred()
            || (!self.has_eligible_paired_controllers() && !self.is_pair_setup_allowed())
    }

    pub fn record_active_session_peer(&self, controller_id: &str, peer_ip: IpAddr) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = Some((controller_id.to_string(), normalize_ip(peer_ip)));
        }
    }

    pub fn active_session_peer(&self) -> Option<(String, IpAddr)> {
        self.active_session_peer.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `(peer_ip, bt_mac)` for the active verified CarPlay session peer (head-unit-agnostic
    /// metadata surfaced in `SESSION_CONNECTED` and `ContinuityEvent::SessionState` so hosts can
    /// inspect active peer identity or clean up idle displaced Wi-Fi stations).
    pub fn active_session_peer_meta(&self) -> (Option<String>, Option<String>) {
        match self.active_session_peer() {
            Some((cid, ip)) => (Some(ip.to_string()), self.lookup_mac_for_controller(&cid)),
            None => (None, None),
        }
    }

    pub fn clear_active_session_peer(&self) {
        if let Ok(mut g) = self.active_session_peer.lock() {
            *g = None;
        }
    }

    pub fn consume_bt_handoff_on_session_live(&self) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.bt_handoff_auth_until = None;
            policy.connect_target = None;
        }
    }

    pub fn record_peer_disconnected(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.prune_expired();
            policy.bt_handoff_auth_until = None;
            policy.connect_target = None;
            policy.record_suppressed(bt_mac, controller_id, peer_ip);
        }
    }

    pub fn record_peer_forgotten(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.prune_expired();
            policy.bt_handoff_auth_until = None;
            policy.connect_target = None;
            policy.record_suppressed(bt_mac, controller_id, peer_ip);
        }
    }

    pub fn on_clear_pairings_access_policy(&self) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.bt_handoff_auth_until = None;
            policy.connect_target = None;
            policy.suppressed_peers.clear();
        }
    }

    pub fn begin_targeted_connect(&self, norm_bt_mac: &str, mapped_cid: Option<&str>) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.prune_expired();
            policy.release_peer(Some(norm_bt_mac), mapped_cid);
            policy.connect_target = Some(ConnectTarget {
                bt_mac: norm_bt_mac.to_string(),
                deadline: Instant::now() + CONNECT_TARGET_WINDOW,
                wifi_creds_sent: false,
            });
        }
    }

    pub fn clear_all_peer_suppressions(&self) {
        if let Ok(mut policy) = self.peer_access.lock() {
            policy.suppressed_peers.clear();
            policy.connect_target = None;
        }
    }

    pub fn is_peer_ip_suppressed(&self, peer_ip: IpAddr) -> bool {
        self.peer_access
            .lock()
            .map(|p| p.is_ip_suppressed(peer_ip))
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn has_suppressed_peers(&self) -> bool {
        self.peer_access
            .lock()
            .map(|p| !p.suppressed_peers.is_empty())
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn active_connect_target_bt_mac(&self) -> Option<String> {
        self.peer_access
            .lock()
            .ok()
            .and_then(|p| p.active_connect_target().map(|t| t.bt_mac.clone()))
    }

    /// Returns `true` iff `_carplay-ctrl._tcp` peer `peer` is permitted to trigger Wi-Fi coex
    /// transition and outbound `/ctrl-int/1/connect` invitation.
    #[allow(dead_code)]
    pub fn should_invite_mdns_peer(&self, peer: &CarPlayCtrlPeer) -> bool {
        if self.session_ctl.is_active()
            || self.is_mdns_autoconnect_suppressed()
            || self.is_call_hijack_deferred()
        {
            return false;
        }
        let paired_cids = self
            .store
            .lock()
            .map(|s| s.controller_ids())
            .unwrap_or_default();
        let peer_bt_mac = peer
            .bt_id
            .as_deref()
            .and_then(parse_mac)
            .map(|b| format_mac(&b));

        let Ok(mut policy) = self.peer_access.lock() else {
            return false;
        };
        policy.prune_expired();

        let has_eligible_paired = paired_cids
            .iter()
            .any(|cid| !policy.is_controller_suppressed(cid));
        if !has_eligible_paired && !policy.has_bt_handoff_auth() {
            return false;
        }

        if let Some(target) = policy.active_connect_target() {
            if let Some(ref bt_mac) = peer_bt_mac {
                return bt_mac == &target.bt_mac;
            }
            if peer.addrs.iter().any(|&ip| policy.is_ip_suppressed(ip)) {
                return false;
            }
            // While paging a specific target phone over BT (before WifiCredentialsSent) and
            // another phone is explicitly suppressed, refuse unidentified mDNS peers so a
            // disconnected phone still on Wi-Fi cannot hijack BT coex or the invite slot.
            if !target.wifi_creds_sent && !policy.suppressed_peers.is_empty() {
                return false;
            }
            return true;
        }

        if let Some(ref bt_mac) = peer_bt_mac
            && policy.is_bt_mac_suppressed(bt_mac)
        {
            return false;
        }
        !peer.addrs.iter().any(|&ip| policy.is_ip_suppressed(ip))
    }

    /// Returns `true` when pre-auth RTSP radio switches (`bt_coex_state=0`, `pause_bt_paging`)
    /// MUST be deferred until `on_pair_verify_ok`: true while an explicit targeted connect is
    /// waiting on BT handoff (`!wifi_creds_sent`) with another phone suppressed, so a stray TCP
    /// probe from the displaced phone's alternate IP cannot kill BT coex or freeze BT paging.
    pub fn should_defer_preauth_rtsp_radio_switch(&self) -> bool {
        self.peer_access
            .lock()
            .map(|p| {
                p.active_connect_target()
                    .is_some_and(|t| !t.wifi_creds_sent)
                    && !p.suppressed_peers.is_empty()
            })
            .unwrap_or(false)
    }

    /// Validates a HAP Pair-Verify authenticated `controller_id` from `peer_ip` before M4 is sent.
    /// Rejects explicitly disconnected/forgotten controllers or non-target phones during a targeted
    /// `ConnectSession`, recording `peer_ip` as suppressed and restoring BT coex + paging if idle.
    pub fn should_allow_verified_controller(&self, controller_id: &str, peer_ip: IpAddr) -> bool {
        let norm_ip = normalize_ip(peer_ip);
        let mapped_mac = self.lookup_mac_for_controller(controller_id);
        let rejection = {
            let Ok(mut policy) = self.peer_access.lock() else {
                return false;
            };
            policy.prune_expired();
            let target_mac = policy.active_connect_target().map(|t| t.bt_mac.clone());
            let mismatch_target = target_mac
                .as_deref()
                .is_some_and(|t| mapped_mac.as_deref().is_some_and(|m| m != t));
            let suppressed_cid = policy.is_controller_suppressed(controller_id);
            let suppressed_mac = mapped_mac
                .as_deref()
                .is_some_and(|m| policy.is_bt_mac_suppressed(m));
            if mismatch_target || suppressed_cid || suppressed_mac {
                policy.record_suppressed(
                    mapped_mac.clone(),
                    Some(controller_id.to_string()),
                    Some(norm_ip),
                );
                Some((target_mac, mismatch_target, suppressed_cid, suppressed_mac))
            } else {
                None
            }
        };

        if let Some((target_mac, mismatch_target, suppressed_cid, suppressed_mac)) = rejection {
            cprx_life!(
                "PEER_RECONNECT_REJECTED",
                "controller_id={controller_id} peer_ip={norm_ip} mapped_mac={mapped_mac:?} target_mac={target_mac:?} mismatch_target={mismatch_target} suppressed_cid={suppressed_cid} suppressed_mac={suppressed_mac}"
            );
            if !self.session_ctl.is_active() {
                self.restore_bt_coex("peer_suppressed");
                self.clear_bt_paging_pause();
            }
            return false;
        }
        true
    }

    /// Associates a HAP-verified `controller_id` with its Bluetooth peer MAC in
    /// `bt-controller-map.txt` (without altering `homekit.bin`'s binary format).
    ///
    /// Uses a fresh (`<= 120 s`) BT ACL/iAP2 peer MAC when available, falling back to
    /// `bt-last.txt` ONLY when neither `controller_id` nor that cached MAC is already mapped
    /// to another phone (preventing cross-phone misattribution in multi-phone households).
    pub fn associate_verified_controller(&self, controller_id: &str) {
        let fresh_bt = self
            .last_bt_peer_mac
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .and_then(|(mac, ts)| {
                if ts.elapsed() <= Duration::from_secs(120) {
                    Some(mac)
                } else {
                    None
                }
            });

        let map_path = map_path_for_homekit(&self.cfg.homekit_path);
        let Ok(mut map) = self.bt_controller_map.lock() else {
            return;
        };

        let target_mac = if let Some(mac) = fresh_bt {
            Some(mac)
        } else if map.lookup_mac_for_controller(controller_id).is_none() {
            read_bt_last(&self.cfg.bt_cache_path).filter(|mac| map.lookup_by_mac(mac).is_none())
        } else {
            None
        };

        if let Some(mac) = target_mac
            && map.upsert(&mac, controller_id)
        {
            match map.save_atomic(&map_path) {
                Ok(()) => cprx_life!(
                    "BT_CONTROLLER_MAP",
                    "action=upsert bt_mac={mac} controller_id={controller_id}"
                ),
                Err(e) => cprx_err!(
                    "BT_CONTROLLER_MAP save failed ({}): {e}",
                    map_path.display()
                ),
            }
        }
    }

    pub fn mark_screen_expect_teardown(&self) {
        if let Ok(g) = self.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.mark_expect_teardown();
        }
    }

    pub fn log_hid_drop_no_session(&self, kind: &str) {
        let suppressed = {
            let Ok(mut g) = self.hid_log_limits.lock() else {
                return;
            };
            if g.last_drop_no_session
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_drops = g.suppressed_drops.saturating_add(1);
                return;
            }
            g.last_drop_no_session = Some(Instant::now());
            std::mem::take(&mut g.suppressed_drops)
        };
        cprx_life!("HID_DROP_NO_SESSION", "kind={kind} suppressed={suppressed}");
    }

    pub fn log_hid_parse_error(&self, raw: &[u8]) {
        let suppressed = {
            let Ok(mut g) = self.hid_log_limits.lock() else {
                return;
            };
            if g.last_parse_err
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_parse_errs = g.suppressed_parse_errs.saturating_add(1);
                return;
            }
            g.last_parse_err = Some(Instant::now());
            std::mem::take(&mut g.suppressed_parse_errs)
        };
        let preview: String = raw
            .iter()
            .take(48)
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        cprx_life!(
            "HID_PARSE_ERR",
            "len={} preview={preview:?} suppressed={suppressed}",
            raw.len()
        );
    }

    #[allow(dead_code)]
    pub fn update_wifi_iface(&self, mac_upper: String, bssid: [u8; 6]) {
        if let Ok(mut g) = self.wifi_mac_upper.lock() {
            *g = mac_upper;
        }
        if let Ok(mut g) = self.wifi_bssid.lock() {
            *g = bssid;
        }
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
    }

    #[allow(dead_code)]
    pub fn update_bt_adapter_mac(&self, mac_upper: String, bytes: [u8; 6]) {
        if let Ok(mut g) = self.bt_mac_upper.lock() {
            *g = mac_upper;
        }
        if let Ok(mut g) = self.bt_mac_bytes.lock() {
            *g = bytes;
        }
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
    }

    pub fn boost_mdns_discovery(&self) {
        #[cfg(test)]
        self.mdns_boost_count.fetch_add(1, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.boost_discovery();
        }
    }

    pub fn send_mdns_goodbye(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.send_goodbye();
        }
    }

    pub fn clear_mdns_peer_cache(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(g) = self.mdns_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_peer_cache();
        }
    }

    #[allow(dead_code)]
    pub fn set_ctrl_inviter(&self, inviter: CarPlayCtrlInviter) {
        if let Ok(mut g) = self.ctrl_inviter.lock() {
            *g = Some(inviter);
        }
    }

    pub fn clear_ctrl_inviter_peers(&self) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_peers();
        }
    }

    pub fn pause_ctrl_inviter(&self, dur: Duration) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.pause_for(dur);
        }
    }

    pub fn clear_ctrl_inviter_pause(&self) {
        if let Ok(g) = self.ctrl_inviter.lock()
            && let Some(ref inv) = *g
        {
            inv.clear_pause();
        }
    }

    pub fn pause_bt_paging(&self, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.pause_paging_for(dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = dur;
    }

    pub fn pause_bt_paging_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.pause_paging_for_post_creds(peer_mac, dur);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = (peer_mac, dur);
    }

    pub fn clear_bt_paging_pause(&self) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_paging_pause();
        }
    }

    #[allow(dead_code)]
    pub fn disconnect_bt_acl_keep_cache(&self, peer_mac: Option<String>) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if self.cfg.bt_disable_on_iap2
            && let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.request_disconnect(peer_mac, false);
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        let _ = peer_mac;
    }

    /// Returns `true` while a `post_wifi_creds` BT RFCOMM-close / ACL `LMP_DETACH` teardown is
    /// actively in flight (keeps `bt_coex_state=1` enabled and prevents duplicate disconnects).
    pub fn is_post_creds_detach_in_flight(&self) -> bool {
        self.bt_post_creds_detach_in_flight.load(Ordering::Acquire) > 0
    }

    #[allow(dead_code)]
    pub(crate) fn acquire_post_creds_detach_guard(&self) -> PostCredsDetachGuard {
        PostCredsDetachGuard::acquire(Arc::clone(&self.bt_post_creds_detach_in_flight))
    }

    #[allow(dead_code)]
    fn has_bt_acl_disconnect_ctl(&self) -> bool {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        {
            self.cfg.bt_disable_on_iap2 && self.bt_ctl.lock().ok().is_some_and(|g| g.is_some())
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        {
            false
        }
    }

    /// Touches the head-unit-agnostic `<run_dir>/carplay-incoming` wake hint file
    /// (best-effort, symlink-safe) so external video decoders can prewarm ~1.5 s ahead of
    /// `SCREEN_SETUP` without impacting idle no-phone boot latency.
    pub fn touch_carplay_incoming(&self) {
        let p = self.cfg.run_dir.join("carplay-incoming");
        if std::fs::symlink_metadata(&p).is_ok() {
            return;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let _ = opts.open(&p);
    }

    /// Removes `<run_dir>/carplay-incoming` when CarPlay disconnects or shuts down.
    pub fn clear_carplay_incoming(&self) {
        let _ = std::fs::remove_file(self.cfg.run_dir.join("carplay-incoming"));
    }

    #[allow(dead_code)]
    pub fn disconnect_bt_acl_sync_keep_cache(&self, peer_mac: Option<String>, timeout: Duration) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        {
            if !self.cfg.bt_disable_on_iap2 {
                return;
            }
            let ctl_opt = self.bt_ctl.lock().ok().and_then(|g| g.clone());
            if let Some(ctl) = ctl_opt {
                let _detach_guard = self.acquire_post_creds_detach_guard();
                let res = ctl.disconnect_and_wait(peer_mac, false, timeout);
                if let Some(err) = res.error {
                    cprx_err!(
                        "BT_ACL_DISCONNECT: reason=post_wifi_creds peer={:?} via={} confirmed={} elapsed_ms={} err={err}",
                        res.peer_mac,
                        res.via,
                        res.confirmed,
                        res.elapsed_ms
                    );
                } else {
                    cprx_life!(
                        "BT_ACL_DISCONNECT",
                        "reason=post_wifi_creds peer={:?} via={} confirmed={} elapsed_ms={}",
                        res.peer_mac,
                        res.via,
                        res.confirmed,
                        res.elapsed_ms
                    );
                }
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
        {
            let _ = (peer_mac, timeout);
        }
    }

    fn emit_radio_priority(&self, wifi_priority: bool) {
        self.continuity_out
            .push(ContinuityEvent::RadioPriority { wifi_priority });
    }

    pub fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        self.initial_control_events_inner(self.session_ctl.is_active())
    }

    pub fn reset_location_forwarder(&self) {
        if let Ok(mut g) = self.location_fwd.lock() {
            g.reset_session();
        }
    }

    fn dispatch_location_csm(&self, csm_bytes: &[u8]) -> Result<(), &'static str> {
        #[cfg(test)]
        if let Ok(g) = self.location_tx_hook.lock()
            && let Some(ref hook) = *g
        {
            return hook(csm_bytes);
        }
        self.session_ctl.send_wifi_iap2_csm(csm_bytes)
    }

    fn forward_nmea_batch(&self, source: &str, batch: cprx_iap2::nmea::NmeaBatchResult) {
        let now = Instant::now();
        if batch.rejected > 0 {
            let log_suppressed = self
                .location_fwd
                .lock()
                .ok()
                .and_then(|mut g| g.take_parse_err_log(now));
            if let Some(suppressed) = log_suppressed {
                cprx_err!(
                    "LOCATION_TX_ERR: source={source} reason=invalid_nmea rejected={} suppressed={suppressed}",
                    batch.rejected
                );
            }
        }
        if batch.forward.is_empty() {
            return;
        }
        let due = match self.location_fwd.lock() {
            Ok(g) => g.select_due(now, batch.forward),
            Err(_) => return,
        };
        if due.is_empty() {
            return;
        }
        let wire_sentences: Vec<String> = due.iter().map(|n| n.wire.clone()).collect();
        let csm =
            cprx_iap2::control::Iap2ControlSession::encode_location_information(&wire_sentences);
        match self.dispatch_location_csm(&csm) {
            Ok(()) => {
                let first = self
                    .location_fwd
                    .lock()
                    .map(|mut g| g.mark_sent(now, &due))
                    .unwrap_or(false);
                if first {
                    let kinds = format_nmea_kinds(&due);
                    cprx_life!(
                        "LOCATION_TX_ACTIVE",
                        "source={source} sentences={} kinds={kinds}",
                        due.len()
                    );
                }
            }
            Err(reason) => {
                let log_suppressed = self
                    .location_fwd
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take_tx_err_log(now));
                if let Some(suppressed) = log_suppressed {
                    cprx_err!(
                        "LOCATION_TX_ERR: source={source} reason={reason} suppressed={suppressed}"
                    );
                }
            }
        }
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards NMEA-0183 sentences from `ContinuityCommand::SendLocation` onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn forward_nmea_sentences(&self, source: &str, sentences: &[String]) {
        if !self.location_active.load(Ordering::Acquire) {
            return;
        }
        let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
        let batch = cprx_iap2::nmea::parse_and_filter_nmea_batch(
            sentences.iter().map(String::as_str),
            mask,
        );
        self.forward_nmea_batch(source, batch);
    }

    /// Validates, `$GN -> $GP`-normalizes, mask-filters, rate-limits (`<= 2 Hz` per kind), and
    /// forwards a raw `/run/cprxd/gps.sock` NMEA-0183 datagram onto Wi-Fi iAP2
    /// `LocationInformation` (`0xFFFB`). Fails closed silently when `!location_active`.
    pub fn handle_gps_datagram(&self, raw: &[u8]) {
        if !self.location_active.load(Ordering::Acquire) {
            return;
        }
        let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
        let batch = cprx_iap2::nmea::parse_nmea_datagram(raw, mask).unwrap_or(
            cprx_iap2::nmea::NmeaBatchResult {
                forward: Vec::new(),
                ignored_valid: 0,
                rejected: 1,
            },
        );
        self.forward_nmea_batch("gps_sock", batch);
    }

    fn initial_control_events_inner(&self, session_active: bool) -> Vec<ContinuityEvent> {
        let mut evs = vec![ContinuityEvent::RadioPriority {
            wifi_priority: self.bt_coex.is_wifi_priority(),
        }];
        if session_active {
            let device_name = self.live_device_name.lock().ok().and_then(|g| g.clone());
            let (peer_ip, bt_mac) = self.active_session_peer_meta();
            evs.push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
                peer_ip,
                bt_mac,
            });
            if self.location_active.load(Ordering::Acquire) {
                let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
                evs.push(ContinuityEvent::LocationControl {
                    active: true,
                    mask: crate::ipc::NmeaSentenceMask {
                        gpgga: mask.gpgga,
                        gprmc: mask.gprmc,
                        gpvtg: false,
                        gphdt: mask.gphdt,
                    },
                });
            }
            if let Ok(pt) = self.phone_time.lock() {
                evs.extend(pt.replay_events());
            }
        }
        evs
    }

    /// Records a normalized wall-clock observation for one transport source and broadcasts it
    /// over `control.sock`. Never sets `CLOCK_REALTIME` or arbitrates across sources.
    #[allow(dead_code)]
    pub fn record_phone_time(&self, sample: PhoneTimeSample) {
        let evt = match self.phone_time.lock() {
            Ok(mut pt) => pt.record(sample),
            Err(_) => sample.to_event(),
        };
        cprx_life!(
            "PHONE_TIME",
            "source={:?} valid=true utc_ms={} utc_offset_min={:?} dst_offset_min={:?} uncertainty_ms={:?}",
            sample.source,
            sample.utc_ms,
            sample.utc_offset_min,
            sample.dst_offset_min,
            sample.uncertainty_ms
        );
        self.continuity_out.push(evt);
    }

    /// Invalidates a single phone-time source (e.g. RTCP TimeSync loss) and emits `valid: false`
    /// only if that source had previously reported a valid observation.
    #[allow(dead_code)]
    pub fn invalidate_phone_time_source(&self, source: TimeObservationSource) {
        let now_ms = log::mono_ms();
        let maybe_evt = self
            .phone_time
            .lock()
            .ok()
            .and_then(|mut pt| pt.invalidate_source(source, now_ms));
        if let Some(evt) = maybe_evt {
            cprx_life!("PHONE_TIME", "source={:?} valid=false", source);
            self.continuity_out.push(evt);
        }
    }

    /// Invalidates all active phone-time sources on CarPlay session teardown so downstream hosts
    /// never hold stale phone-time state after disconnect.
    pub fn clear_phone_time_on_session_end(&self) {
        let now_ms = log::mono_ms();
        let evs = self
            .phone_time
            .lock()
            .map(|mut pt| pt.invalidate_all(now_ms))
            .unwrap_or_default();
        for evt in evs {
            if let ContinuityEvent::TimeObservation { source, .. } = evt {
                cprx_life!(
                    "PHONE_TIME",
                    "source={:?} valid=false reason=session_ended",
                    source
                );
            }
            self.continuity_out.push(evt);
        }
    }

    /// Dumps the bounded 64 KiB flight recorder ring + counters to stderr, and when `emit_ipc` is
    /// true also publishes a bounded `ContinuityEvent::DiagDump` on `control.sock`.
    pub fn dump_diag(&self, emit_ipc: bool) {
        let (live_trims, live_xruns) = self
            .audio_mixer()
            .map(|m| {
                (
                    m.trim_count().min(u64::from(u32::MAX)) as u32,
                    m.xrun_count(),
                )
            })
            .unwrap_or((0, 0));
        log::dump_flight_recorder_to_stderr(live_trims, live_xruns);
        if emit_ipc {
            let snap = log::snapshot_diag(live_trims, live_xruns);
            self.continuity_out.push(ContinuityEvent::DiagDump {
                uptime_ms: snap.uptime_ms,
                errors: snap.errors,
                audio_trims: snap.audio_trims,
                alsa_xruns: snap.alsa_xruns,
                coex_watchdogs: snap.coex_watchdogs,
                sessions_connected: snap.sessions_connected,
                ring_bytes: snap.ring_bytes,
                truncated: snap.truncated,
                lines: snap.lines,
            });
        }
    }

    /// Always restores balanced Wi-Fi/BT coex (`wifi_priority=false`) and cancels any pending
    /// handoff delay or 8 s connect watchdog. Safe to call from any lifecycle exit or shutdown path.
    pub fn restore_bt_coex(&self, reason: &str) {
        if self.bt_coex.restore_unconditional(reason) {
            self.emit_radio_priority(false);
        }
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace).
    #[allow(dead_code)]
    pub fn set_bt_pairing_window(&self, active: bool) {
        if let Some(wifi_priority) = self.bt_coex.set_bt_pairing(active, &self.stop) {
            self.emit_radio_priority(wifi_priority);
        }
    }

    /// Enters or exits explicit pairing mode (`SetPairingMode`) with a bounded safety `timeout`:
    /// - On `active == true`: disconnects any live CarPlay session, holds off incoming Wi-Fi RTSP /
    ///   mDNS / BT reconnects from already-paired phones for `timeout`, clears cached `_carplay-ctrl`
    ///   peers, sends an mDNS goodbye, and restores balanced radio coex.
    /// - On `active == false`: releases the bounded pairing hold and resumes discovery if idle and
    ///   no pre-existing indefinite `user_disconnected` hold is active.
    pub fn set_pairing_mode_for(&self, active: bool, timeout: Duration) {
        if active {
            cprx_life!(
                "SET_PAIRING_MODE",
                "active=true timeout_s={} pairing_mode=true: suppressing CarPlay auto-reconnect",
                timeout.as_secs()
            );
            if let Some(wifi_priority) =
                self.bt_coex.set_explicit_pairing(true, timeout, &self.stop)
            {
                self.emit_radio_priority(wifi_priority);
            }
            // Record any currently active CarPlay peer as displaced BEFORE tearing down the
            // session so a premature `SetPairingMode(false)` (e.g. right after bare SSP Bonded=true)
            // cannot re-invite the old phone over mDNS and slam `BT_COEX: state=0` mid-SDP!
            let displaced_mac = if let Some((active_cid, active_ip)) = self.active_session_peer() {
                let mapped_mac = self.lookup_mac_for_controller(&active_cid);
                self.record_peer_disconnected(
                    mapped_mac.clone(),
                    Some(active_cid),
                    Some(active_ip),
                );
                mapped_mac
            } else {
                None
            };
            self.clear_ctrl_inviter_peers();
            self.send_mdns_goodbye();
            if self.session_ctl.is_active() {
                self.disconnect_cmd_active.store(true, Ordering::SeqCst);
            }
            self.session_ctl.disconnect_active();
            self.clear_bt_call_active();
            self.clear_carplay_incoming();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.enter_pairing_mode(timeout, displaced_mac);
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = displaced_mac;
        } else {
            cprx_life!("SET_PAIRING_MODE", "active=false");
            if let Some(wifi_priority) =
                self.bt_coex
                    .set_explicit_pairing(false, Duration::ZERO, &self.stop)
            {
                self.emit_radio_priority(wifi_priority);
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.exit_pairing_mode();
            }
            if !self.is_mdns_autoconnect_suppressed() {
                self.clear_ctrl_inviter_pause();
                #[cfg(target_os = "linux")]
                if self.can_advertise_mdns() && !self.has_suppressed_peers() {
                    self.boost_mdns_discovery();
                }
            }
        }
    }

    /// Emits a rate-limited (`>= 1 s`) `LIFE` telemetry line whenever an incoming RTSP/mDNS
    /// CarPlay auto-reconnect is refused during pairing mode or explicit user disconnect.
    pub fn log_reconnect_suppressed(&self, source: &str, peer: &str) {
        let should_log = self
            .last_suppress_log
            .lock()
            .map(|mut g| {
                let allow = g.is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
                if allow {
                    *g = Some(Instant::now());
                }
                allow
            })
            .unwrap_or(true);
        if should_log {
            if self.bt_coex.is_bt_pairing() {
                cprx_life!(
                    "PAIRING_MODE_SUPPRESS",
                    "pairing_mode=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else if self.is_call_hijack_deferred() {
                cprx_life!(
                    "CALL_HIJACK_DEFER",
                    "audio_output_ready=false bt_call_active=true: deferring CarPlay connect source={source} peer={peer}"
                );
            } else if self.is_user_disconnected() {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "user_disconnected=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "policy=peer_or_unpaired: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            }
        }
    }

    pub fn is_user_disconnected(&self) -> bool {
        self.user_disconnected.load(Ordering::Acquire)
    }

    pub fn is_audio_output_ready(&self) -> bool {
        self.audio_output_ready.load(Ordering::Acquire)
    }

    pub fn is_bt_call_active(&self) -> bool {
        self.bt_call_active.load(Ordering::Acquire)
    }

    /// Returns `true` when vehicle speakers/audio output are not ready (`!audio_output_ready`)
    /// AND Bluetooth iAP2 reported an active phone call (`bt_call_active`), deferring CarPlay
    /// Wi-Fi handoff (`ctrl_invite` / mDNS / incoming RTSP) so iOS keeps active call audio on
    /// handset/speakerphone instead of powered-off vehicle speakers.
    pub fn is_call_hijack_deferred(&self) -> bool {
        !self.is_audio_output_ready() && self.is_bt_call_active()
    }

    fn on_call_hijack_transition(&self, was_deferred: bool, reason: &str) {
        let now_deferred = self.is_call_hijack_deferred();
        if !was_deferred && now_deferred {
            cprx_life!(
                "CALL_HIJACK_DEFER",
                "reason={reason} audio_output_ready={} bt_call_active={}",
                self.is_audio_output_ready(),
                self.is_bt_call_active()
            );
        } else if was_deferred && !now_deferred {
            cprx_life!(
                "CALL_HIJACK_RELEASED",
                "reason={reason} audio_output_ready={} bt_call_active={}",
                self.is_audio_output_ready(),
                self.is_bt_call_active()
            );
            if !self.is_session_active() && !self.is_mdns_autoconnect_suppressed() {
                self.clear_ctrl_inviter_pause();
                self.boost_mdns_discovery();
            }
        }
    }

    /// Updates `audio_output_ready` from `ContinuityCommand::SetAudioOutputReady`.
    /// Immediately releases any deferred `ctrl_invite` / mDNS discovery when transitioning to ready.
    pub fn set_audio_output_ready(&self, ready: bool) {
        let was_deferred = self.is_call_hijack_deferred();
        let prev = self.audio_output_ready.swap(ready, Ordering::AcqRel);
        if prev != ready {
            cprx_life!(
                "AUDIO_OUTPUT_READY",
                "ready={ready} bt_call_active={}",
                self.is_bt_call_active()
            );
        }
        self.on_call_hijack_transition(was_deferred, "audio_output_ready");
    }

    /// Updates Bluetooth iAP2 active-call state (`0x4155 CallStateUpdate`).
    /// Defers `ctrl_invite` / mDNS while `!audio_output_ready && active`, and immediately
    /// releases handoff when the call transitions to inactive (`Disconnected`/`Disconnecting`).
    #[allow(dead_code)]
    pub fn set_bt_call_active(&self, active: bool) {
        let was_deferred = self.is_call_hijack_deferred();
        self.bt_call_active.store(active, Ordering::Release);
        self.on_call_hijack_transition(
            was_deferred,
            if active {
                "bt_call_active"
            } else {
                "bt_call_ended"
            },
        );
    }

    pub fn clear_bt_call_active(&self) {
        self.bt_call_active.store(false, Ordering::Release);
    }

    /// Clears Bluetooth active-call state when BT RFCOMM closes without a prior `0x4155 Disconnected`
    /// (e.g., peer walked out of BT range during an active call), releasing any deferred CarPlay
    /// handoff so future Wi-Fi reconnects or other paired phones are never wedged.
    #[allow(dead_code)]
    pub fn on_bt_rfcomm_closed(&self) {
        let was_deferred = self.is_call_hijack_deferred();
        self.bt_call_active.store(false, Ordering::Release);
        self.on_call_hijack_transition(was_deferred, "bt_rfcomm_closed");
    }

    /// Returns `true` when `_carplay-ctrl` auto-invites, incoming RTSP auto-reconnects, and
    /// `bt_coex_state=0` must be suppressed (either while a bounded pairing window is active OR
    /// indefinitely after an explicit user `DisconnectSession` / `ForgetDevice` / `ClearPairings`).
    pub fn is_mdns_autoconnect_suppressed(&self) -> bool {
        self.bt_coex.is_bt_pairing() || self.is_user_disconnected()
    }

    /// Arms indefinite explicit user-disconnect suppression (never expires after 25 s).
    /// Cleared only by `ConnectSession`, fresh BT iAP2 `WifiCredentialsSent`, or daemon restart.
    pub fn set_user_disconnected(&self, active: bool) {
        self.user_disconnected.store(active, Ordering::Release);
    }

    pub fn clear_mdns_autoconnect_suppression(&self) {
        self.user_disconnected.store(false, Ordering::Release);
    }

    /// Coordinates Wi-Fi/BT radio handoff when mDNS discovers a `_carplay-ctrl._tcp` peer.
    ///
    /// While `post_wifi_creds` is actively awaiting BT RFCOMM close / ACL `LMP_DETACH`
    /// (`is_post_creds_detach_in_flight()`), defers `enter_wifi_coex_off("mdns_ctrl_found")`
    /// and skips firing a duplicate async `Device1.Disconnect()` so `bt_coex_state=1` stays
    /// enabled until `LMP_DETACH` finishes cleanly (still pausing BT paging for 6 s so outbound
    /// pages do not race the incoming Wi-Fi CarPlay invite).
    #[allow(dead_code)]
    pub fn prepare_mdns_ctrl_handoff(
        self: &Arc<Self>,
        peer: &CarPlayCtrlPeer,
    ) -> MdnsCtrlHandoffAction {
        self.pause_bt_paging(Duration::from_secs(6));
        if self.is_post_creds_detach_in_flight() {
            let should_log = self
                .last_detach_defer_log
                .lock()
                .map(|mut g| {
                    let allow = g.is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
                    if allow {
                        *g = Some(Instant::now());
                    }
                    allow
                })
                .unwrap_or(true);
            if should_log {
                let safe_peer: String = peer
                    .instance
                    .chars()
                    .take(64)
                    .map(|c| if c.is_ascii_graphic() { c } else { '.' })
                    .collect();
                cprx_life!(
                    "MDNS_CTRL_BT_HANDOFF_DEFERRED",
                    "peer={safe_peer} reason=post_wifi_creds_detach_in_flight"
                );
            }
            return MdnsCtrlHandoffAction {
                deferred_for_post_creds_detach: true,
                bt_acl_disconnect_dispatched: None,
            };
        }
        // Phone is live on Wi-Fi -> release BT ACL once per 5 s while session is still
        // connecting so 2.4 GHz radio is 100% clear for RTSP/Screen (with automatic 6 s
        // paging recovery if RTSP never reaches RECORD). Target the matched peer MAC when
        // known (or skip blind None disconnect while another peer is suppressed) so we
        // never tear down an unrelated phone's BT ACL!
        self.enter_wifi_coex_off("mdns_ctrl_found");
        let mut bt_acl_disconnect_dispatched = None;
        if self.cfg.bt_disable_on_iap2 {
            let disc_mac = peer
                .bt_id
                .as_deref()
                .and_then(parse_mac)
                .map(|b| format_mac(&b))
                .or_else(|| self.active_connect_target_bt_mac());
            if disc_mac.is_some() || !self.has_suppressed_peers() {
                let should_disc = self
                    .last_ctrl_bt_disc
                    .lock()
                    .map(|mut last| {
                        let allow = last.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                        if allow {
                            *last = Some(Instant::now());
                        }
                        allow
                    })
                    .unwrap_or(false);
                if should_disc {
                    self.disconnect_bt_acl_keep_cache(disc_mac.clone());
                    bt_acl_disconnect_dispatched = Some(disc_mac);
                }
            }
        }
        MdnsCtrlHandoffAction {
            deferred_for_post_creds_detach: false,
            bt_acl_disconnect_dispatched,
        }
    }

    /// Immediately sets `wifi_priority=true` (if not already set), emits `RadioPriority`, and arms
    /// an 8 s connect watchdog that automatically restores `wifi_priority=false` if RTSP never
    /// reaches `RECORD`. Defers cleanly (without mutating `bt_coex` or bumping its generation)
    /// while `post_wifi_creds` is actively awaiting BT ACL `LMP_DETACH`.
    pub fn enter_wifi_coex_off(self: &Arc<Self>, reason: &str) {
        if self.is_post_creds_detach_in_flight() {
            cprx_life!(
                "BT_COEX_DEFERRED",
                "reason={reason} detail=post_wifi_creds_detach_in_flight"
            );
            return;
        }
        let (wd_gen_opt, transitioned) =
            self.bt_coex
                .enter_off_if_needed(reason, &self.stop, || self.session_ctl.is_active());
        if transitioned {
            self.emit_radio_priority(true);
        }
        let Some(my_gen) = wd_gen_opt else {
            return;
        };
        let st_wd = Arc::clone(self);
        if let Err(e) = thread::Builder::new()
            .name("cprx-coex-wd".into())
            .spawn(move || {
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(200));
                    if st_wd.stop.load(Ordering::SeqCst)
                        || st_wd.bt_coex.current_gen() != my_gen
                        || st_wd.session_ctl.is_active()
                    {
                        return;
                    }
                }
                if st_wd
                    .bt_coex
                    .restore_if_gen(my_gen, "connect_watchdog", || st_wd.session_ctl.is_active())
                {
                    log::inc_coex_watchdog();
                    st_wd.emit_radio_priority(false);
                }
            })
        {
            cprx_err!("spawn cprx-coex-wd thread failed: {e}");
            if self
                .bt_coex
                .restore_if_gen(my_gen, "watchdog_spawn_failed", || {
                    self.session_ctl.is_active()
                })
            {
                self.emit_radio_priority(false);
            }
        }
    }

    fn is_session_active(&self) -> bool {
        #[cfg(test)]
        if self.mock_session_active.load(Ordering::Acquire) {
            return true;
        }
        self.session_ctl.is_active()
    }

    /// Applies `BT_COEX: state=0` (`wifi_priority=true`) for `my_gen` immediately after
    /// `PostCredsDetachGuard` drops — including when an RTSP session already completed
    /// `pair_verify_ok` (`session_ctl.is_active() == true`) while `LMP_DETACH` was in flight and
    /// deferred `enter_wifi_coex_off("pair_verify_ok")`.
    ///
    /// Returns `true` iff the caller should run the 8 s connect watchdog (i.e. `wifi_priority` is
    /// now `true` under `my_gen` and no RTSP session is installed yet).
    pub(crate) fn apply_post_creds_coex_off(&self, my_gen: u32) -> bool {
        if self.stop.load(Ordering::SeqCst)
            || self.bt_coex.current_gen() != my_gen
            || self.is_post_creds_detach_in_flight()
        {
            return false;
        }
        let (run_wd, transitioned) =
            self.bt_coex
                .set_off_for_handoff(my_gen, "post_wifi_creds", &self.stop, || {
                    self.is_session_active()
                });
        if transitioned {
            self.emit_radio_priority(true);
        }
        run_wd
    }

    /// Completes the post-`WifiCredentialsSent` transition to `wifi_priority=true`
    /// (`BT_COEX: state=0`) and immediately re-boosts mDNS discovery into the now-clear wireless
    /// radio when idle and not autoconnect-suppressed (so discovery never waits on a stale
    /// pre-coex burst that expired while Bluetooth coex was still active).
    pub(crate) fn finish_post_creds_coex_off(&self, my_gen: u32) -> bool {
        if !self.apply_post_creds_coex_off(my_gen) {
            return false;
        }
        if !self.is_session_active() && !self.is_mdns_autoconnect_suppressed() {
            self.boost_mdns_discovery();
        }
        true
    }

    /// Scheduled right after BT iAP2 `WifiCredentialsSent`:
    /// 1) Immediately pauses BT paging (`45 s` unpaired / `20 s` paired, guarded against same-MAC
    ///    `Device1.Connected` reset) + boosts mDNS discovery + arms `post_creds_rfcomm`.
    /// 2) Waits directly for `cprx-iap2-bt` to close RFCOMM (`BtStatusEvent::RfcommClosed`, bounded
    ///    by `POST_WIFI_CREDS_CLOSE_WAIT_CAP = 550 ms`), eliminating blind sleep coupling.
    /// 3) Synchronously disconnects BT ACL and waits up to `POST_WIFI_DISCONNECT_WAIT` (`3,000 ms`,
    ///    returning immediately once `Device1.Connected=false`) while `bt_coex_state=1` is still
    ///    active so `LMP_DETACH` finishes cleanly over the air. Holds `PostCredsDetachGuard`
    ///    across RFCOMM close + `LMP_DETACH` so early `mdns_ctrl_found` / `rtsp_accept` /
    ///    `pair_verify_ok` events never prematurely cut `bt_coex_state=0` or fire a duplicate
    ///    `Device1.Disconnect()`.
    /// 4) Immediately AFTER `PostCredsDetachGuard` drops, applies `wifi_priority=true`
    ///    (`bt_coex_state=0` / `RadioPriority { wifi_priority: true }`), EVEN IF RTSP already
    ///    passed `pair_verify_ok` (`session_ctl.is_active() == true`) while detach was in flight.
    /// 5) When no RTSP session is installed yet, guards with a `10 s` connect watchdog restoring
    ///    `wifi_priority=false` calmly if RTSP never opens (without waking BT paging).
    #[allow(dead_code)]
    pub fn schedule_post_creds_handoff(self: &Arc<Self>, peer_mac: Option<String>) {
        // Fresh BT iAP2 WifiCredentialsSent clears any prior DisconnectSession / pairing suppression,
        // EXCEPT if an explicit connect_target is pinned to a *different* phone outside pairing mode
        // (defense-in-depth against a displaced phone hijacking a targeted 2-phone switch!).
        let norm_mac = peer_mac
            .as_deref()
            .and_then(parse_mac)
            .map(|b| format_mac(&b));
        let in_pairing = self.bt_coex.is_bt_pairing();
        let mapped_cid = norm_mac
            .as_deref()
            .and_then(|m| self.lookup_controller_for_mac(m));
        let rejected_target = {
            let Ok(mut policy) = self.peer_access.lock() else {
                return;
            };
            policy.prune_expired();
            if !in_pairing
                && let Some(ref m) = norm_mac
                && let Some(target) = policy.active_connect_target()
                && target.bt_mac != *m
            {
                Some((m.clone(), target.bt_mac.clone()))
            } else {
                if let Some(ref m) = norm_mac {
                    policy.release_peer(Some(m), mapped_cid.as_deref());
                    policy.connect_target = Some(ConnectTarget {
                        bt_mac: m.clone(),
                        deadline: Instant::now() + CONNECT_TARGET_WINDOW,
                        wifi_creds_sent: true,
                    });
                }
                policy.bt_handoff_auth_until = Some(Instant::now() + BT_HANDOFF_AUTH_WINDOW);
                None
            }
        };
        if let Some((m, target_mac)) = rejected_target {
            cprx_life!(
                "BT_PEER_MISMATCH_IGNORED",
                "peer_mac={m} target_mac={target_mac} source=wifi_creds_sent"
            );
            return;
        }
        let is_hap_paired = mapped_cid.is_some();
        let pause_dur = post_creds_paging_pause_duration(is_hap_paired);
        self.clear_mdns_autoconnect_suppression();
        self.disconnect_cmd_active.store(false, Ordering::SeqCst);
        self.bt_coex.clear_bt_pairing_for_handoff();
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_explicit_pairing_mode_for_handoff(norm_mac.as_deref());
        }
        self.pause_bt_paging_post_creds(norm_mac.as_deref(), pause_dur);
        self.boost_mdns_discovery();
        let my_gen = self.bt_coex.allocate_handoff_gen();
        self.post_creds_rfcomm.arm(my_gen);
        let detach_guard = self
            .has_bt_acl_disconnect_ctl()
            .then(|| self.acquire_post_creds_detach_guard());
        let st = Arc::clone(self);
        if let Err(e) = thread::Builder::new()
            .name("cprx-coex-handoff".into())
            .spawn(move || {
                let _rfcomm_closed = st.post_creds_rfcomm.wait_until_closed(
                    my_gen,
                    cprx_iap2::rfcomm_runner::POST_WIFI_CREDS_CLOSE_WAIT_CAP,
                    || {
                        st.stop.load(Ordering::SeqCst)
                            || st.bt_coex.current_gen() != my_gen
                            || st.is_session_active()
                    },
                );
                if st.stop.load(Ordering::SeqCst) || st.bt_coex.current_gen() != my_gen {
                    return;
                }
                if st.is_session_active() {
                    drop(detach_guard);
                    let _ = st.apply_post_creds_coex_off(my_gen);
                    return;
                }
                // Synchronously finish BT ACL disconnect (`LMP_DETACH`) BEFORE dropping BT coex!
                st.disconnect_bt_acl_sync_keep_cache(
                    peer_mac,
                    cprx_iap2::bluez::POST_WIFI_DISCONNECT_WAIT,
                );
                drop(detach_guard);
                if !st.finish_post_creds_coex_off(my_gen) {
                    return;
                }
                for _ in 0..POST_CREDS_CONNECT_WATCHDOG_TICKS {
                    thread::sleep(Duration::from_millis(200));
                    if st.stop.load(Ordering::SeqCst)
                        || st.bt_coex.current_gen() != my_gen
                        || st.is_session_active()
                    {
                        return;
                    }
                }
                if st
                    .bt_coex
                    .restore_if_gen(my_gen, "connect_watchdog", || st.is_session_active())
                {
                    log::inc_coex_watchdog();
                    st.emit_radio_priority(false);
                }
            })
        {
            cprx_err!("spawn cprx-coex-handoff thread failed: {e}");
            if self
                .bt_coex
                .restore_if_gen(my_gen, "handoff_spawn_failed", || {
                    self.session_ctl.is_active()
                })
            {
                self.emit_radio_priority(false);
            }
        }
    }

    pub fn set_audio_mixer(&self, mixer: AudioMixerHandle) {
        if let Ok(gain_db) = self.nav_gain_db.lock()
            && *gain_db != 0.0
        {
            mixer.set_nav_gain_db(*gain_db);
        }
        if let Ok(split) = self.nav_split.lock() {
            mixer.set_nav_split(split.0, split.1);
        }
        if let Ok(mut g) = self.audio_mixer.lock() {
            *g = Some(mixer);
        }
    }

    pub fn audio_mixer(&self) -> Option<AudioMixerHandle> {
        self.audio_mixer.lock().ok().and_then(|g| g.clone())
    }

    pub fn request_keyframe(&self) {
        if let Ok(g) = self.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.request_sps_pps_prepend();
        }
        if let Some(tx) = self.session_ctl.event_sender()
            && !tx.send_force_keyframe(DISPLAY_MAIN_UUID)
        {
            cprx_err!("REQUEST_KEYFRAME_DROP: reverse event channel closed");
        }
    }

    pub fn handle_continuity_command(self: &Arc<Self>, cmd: ContinuityCommand) {
        continuity::handle_continuity_command(self, cmd);
    }
}
