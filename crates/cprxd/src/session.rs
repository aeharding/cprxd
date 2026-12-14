// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

use crate::config::{AcHomeMode, BtCoexMode, EnvConfig, KnobMode};
use crate::ipc::{
    CallDirection, CallStatus, CarPlayCallState, CarPlayHidAction, CarPlayManeuverType,
    CarPlayRouteGuidance, CarPlayRouteState, ContinuityCommand, ContinuityEvent, ControlServer,
    DistanceUnits, Entity, HidInputMode, ModeStateSnapshot, ModeTransferType, NmeaSentenceMask,
    PhoneTimeSample, ResourceConstraint, SpeechMode, SpeechState, TimeObservationSource,
};
use crate::log;
use crate::oem_icons::{ValidatedOemIcon, load_oem_icon_file, load_oem_icons_from_dir_with_errors};
use crate::{airplay_features_for_config, cprx_err, cprx_info, cprx_life};
use cprx_hap::store::PairingStore;
use cprx_hid::descriptors::{
    DISPLAY_MAIN_UUID, HID_AC_HOME_UUID, HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID,
    HID_TOUCH_UUID, KnobProfile,
};
use cprx_hid::hid_bridge::HidOutputSink;
use cprx_hid::pll::VideoFramePll;
use cprx_iap2::bt_cache::clear_bt_last;
use cprx_iap2::control::{
    Iap2ControlSession, Iap2Event, Iap2SessionConfig, Iap2TransportMode, LocationMask,
};
use cprx_media::mixer::{AudioMixerHandle, MixerCallbacks};
use cprx_media::rtp_audio::{RtpAudioStreamConfig, RtpAudioStreamHandle, spawn_rtp_audio_stream};
use cprx_media::screen::{ScreenStreamConfig, ScreenStreamHandle, spawn_screen_receiver};
use cprx_rtsp::bplist;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::events::{EventPriority, ReverseEventSender};
use cprx_rtsp::info::{AccessoryInfoConfig, OemIconInfo, build_info_plist};
use cprx_rtsp::rtsp_wire::SessionLivenessSnapshot;
use cprx_rtsp::server::{
    ActiveSessionControl, AudioStreamSetup, RtspCallbacks, WireModesState, build_change_modes_plist,
};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Thread-safe outbound Continuity event queue flushed by the Continuity IPC worker thread.
#[derive(Clone, Default)]
pub struct ContinuityOutbox {
    queue: Arc<Mutex<VecDeque<ContinuityEvent>>>,
}

impl ContinuityOutbox {
    pub fn push(&self, evt: ContinuityEvent) {
        if let Ok(mut q) = self.queue.lock() {
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(evt);
        }
    }

    pub fn drain_all(&self) -> Vec<ContinuityEvent> {
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }
}

type InfoCacheEntry = ((bool, String, String, String, u32), Vec<u8>);

pub const DEFAULT_PAIRING_MODE_TIMEOUT: Duration = Duration::from_secs(180);

struct BtCoexInner {
    mode: BtCoexMode,
    discovered_path: Option<std::path::PathBuf>,
    wifi_priority: bool,
    gen_id: u32,
    adapter_pairing: bool,
    explicit_pairing_until: Option<Instant>,
    session_live: bool,
}

impl BtCoexInner {
    fn is_pairing_active(&self) -> bool {
        self.adapter_pairing
            || self
                .explicit_pairing_until
                .is_some_and(|until| Instant::now() < until)
    }

    /// Applies hardware sysfs write when configured (`Auto` or `Explicit`), or performs a pure
    /// logical transition when `BtCoexMode::None` (delegating hardware coex to the host supervisor
    /// via `ContinuityEvent::RadioPriority`).
    fn apply_sysfs(&mut self, wifi_priority: bool) -> &'static str {
        let val = if wifi_priority { "0\n" } else { "1\n" };
        match &self.mode {
            BtCoexMode::None => "delegated",
            BtCoexMode::Explicit(p) => {
                let _ = std::fs::write(p, val);
                "explicit"
            }
            BtCoexMode::Auto => {
                if self.discovered_path.is_none() {
                    self.discovered_path = discover_wl12xx_bt_coex_path();
                }
                if let Some(ref p) = self.discovered_path {
                    let _ = std::fs::write(p, val);
                    "auto_sysfs"
                } else {
                    "auto_virtual"
                }
            }
        }
    }
}

/// Lock-serialized controller for Wi-Fi/BT TDM coex (`--bt-coex-path=auto|none|<path>`).
/// Keeping `(mode, discovered_path, wifi_priority, gen_id, bt_pairing, session_live)` behind one
/// `Mutex` eliminates every watchdog/session_live/bt_pairing/shutdown TOCTOU race and guarantees
/// `bt_coex_state=1` / `RadioPriority { wifi_priority: false }` is always restored during
/// *Pair Phone*, disconnect, timeout, or daemon exit.
pub(crate) struct BtCoexController {
    inner: Mutex<BtCoexInner>,
}

impl BtCoexController {
    fn new(mode: BtCoexMode) -> Self {
        let discovered_path = match mode {
            BtCoexMode::Auto => discover_wl12xx_bt_coex_path(),
            BtCoexMode::None | BtCoexMode::Explicit(_) => None,
        };
        Self {
            inner: Mutex::new(BtCoexInner {
                mode,
                discovered_path,
                wifi_priority: false,
                gen_id: 0,
                adapter_pairing: false,
                explicit_pairing_until: None,
                session_live: false,
            }),
        }
    }

    #[cfg(test)]
    fn with_path(path: std::path::PathBuf) -> Self {
        Self::new(BtCoexMode::Explicit(path))
    }

    fn current_gen(&self) -> u32 {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).gen_id
    }

    fn is_bt_pairing(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_pairing_active()
    }

    fn is_wifi_priority(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .wifi_priority
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace):
    /// - Entering pairing immediately restores balanced coex (`wifi_priority=false`) and cancels
    ///   any pending handoff.
    /// - Leaving pairing re-applies `wifi_priority=true` ONLY if no explicit `SetPairingMode` is
    ///   active and a CarPlay session is still live.
    ///
    /// Returns `Some(new_wifi_priority)` whenever logical radio priority changed.
    fn set_bt_pairing(&self, active: bool, stop: &AtomicBool) -> Option<bool> {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.adapter_pairing = active;
        if active {
            st.gen_id = st.gen_id.wrapping_add(1);
            if st.wifi_priority {
                st.wifi_priority = false;
                let mode_tag = st.apply_sysfs(false);
                cprx_life!(
                    "BT_COEX",
                    "state=1 wifi_priority=false reason=bt_pairing mode={mode_tag}"
                );
                return Some(false);
            }
        } else if !st.is_pairing_active()
            && st.session_live
            && !st.wifi_priority
            && !stop.load(Ordering::SeqCst)
        {
            st.wifi_priority = true;
            let mode_tag = st.apply_sysfs(true);
            cprx_life!(
                "BT_COEX",
                "state=0 wifi_priority=true reason=bt_pairing_end mode={mode_tag}"
            );
            return Some(true);
        }
        None
    }

    /// Updates explicit IPC `SetPairingMode` with a bounded safety `timeout` so a crashed client
    /// can never strand `cprxd` permanently in pairing mode.
    fn set_explicit_pairing(
        &self,
        active: bool,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Option<bool> {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if active {
            st.explicit_pairing_until = Some(Instant::now() + timeout);
            st.gen_id = st.gen_id.wrapping_add(1);
            if st.wifi_priority {
                st.wifi_priority = false;
                let mode_tag = st.apply_sysfs(false);
                cprx_life!(
                    "BT_COEX",
                    "state=1 wifi_priority=false reason=bt_pairing mode={mode_tag}"
                );
                return Some(false);
            }
        } else {
            st.explicit_pairing_until = None;
            if !st.is_pairing_active()
                && st.session_live
                && !st.wifi_priority
                && !stop.load(Ordering::SeqCst)
            {
                st.wifi_priority = true;
                let mode_tag = st.apply_sysfs(true);
                cprx_life!(
                    "BT_COEX",
                    "state=0 wifi_priority=true reason=bt_pairing_end mode={mode_tag}"
                );
                return Some(true);
            }
        }
        None
    }

    fn clear_bt_pairing_for_handoff(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.adapter_pairing = false;
        st.explicit_pairing_until = None;
    }

    fn allocate_handoff_gen(&self) -> u32 {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.gen_id = st.gen_id.wrapping_add(1);
        st.gen_id
    }

    /// Sets `wifi_priority=true` under `expected_gen`. Returns `(run_watchdog, transitioned)`:
    /// - `run_watchdog == true` whenever `wifi_priority` is now `true` under `expected_gen`
    ///   (including if it was already `true`), so an overlapping handoff never orphans the 8 s watchdog.
    /// - `transitioned == true` ONLY on an actual `false -> true` edge (triggers `RadioPriority`).
    fn set_off_for_handoff(
        &self,
        expected_gen: u32,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (bool, bool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst)
            || st.is_pairing_active()
            || st.gen_id != expected_gen
            || is_active()
        {
            return (false, false);
        }
        if st.wifi_priority {
            return (true, false);
        }
        st.wifi_priority = true;
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode={mode_tag}"
        );
        (true, true)
    }

    /// Immediately sets `wifi_priority=true` ONLY on an actual `false -> true` transition (never
    /// disturbing an active connect watchdog if already `true`, and never while a BT pairing window
    /// is open). Returns `(watchdog_gen_opt, transitioned_to_true)`.
    fn enter_off_if_needed(
        &self,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (Option<u32>, bool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) || st.is_pairing_active() || st.wifi_priority {
            return (None, false);
        }
        st.wifi_priority = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode={mode_tag}"
        );
        let wd_gen = if is_active() { None } else { Some(st.gen_id) };
        (wd_gen, true)
    }

    /// Atomically supersedes every pending connect watchdog and ensures `wifi_priority=true` for a
    /// live CarPlay session. Returns `true` if logical state transitioned `false -> true`.
    fn enter_session_live(&self, stop: &AtomicBool) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        if stop.load(Ordering::SeqCst) || st.is_pairing_active() || st.wifi_priority {
            return false;
        }
        st.wifi_priority = true;
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason=session_live mode={mode_tag}"
        );
        true
    }

    /// Restores `wifi_priority=false` ONLY if `expected_gen` is still current AND no CarPlay session
    /// is active — checked atomically inside the mutex with zero TOCTOU window.
    fn restore_if_gen(
        &self,
        expected_gen: u32,
        reason: &str,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if st.gen_id != expected_gen || is_active() {
            return false;
        }
        if st.wifi_priority {
            st.wifi_priority = false;
            st.gen_id = st.gen_id.wrapping_add(1);
            let mode_tag = st.apply_sysfs(false);
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode={mode_tag}"
            );
            true
        } else {
            false
        }
    }

    /// Unconditionally cancels all pending watchdogs and restores `wifi_priority=false` if set.
    fn restore_unconditional(&self, reason: &str) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = false;
        st.gen_id = st.gen_id.wrapping_add(1);
        if st.wifi_priority {
            st.wifi_priority = false;
            let mode_tag = st.apply_sysfs(false);
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode={mode_tag}"
            );
            true
        } else {
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn discover_wl12xx_bt_coex_path() -> Option<std::path::PathBuf> {
    if let Ok(entries) = std::fs::read_dir("/sys/bus/platform/devices") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("wl12xx")
            {
                let p = entry.path().join("bt_coex_state");
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }
    if let Ok(sdio_devs) = std::fs::read_dir("/sys/bus/sdio/devices") {
        for dev in sdio_devs.flatten() {
            if let Ok(children) = std::fs::read_dir(dev.path()) {
                for child in children.flatten() {
                    if let Some(name) = child.file_name().to_str()
                        && name.starts_with("wl12xx")
                    {
                        let p = child.path().join("bt_coex_state");
                        if p.exists() {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn discover_wl12xx_bt_coex_path() -> Option<std::path::PathBuf> {
    None
}

/// Per-source normalized phone-time observation cache (signals, not decisions).
/// Tracks each protocol transport independently, replays active observations to newly accepted
/// `control.sock` clients in deterministic order, and emits `valid: false` on teardown.
#[derive(Default)]
struct PhoneTimeTracker {
    latest: BTreeMap<TimeObservationSource, PhoneTimeSample>,
}

impl PhoneTimeTracker {
    #[allow(dead_code)]
    fn record(&mut self, sample: PhoneTimeSample) -> ContinuityEvent {
        self.latest.insert(sample.source, sample);
        sample.to_event()
    }

    fn replay_events(&self) -> Vec<ContinuityEvent> {
        self.latest
            .values()
            .copied()
            .map(PhoneTimeSample::to_event)
            .collect()
    }

    #[allow(dead_code)]
    fn invalidate_source(
        &mut self,
        source: TimeObservationSource,
        observed_mono_ms: u64,
    ) -> Option<ContinuityEvent> {
        self.latest
            .remove(&source)
            .map(|_| ContinuityEvent::time_observation_invalid(source, observed_mono_ms))
    }

    fn invalidate_all(&mut self, observed_mono_ms: u64) -> Vec<ContinuityEvent> {
        let active_sources: Vec<TimeObservationSource> = self.latest.keys().copied().collect();
        self.latest.clear();
        active_sources
            .into_iter()
            .map(|source| ContinuityEvent::time_observation_invalid(source, observed_mono_ms))
            .collect()
    }
}

const HID_WARN_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
struct HidLogLimits {
    last_parse_err: Option<Instant>,
    suppressed_parse_errs: u32,
    last_drop_no_session: Option<Instant>,
    suppressed_drops: u32,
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
    pub oem_label: Mutex<String>,
    pub oem_icons: Mutex<Vec<ValidatedOemIcon>>,
    pub oem_icons_gen: AtomicU32,
    pub info_cache: Mutex<Option<InfoCacheEntry>>,
    pub location_active: AtomicBool,
    pub location_mask: Mutex<LocationMask>,
    pub pll: Arc<VideoFramePll>,
    pub hid_session_reset: AtomicBool,
    hid_first_touch: AtomicBool,
    hid_first_knob: AtomicBool,
    hid_log_limits: Mutex<HidLogLimits>,
    pub screen_handle: Mutex<Option<ScreenStreamHandle>>,
    pub audio_mixer: Mutex<Option<AudioMixerHandle>>,
    pub audio_streams: Mutex<Vec<RtpAudioStreamHandle>>,
    pub session_ctl: ActiveSessionControl,
    pub session_gen: AtomicU32,
    pub continuity_out: ContinuityOutbox,
    pub store: Arc<Mutex<PairingStore>>,
    #[cfg(target_os = "linux")]
    pub mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    pub ctrl_inviter: Mutex<Option<CarPlayCtrlInviter>>,
    pub bt_coex: BtCoexController,
    disconnect_cmd_active: AtomicBool,
    user_disconnected: AtomicBool,
    last_suppress_log: Mutex<Option<Instant>>,
    live_device_name: Mutex<Option<String>>,
    phone_time: Mutex<PhoneTimeTracker>,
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
        Arc::new(Self {
            cfg,
            stop,
            wifi_mac_upper: Mutex::new(wifi_mac_upper),
            wifi_bssid: Mutex::new(wifi_bssid),
            bt_mac_upper: Mutex::new(bt_mac_upper),
            bt_mac_bytes: Mutex::new(bt_mac_bytes),
            night_mode: AtomicBool::new(false),
            nav_gain_db: Mutex::new(0.0),
            oem_label: Mutex::new(oem_label),
            oem_icons: Mutex::new(Vec::new()),
            oem_icons_gen: AtomicU32::new(0),
            info_cache: Mutex::new(None),
            location_active: AtomicBool::new(false),
            location_mask: Mutex::new(LocationMask::default()),
            pll: Arc::new(VideoFramePll::new()),
            hid_session_reset: AtomicBool::new(false),
            hid_first_touch: AtomicBool::new(false),
            hid_first_knob: AtomicBool::new(false),
            hid_log_limits: Mutex::new(HidLogLimits::default()),
            screen_handle: Mutex::new(None),
            audio_mixer: Mutex::new(None),
            audio_streams: Mutex::new(Vec::new()),
            session_ctl,
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::default(),
            store,
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            ctrl_inviter: Mutex::new(None),
            bt_coex: BtCoexController::new(coex_mode),
            disconnect_cmd_active: AtomicBool::new(false),
            user_disconnected: AtomicBool::new(false),
            last_suppress_log: Mutex::new(None),
            live_device_name: Mutex::new(None),
            phone_time: Mutex::new(PhoneTimeTracker::default()),
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            bt_ctl: Mutex::new(None),
        })
    }

    pub fn reset_hid_session_flags(&self) {
        self.hid_first_touch.store(false, Ordering::Release);
        self.hid_first_knob.store(false, Ordering::Release);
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

    #[cfg(target_os = "linux")]
    pub fn boost_mdns_discovery(&self) {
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

    #[allow(dead_code)]
    pub fn disconnect_bt_acl_keep_cache(&self) {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if self.cfg.bt_disable_on_iap2
            && let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.request_disconnect(None, false);
        }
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
                let res = ctl.disconnect_and_wait(peer_mac, false, timeout);
                if let Some(err) = res.error {
                    cprx_err!(
                        "BT_ACL_DISCONNECT: reason=post_wifi_creds peer={:?} confirmed={} elapsed_ms={} err={err}",
                        res.peer_mac,
                        res.confirmed,
                        res.elapsed_ms
                    );
                } else {
                    cprx_life!(
                        "BT_ACL_DISCONNECT",
                        "reason=post_wifi_creds peer={:?} confirmed={} elapsed_ms={}",
                        res.peer_mac,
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

    fn initial_control_events_inner(&self, session_active: bool) -> Vec<ContinuityEvent> {
        let mut evs = vec![ContinuityEvent::RadioPriority {
            wifi_priority: self.bt_coex.is_wifi_priority(),
        }];
        if session_active {
            let device_name = self.live_device_name.lock().ok().and_then(|g| g.clone());
            evs.push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
            });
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
        let live_trims = self
            .audio_mixer()
            .map(|m| m.trim_count().min(u64::from(u32::MAX)) as u32)
            .unwrap_or(0);
        log::dump_flight_recorder_to_stderr(live_trims);
        if emit_ipc {
            let snap = log::snapshot_diag(live_trims);
            self.continuity_out.push(ContinuityEvent::DiagDump {
                uptime_ms: snap.uptime_ms,
                errors: snap.errors,
                audio_trims: snap.audio_trims,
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
            self.clear_ctrl_inviter_peers();
            self.send_mdns_goodbye();
            if self.session_ctl.is_active() {
                self.disconnect_cmd_active.store(true, Ordering::SeqCst);
            }
            self.session_ctl.disconnect_active();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.enter_pairing_mode(timeout);
            }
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
                if !self.session_ctl.is_active() {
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
            } else {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "user_disconnected=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            }
        }
    }

    pub fn is_user_disconnected(&self) -> bool {
        self.user_disconnected.load(Ordering::Acquire)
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

    /// Immediately sets `wifi_priority=true` (if not already set), emits `RadioPriority`, and arms
    /// an 8 s connect watchdog that automatically restores `wifi_priority=false` if RTSP never
    /// reaches `RECORD`.
    pub fn enter_wifi_coex_off(self: &Arc<Self>, reason: &str) {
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
        if thread::Builder::new()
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
            .is_err()
            && self
                .bt_coex
                .restore_if_gen(my_gen, "watchdog_spawn_failed", || {
                    self.session_ctl.is_active()
                })
        {
            self.emit_radio_priority(false);
        }
    }

    /// Scheduled right after BT iAP2 `WifiCredentialsSent`:
    /// 1) Immediately pauses BT paging 8 s + boosts mDNS discovery.
    /// 2) After 280 ms (once iOS `carkitd` finishes absorbing `0x5703` and RFCOMM closes),
    ///    synchronously disconnects BT ACL and waits up to 400 ms for `Device1.Connected=false`
    ///    while `bt_coex_state=1` is still active so `LMP_DETACH` finishes cleanly over the air.
    /// 3) Only AFTER BT ACL disconnect completes, requests `wifi_priority=true` (`bt_coex_state=0` /
    ///    `RadioPriority { wifi_priority: true }`) BEFORE Wi-Fi join / DHCP / mDNS / RTSP.
    /// 4) Guards with an 8 s connect watchdog restoring `wifi_priority=false` if RTSP never opens
    ///    (including if `wifi_priority` was already `true` or if thread spawn fails).
    #[allow(dead_code)]
    pub fn schedule_post_creds_handoff(self: &Arc<Self>, peer_mac: Option<String>) {
        // Fresh BT iAP2 WifiCredentialsSent clears any prior DisconnectSession / pairing suppression!
        self.clear_mdns_autoconnect_suppression();
        self.disconnect_cmd_active.store(false, Ordering::SeqCst);
        self.bt_coex.clear_bt_pairing_for_handoff();
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.clear_explicit_pairing_mode();
        }
        self.pause_bt_paging(Duration::from_secs(8));
        #[cfg(target_os = "linux")]
        self.boost_mdns_discovery();
        let my_gen = self.bt_coex.allocate_handoff_gen();
        let st = Arc::clone(self);
        if thread::Builder::new()
            .name("cprx-coex-handoff".into())
            .spawn(move || {
                for _ in 0..7 {
                    thread::sleep(Duration::from_millis(40));
                    if st.stop.load(Ordering::SeqCst)
                        || st.bt_coex.current_gen() != my_gen
                        || st.session_ctl.is_active()
                    {
                        return;
                    }
                }
                if st.stop.load(Ordering::SeqCst)
                    || st.bt_coex.current_gen() != my_gen
                    || st.session_ctl.is_active()
                {
                    return;
                }
                // Synchronously finish BT ACL disconnect (`LMP_DETACH`) BEFORE dropping BT coex!
                st.disconnect_bt_acl_sync_keep_cache(
                    peer_mac,
                    cprx_iap2::bluez::POST_WIFI_DISCONNECT_WAIT,
                );
                if st.stop.load(Ordering::SeqCst)
                    || st.bt_coex.current_gen() != my_gen
                    || st.session_ctl.is_active()
                {
                    return;
                }
                let (run_wd, transitioned) =
                    st.bt_coex
                        .set_off_for_handoff(my_gen, "post_wifi_creds", &st.stop, || {
                            st.session_ctl.is_active()
                        });
                if transitioned {
                    st.emit_radio_priority(true);
                }
                if !run_wd {
                    return;
                }
                for _ in 0..40 {
                    thread::sleep(Duration::from_millis(200));
                    if st.stop.load(Ordering::SeqCst)
                        || st.bt_coex.current_gen() != my_gen
                        || st.session_ctl.is_active()
                    {
                        return;
                    }
                }
                if st
                    .bt_coex
                    .restore_if_gen(my_gen, "connect_watchdog", || st.session_ctl.is_active())
                {
                    log::inc_coex_watchdog();
                    st.emit_radio_priority(false);
                }
            })
            .is_err()
            && self
                .bt_coex
                .restore_if_gen(my_gen, "handoff_spawn_failed", || {
                    self.session_ctl.is_active()
                })
        {
            self.emit_radio_priority(false);
        }
    }

    pub fn build_info_config(&self) -> AccessoryInfoConfig {
        let st = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let pi_uuid = st.device_id().to_string();
        let pk_bytes = st.public_key_bytes();
        drop(st);

        let wifi_mac = self
            .wifi_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let bt_mac = self
            .bt_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| wifi_mac.clone());
        let oem_label = self
            .oem_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
        let oem_icons = self
            .oem_icons
            .lock()
            .map(|g| {
                g.iter()
                    .map(|ic| OemIconInfo {
                        width_px: ic.width_px,
                        height_px: ic.height_px,
                        prerendered: ic.prerendered,
                        png_bytes: ic.png_bytes.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        AccessoryInfoConfig {
            device_id_mac: wifi_mac,
            bt_mac,
            features: airplay_features_for_config(self.cfg.advertise_aac_lc),
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: self.cfg.bt_alias.clone(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid,
            pk_bytes,
            night_mode: self.night_mode.load(Ordering::Relaxed),
            right_hand_drive: self.cfg.right_hand_drive,
            display_width: self.cfg.display_width,
            display_height: self.cfg.display_height,
            max_fps: self.cfg.max_fps,
            primary_input_device: self.cfg.primary_input as u8,
            hid_multitouch: self.cfg.hid_mt,
            knob_profile: match self.cfg.knob_mode {
                KnobMode::Full => KnobProfile::Full,
                KnobMode::AppleDial => KnobProfile::AppleSpecDial,
            },
            oem_icon_label: oem_label,
            oem_icons,
            // 100% GPL-3.0 codec stack: L16 BE PCM + Opus (BSD-3-Clause) + opt-in AAC-LC (MPL-2.0)
            advertise_aac_lc: self.cfg.advertise_aac_lc,
            advertise_opus: true,
        }
    }

    pub fn cached_info_bplist_bytes(&self) -> Vec<u8> {
        let night = self.night_mode.load(Ordering::Relaxed);
        let wifi_mac = self
            .wifi_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let bt_mac = self
            .bt_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| wifi_mac.clone());
        let oem_label = self
            .oem_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
        let oem_gen = self.oem_icons_gen.load(Ordering::Acquire);
        let key = (night, wifi_mac, bt_mac, oem_label, oem_gen);

        if let Ok(g) = self.info_cache.lock()
            && let Some((ref cached_key, ref bytes)) = *g
            && *cached_key == key
        {
            return bytes.clone();
        }
        let encoded =
            bplist::encode(&build_info_plist(&self.build_info_config())).unwrap_or_default();
        if let Ok(mut g) = self.info_cache.lock() {
            *g = Some((key, encoded.clone()));
        }
        encoded
    }

    fn load_oem_icons_if_empty(&self) {
        let (icons, errs) = load_oem_icons_from_dir_with_errors(&self.cfg.oem_icon_dir);
        for (path, err) in errs {
            cprx_err!("OEM_ICON_ERR: source=dir path={:?} err={err}", path);
        }
        if !icons.is_empty()
            && let Ok(mut g) = self.oem_icons.lock()
            && g.is_empty()
        {
            let count = icons.len();
            let total_bytes: usize = icons.iter().map(|ic| ic.png_bytes.len()).sum();
            *g = icons;
            drop(g);
            self.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut c) = self.info_cache.lock() {
                *c = None;
            }
            let label = self
                .oem_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
            cprx_life!(
                "OEM_ICONS_READY",
                "source=dir label={label:?} count={count} total_bytes={total_bytes}"
            );
        }
    }

    pub fn prewarm_info_cache(self: &Arc<Self>) {
        let st = Arc::clone(self);
        if thread::Builder::new()
            .name("cprx-info-warm".into())
            .spawn(move || {
                st.load_oem_icons_if_empty();
                let _ = st.cached_info_bplist_bytes();
            })
            .is_err()
        {
            self.load_oem_icons_if_empty();
            let _ = self.cached_info_bplist_bytes();
        }
    }

    pub fn set_audio_mixer(&self, mixer: AudioMixerHandle) {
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
        if let Some(tx) = self.session_ctl.event_sender() {
            tx.send_force_keyframe(DISPLAY_MAIN_UUID);
        }
    }

    pub fn handle_continuity_command(self: &Arc<Self>, cmd: ContinuityCommand) {
        match cmd {
            ContinuityCommand::SetNightMode { enabled } => {
                self.night_mode.store(enabled, Ordering::SeqCst);
                if let Some(tx) = self.session_ctl.event_sender() {
                    tx.send_night_mode(enabled);
                }
                self.continuity_out
                    .push(ContinuityEvent::NightModeAck { enabled });
            }
            ContinuityCommand::ChangeModes { request } => {
                let Some(tx) = self.session_ctl.event_sender() else {
                    return;
                };
                let map_tr = |tr: crate::ipc::ResourceTransfer| -> (u8, u16, u16) {
                    let tt = match (tr.transfer, tr.entity) {
                        (ModeTransferType::Take, Entity::Controller) => 2, // Untake
                        (ModeTransferType::Take, Entity::Accessory) => 1,  // Take
                        (ModeTransferType::Borrow, _) => 3,
                        (ModeTransferType::Unborrow, _) => 4,
                    };
                    let map_c = |c: Option<ResourceConstraint>| match c {
                        Some(ResourceConstraint::Never) => 1000,
                        Some(ResourceConstraint::UserInitiated) => 500,
                        _ => 100,
                    };
                    (tt, map_c(tr.take_constraint), map_c(tr.borrow_constraint))
                };
                let map_ent = |e: Option<Entity>| match e {
                    None => 0,
                    Some(Entity::Controller) => 1,
                    Some(Entity::Accessory) => 2,
                };
                let screen = request.screen.map(map_tr);
                let audio = request.main_audio.map(map_tr);
                let tbt = request.turn_by_turn.map(map_ent);
                let call = request.phone_call.map(map_ent);
                let speech = request.speech.map(|opt| match opt {
                    None => (0u8, -1i8),
                    Some(s) => (
                        map_ent(Some(s.entity)),
                        match s.mode {
                            SpeechMode::Speaking => 1,
                            SpeechMode::Recognizing => 2,
                        },
                    ),
                });
                let pl = build_change_modes_plist(screen, audio, tbt, call, speech);
                tx.send_command("changeModes", pl, EventPriority::Control);
            }
            ContinuityCommand::RequestUi { url } => {
                if let Some(tx) = self.session_ctl.event_sender() {
                    tx.send_request_ui(&url);
                }
            }
            ContinuityCommand::RequestKeyframe => {
                self.request_keyframe();
            }
            ContinuityCommand::SendHid { action } => {
                let Some(tx) = self.session_ctl.event_sender() else {
                    return;
                };
                dispatch_continuity_hid(
                    tx,
                    action,
                    self.cfg.ac_home_mode,
                    self.cfg.soft_home_xy,
                    self.cfg.hid_mt,
                );
            }
            ContinuityCommand::SetOemIcons { label, icons } => {
                if let Ok(mut g) = self.oem_label.lock() {
                    *g = label.clone();
                }
                let mut loaded = Vec::new();
                for desc in icons {
                    match desc.path.as_deref() {
                        Some(p) => match load_oem_icon_file(Path::new(p), desc.prerendered) {
                            Ok(ic) => loaded.push(ic),
                            Err(err) => {
                                cprx_err!("OEM_ICON_ERR: source=ipc path={p:?} err={err}");
                            }
                        },
                        None => {
                            cprx_err!(
                                "OEM_ICON_ERR: source=ipc path=None err=\"missing icon path\""
                            );
                        }
                    }
                }
                if !loaded.is_empty() {
                    let count = loaded.len();
                    let total_bytes: usize = loaded.iter().map(|ic| ic.png_bytes.len()).sum();
                    if let Ok(mut g) = self.oem_icons.lock() {
                        *g = loaded;
                    }
                    self.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
                    cprx_life!(
                        "OEM_ICONS_READY",
                        "source=ipc label={label:?} count={count} total_bytes={total_bytes}"
                    );
                } else {
                    cprx_err!(
                        "OEM_ICON_ERR: source=ipc label={label:?} err=\"no valid OEM icons loaded\""
                    );
                }
                if let Ok(mut c) = self.info_cache.lock() {
                    *c = None;
                }
            }
            ContinuityCommand::SendLocation { nmea_sentences, .. } => {
                if !self.location_active.load(Ordering::Relaxed) {
                    return;
                }
                let mask = self.location_mask.lock().map(|g| *g).unwrap_or_default();
                let filtered: Vec<String> = nmea_sentences
                    .into_iter()
                    .filter(|s| {
                        (mask.gpgga && s.starts_with("$GPGGA"))
                            || (mask.gprmc && s.starts_with("$GPRMC"))
                            || (mask.gphdt && s.starts_with("$GPHDT"))
                    })
                    .collect();
                if !filtered.is_empty() {
                    let csm = Iap2ControlSession::encode_location_information(&filtered);
                    let _ = self.session_ctl.send_wifi_iap2_csm(&csm);
                }
            }
            ContinuityCommand::SetNavGain { gain_db } => {
                if let Ok(mut g) = self.nav_gain_db.lock() {
                    *g = gain_db;
                }
                if let Some(m) = self.audio_mixer() {
                    m.set_nav_gain_db(gain_db);
                }
                cprx_info!("SetNavGain gain_db={gain_db:.1}");
            }
            ContinuityCommand::DisconnectSession {
                clear_bt_last: clear_flag,
                bt_mac,
            } => {
                let in_pairing = self.bt_coex.is_bt_pairing();
                cprx_life!(
                    "DISCONNECT_SESSION",
                    "reason=ipc_command clear_bt_last={clear_flag} bt_mac={bt_mac:?} pairing_window={in_pairing}"
                );
                // Standalone DisconnectSession arms INDEFINITE user-disconnect suppression (never
                // auto-reconnecting after 25 s!). When DisconnectSession accompanies an already-open
                // SetPairingMode(true) (*Pair New Phone*), keep the hold bounded by the pairing window.
                if !in_pairing {
                    self.set_user_disconnected(true);
                }
                self.clear_ctrl_inviter_peers();
                self.send_mdns_goodbye();
                if self.session_ctl.is_active() {
                    self.disconnect_cmd_active.store(true, Ordering::SeqCst);
                }
                if clear_flag {
                    clear_bt_last(&self.cfg.bt_cache_path);
                }
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Ok(g) = self.bt_ctl.lock()
                    && let Some(ref ctl) = *g
                {
                    ctl.request_disconnect_user(bt_mac, clear_flag, true, false);
                }
                #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
                let _ = bt_mac;
                self.session_ctl.disconnect_active();
                self.restore_bt_coex("disconnect_cmd");
            }
            ContinuityCommand::ConnectSession { bt_mac } => {
                cprx_life!("CONNECT_SESSION", "bt_mac={bt_mac:?}");
                self.clear_mdns_autoconnect_suppression();
                self.disconnect_cmd_active.store(false, Ordering::SeqCst);
                if let Some(wifi_priority) =
                    self.bt_coex
                        .set_explicit_pairing(false, Duration::ZERO, &self.stop)
                {
                    self.emit_radio_priority(wifi_priority);
                }
                self.clear_ctrl_inviter_pause();
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Ok(g) = self.bt_ctl.lock()
                    && let Some(ref ctl) = *g
                {
                    ctl.resume_connect(bt_mac);
                }
                #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
                let _ = bt_mac;
                #[cfg(target_os = "linux")]
                if !self.session_ctl.is_active() {
                    self.boost_mdns_discovery();
                }
            }
            ContinuityCommand::SetPairingMode { active } => {
                self.set_pairing_mode_for(active, DEFAULT_PAIRING_MODE_TIMEOUT);
            }
            ContinuityCommand::ForgetDevice {
                bt_mac,
                controller_id,
            } => {
                cprx_life!(
                    "FORGET_DEVICE",
                    "bt_mac={bt_mac:?} controller_id={controller_id:?}"
                );
                self.set_user_disconnected(true);
                self.clear_ctrl_inviter_peers();
                self.send_mdns_goodbye();
                if self.session_ctl.is_active() {
                    self.disconnect_cmd_active.store(true, Ordering::SeqCst);
                }
                clear_bt_last(&self.cfg.bt_cache_path);
                if let Some(ref cid) = controller_id {
                    let mut removed = false;
                    if let Ok(mut s) = self.store.lock() {
                        match s.remove_controller(cid) {
                            Ok(r) => removed = r,
                            Err(e) => cprx_err!("ForgetDevice remove_controller failed: {e}"),
                        }
                    }
                    if removed && let Ok(mut c) = self.info_cache.lock() {
                        *c = None;
                    }
                }
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Ok(g) = self.bt_ctl.lock()
                    && let Some(ref ctl) = *g
                {
                    ctl.request_disconnect_user(bt_mac, true, false, false);
                }
                #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
                let _ = bt_mac;
                self.session_ctl.disconnect_active();
                self.restore_bt_coex("forget_device");
            }
            ContinuityCommand::ClearPairings => {
                cprx_life!("CLEAR_PAIRINGS", "reason=ipc_command");
                self.set_user_disconnected(true);
                self.clear_ctrl_inviter_peers();
                self.send_mdns_goodbye();
                if self.session_ctl.is_active() {
                    self.disconnect_cmd_active.store(true, Ordering::SeqCst);
                }
                clear_bt_last(&self.cfg.bt_cache_path);
                if let Ok(mut s) = self.store.lock()
                    && let Err(e) = s.clear_controllers()
                {
                    cprx_err!("ClearPairings clear_controllers failed: {e}");
                }
                if let Ok(mut c) = self.info_cache.lock() {
                    *c = None;
                }
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Ok(g) = self.bt_ctl.lock()
                    && let Some(ref ctl) = *g
                {
                    ctl.request_disconnect_user(None, true, false, true);
                }
                self.session_ctl.disconnect_active();
                self.restore_bt_coex("clear_pairings");
            }
            ContinuityCommand::DumpDiag => {
                self.dump_diag(true);
            }
        }
    }
}

fn build_touch_tap_report(multitouch: bool, down: bool, x: u16, y: u16) -> Vec<u8> {
    if multitouch {
        let mut out = vec![0u8; 24];
        out[0] = 0; // slot 0
        out[1] = u8::from(down);
        out[2..4].copy_from_slice(&x.to_le_bytes());
        out[4..6].copy_from_slice(&y.to_le_bytes());
        for i in 1..4 {
            out[i * 6] = i as u8;
        }
        out
    } else {
        let mut out = vec![0u8; 5];
        out[0] = u8::from(down);
        out[1..3].copy_from_slice(&x.to_le_bytes());
        out[3..5].copy_from_slice(&y.to_le_bytes());
        out
    }
}

fn dispatch_continuity_hid(
    tx: ReverseEventSender,
    action: CarPlayHidAction,
    ac_home_mode: AcHomeMode,
    soft_home_xy: (u16, u16),
    hid_mt: bool,
) {
    match action {
        CarPlayHidAction::AcHomePulse => {
            // Mandatory >= 100 ms pulse so wireless RTT never squashes short-Home on backboardd
            let _ = thread::Builder::new()
                .name("cprx-hid-pulse".into())
                .spawn(move || {
                    match ac_home_mode {
                        AcHomeMode::SoftHome => {
                            // Synthetic 105 ms touch tap on the CarPlay dock Home button (works on iOS 15-26 with HIGHFI_TOUCH+KNOBS!)
                            let down = build_touch_tap_report(
                                hid_mt,
                                true,
                                soft_home_xy.0,
                                soft_home_xy.1,
                            );
                            let up = build_touch_tap_report(
                                hid_mt,
                                false,
                                soft_home_xy.0,
                                soft_home_xy.1,
                            );
                            tx.send_hid_report(HID_TOUCH_UUID, &down);
                            thread::sleep(Duration::from_millis(105));
                            tx.send_hid_report(HID_TOUCH_UUID, &up);
                        }
                        AcHomeMode::Consumer => {
                            tx.send_hid_report(HID_AC_HOME_UUID, &[0x01]);
                            thread::sleep(Duration::from_millis(110));
                            tx.send_hid_report(HID_AC_HOME_UUID, &[0x00]);
                        }
                        AcHomeMode::Menu => {
                            tx.send_hid_report(HID_AC_HOME_UUID, &[0x02]);
                            thread::sleep(Duration::from_millis(110));
                            tx.send_hid_report(HID_AC_HOME_UUID, &[0x00]);
                        }
                        AcHomeMode::RequestUi => {
                            tx.send_request_ui("");
                        }
                        AcHomeMode::Knob => {
                            tx.send_hid_report(HID_KNOB_UUID, &[0x02, 0, 0, 0]);
                            thread::sleep(Duration::from_millis(110));
                            tx.send_hid_report(HID_KNOB_UUID, &[0x00, 0, 0, 0]);
                        }
                    }
                });
        }
        CarPlayHidAction::AcBack { pressed } => {
            let b0 = if pressed { 0x04 } else { 0x00 };
            tx.send_hid_report(HID_KNOB_UUID, &[b0, 0, 0, 0]);
        }
        CarPlayHidAction::SiriVoicePulse => {
            let _ = thread::Builder::new()
                .name("cprx-siri-pulse".into())
                .spawn(move || {
                    tx.send_request_siri(2); // ButtonDown
                    thread::sleep(Duration::from_millis(110));
                    tx.send_request_siri(3); // ButtonUp
                });
        }
        CarPlayHidAction::PlayPausePulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x03),
        CarPlayHidAction::NextTrackPulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x04),
        CarPlayHidAction::PrevTrackPulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x05),
        CarPlayHidAction::CallAnswerPulse => pulse_1b_hid(tx, HID_TELEPHONY_UUID, 0x01),
        CarPlayHidAction::CallHangupPulse => pulse_1b_hid(tx, HID_TELEPHONY_UUID, 0x03),
    }
}

fn pulse_1b_hid(tx: ReverseEventSender, uuid: &'static str, code: u8) {
    let _ = thread::Builder::new()
        .name("cprx-hid-1b".into())
        .spawn(move || {
            tx.send_hid_report(uuid, &[code]);
            thread::sleep(Duration::from_millis(75));
            tx.send_hid_report(uuid, &[0x00]);
        });
}

fn snapshot_from_wire_modes(
    m: &WireModesState,
    screen_accessory_override: bool,
) -> ModeStateSnapshot {
    let map_e = |v: u8| {
        if v == 1 {
            Entity::Controller
        } else {
            Entity::Accessory
        }
    };
    let map_opt_e = |v: u8| match v {
        1 => Some(Entity::Controller),
        2 => Some(Entity::Accessory),
        _ => None,
    };
    let speech = match (map_opt_e(m.speech_entity), m.speech_mode) {
        (Some(entity), 1) => Some(SpeechState {
            entity,
            mode: SpeechMode::Speaking,
        }),
        (Some(entity), 2) => Some(SpeechState {
            entity,
            mode: SpeechMode::Recognizing,
        }),
        _ => None,
    };
    let (screen_owner, screen_permanent_owner, screen_borrowed) = if screen_accessory_override {
        (Entity::Accessory, Entity::Accessory, false)
    } else {
        (
            map_e(m.screen_entity),
            map_e(m.screen_permanent),
            m.screen_entity != m.screen_permanent,
        )
    };
    ModeStateSnapshot {
        carplay_connected: true,
        screen_owner,
        screen_permanent_owner,
        screen_borrowed,
        main_audio_owner: map_e(m.main_audio_entity),
        main_audio_permanent_owner: map_e(m.main_audio_permanent),
        main_audio_borrowed: m.main_audio_entity != m.main_audio_permanent,
        turn_by_turn: map_opt_e(m.turn_by_turn_entity),
        phone_call: map_opt_e(m.phone_call_entity),
        speech,
        reverse_active: false,
    }
}

/// Bridges `cprx-rtsp` server callbacks into `SharedRuntimeState`.
pub struct DaemonRtspCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl RtspCallbacks for DaemonRtspCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.state.build_info_config()
    }

    fn info_bplist_bytes(&self) -> Vec<u8> {
        let icon_count = self.state.oem_icons.lock().map(|g| g.len()).unwrap_or(0);
        if icon_count == 0 {
            let label = self
                .state
                .oem_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| self.state.cfg.oem_icon_label.clone());
            cprx_life!(
                "OEM_ICONS_EMPTY",
                "dir={:?} label={label:?} detail=\"sending /info without oemIcons\"",
                self.state.cfg.oem_icon_dir
            );
        }
        self.state.cached_info_bplist_bytes()
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        if !self.state.cfg.wifi_iap2 {
            return None;
        }
        let wifi_bssid = self
            .state
            .wifi_bssid
            .lock()
            .map(|g| *g)
            .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let bt_mac = self
            .state
            .bt_mac_bytes
            .lock()
            .map(|g| *g)
            .unwrap_or(wifi_bssid);
        let serial = format!(
            "CP{:02X}{:02X}{:02X}{:02X}",
            wifi_bssid[2], wifi_bssid[3], wifi_bssid[4], wifi_bssid[5]
        );
        Some(Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: self.state.cfg.bt_alias.clone(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial,
            firmware_version: env!("CARGO_PKG_VERSION").to_string(),
            hardware_version: "1.0".into(),
            bt_mac,
            wifi_bssid,
            wifi_ssid: self.state.cfg.ssid.clone(),
            wifi_passphrase: self.state.cfg.pass.as_str().to_string(),
            wifi_channel: self.state.cfg.channel,
            enable_location: true,
            enable_route_guidance: self.state.cfg.iap2_route_guidance,
            enable_call_state: self.state.cfg.iap2_call_state,
        })
    }

    fn ev_ac_vo(&self) -> bool {
        self.state.cfg.ev_ac_vo
    }

    fn oem_return_take_screen(&self) -> bool {
        self.state.cfg.oem_return_take_screen
    }

    fn should_suppress_incoming_session(&self) -> bool {
        self.state.is_mdns_autoconnect_suppressed()
    }

    fn on_rtsp_suppressed(&self, peer: &str) {
        self.state.log_reconnect_suppressed("rtsp", peer);
    }

    fn on_rtsp_accepted(&self, peer: &str) {
        log::emit_boot_stage("rtsp_accept", Some(peer));
        self.state.pause_bt_paging(Duration::from_secs(12));
        self.state.pause_ctrl_inviter(Duration::from_secs(4));
        self.state.enter_wifi_coex_off("rtsp_accept");
    }

    fn on_rtsp_closed(&self, session_installed: bool) {
        // Release any temporary handshake invite pause immediately when a pre-auth probe
        // (e.g. GET /info txtAirPlay) closes so CarPlayCtrlInviter never stalls for 4 s!
        if !session_installed && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
        }
    }

    fn on_pair_verify_ok(&self, controller_id: &str) {
        log::emit_boot_stage("pair_verify_ok", Some(controller_id));
        self.state.pause_bt_paging(Duration::from_secs(10));
    }

    fn on_pair_verify_failed(&self, reason: &str) {
        cprx_life!("CARPLAY_PAIR_VERIFY_FAIL", "reason={reason}");
    }

    fn on_auth_setup_ok(&self) {
        log::emit_boot_stage("auth_setup_ok", None);
    }

    fn on_info_sent(&self, bytes: usize) {
        log::emit_boot_stage("info_sent", Some(&format!("{bytes}B")));
    }

    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        log::emit_boot_stage("rtsp_setup", device_name);
        self.state.reset_hid_session_flags();
        self.state.pause_bt_paging(Duration::from_secs(10));
        cprx_life!("RTSP_SETUP", "device={device_name:?}");
    }

    fn on_session_live(&self, device_name: Option<String>, _event_tx: ReverseEventSender) {
        log::inc_sessions_connected();
        cprx_life!("SESSION_CONNECTED", "device={device_name:?} wireless=true");
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = device_name.clone();
        }
        self.state.hid_session_reset.store(true, Ordering::Release);
        self.state
            .disconnect_cmd_active
            .store(false, Ordering::SeqCst);
        if self.state.bt_coex.enter_session_live(&self.state.stop) {
            self.state.emit_radio_priority(true);
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(true);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
            });
        // Defer Wi-Fi iAP2 (`start_wifi_iap2`) until AFTER `SCREEN_FIRST_IDR` (with a 600 ms
        // fallback if Screen stream doesn't open) so MFi I2C + `accessoryd` XPC never contend
        // with `SETUP Screen` / first H.264 IDR frame!
        let sess_gen = self
            .state
            .session_gen
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.state.cfg.wifi_iap2 {
            let st_fb = Arc::clone(&self.state);
            let _ = thread::Builder::new()
                .name("cprx-iap2-defer".into())
                .spawn(move || {
                    for _ in 0..12 {
                        thread::sleep(Duration::from_millis(50));
                        if st_fb.session_gen.load(Ordering::SeqCst) != sess_gen
                            || !st_fb.session_ctl.is_active()
                        {
                            return;
                        }
                    }
                    if st_fb.session_gen.load(Ordering::SeqCst) == sess_gen
                        && st_fb.session_ctl.is_active()
                    {
                        st_fb.session_ctl.start_wifi_iap2();
                    }
                });
        }
    }

    fn on_session_liveness_summary(&self, reason: &str, snap: SessionLivenessSnapshot) {
        cprx_life!(
            "SESSION_LIVENESS",
            "reason={reason} uptime_ms={} rtsp_idle_ms={} kplv_idle_ms={:?} ts_idle_ms={:?} screen_idle_ms={:?} ev_idle_ms={:?} rtsp_rx={} kplv_rx={} ts_rx={}",
            snap.uptime_ms,
            snap.rtsp_idle_ms,
            snap.kplv_idle_ms,
            snap.ts_idle_ms,
            snap.screen_idle_ms,
            snap.event_idle_ms,
            snap.rtsp_rx,
            snap.keepalive_rx,
            snap.timesync_rx
        );
    }

    fn on_session_ended(&self, reason: &str) {
        self.state.session_gen.fetch_add(1, Ordering::SeqCst);
        let trims = self
            .state
            .audio_mixer()
            .map(|m| m.trim_count())
            .unwrap_or(0);
        cprx_life!(
            "SESSION_DISCONNECTED",
            "reason={reason} audio_trims={trims}"
        );
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = None;
        }
        self.state.location_active.store(false, Ordering::SeqCst);
        self.state.pll.reset();
        self.state.reset_hid_session_flags();
        self.state.hid_session_reset.store(true, Ordering::Release);
        if let Ok(mut g) = self.state.audio_streams.lock() {
            for h in g.drain(..) {
                h.stop();
            }
        }
        if let Some(m) = self.state.audio_mixer() {
            m.reset_session();
        }
        let from_disconnect_cmd = self
            .state
            .disconnect_cmd_active
            .swap(false, Ordering::SeqCst);
        if !from_disconnect_cmd && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
            #[cfg(target_os = "linux")]
            self.state.boost_mdns_discovery();
        }
        self.state.restore_bt_coex("session_ended");
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(false);
        }
        self.state.clear_phone_time_on_session_end();
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
            });
    }

    fn on_setup_screen(&self, shared_secret: [u8; 32], stream_conn_id: u64) -> io::Result<u16> {
        self.on_teardown_screen();
        let scfg = ScreenStreamConfig {
            shared_secret,
            stream_connection_id: stream_conn_id,
            vpu_stream_sock: self.state.cfg.vpu_stream_sock.clone(),
            screen_rcvbuf: self.state.cfg.screen_rcvbuf,
        };
        let state_kf = Arc::clone(&self.state);
        let state_idr = Arc::clone(&self.state);
        let state_cad = Arc::clone(&self.state);
        let state_act = Arc::clone(&self.state);
        let (port, handle) = spawn_screen_receiver(
            scfg,
            Arc::clone(&self.state.pll),
            |mode| {
                log::emit_boot_stage("vpu_client_attach", Some(mode));
                cprx_life!("VPU_ATTACHED", "mode={mode}");
            },
            move |idr_bytes| {
                log::emit_boot_stage("screen_first_idr", Some(&format!("{idr_bytes}B")));
                log::emit_boot_stage("first_idr", Some("screen"));
                cprx_life!("SCREEN_FIRST_IDR", "bytes={idr_bytes}");
                if state_idr.cfg.wifi_iap2 {
                    state_idr.session_ctl.start_wifi_iap2();
                }
            },
            move |cadence| {
                let (kplv_rx, ts_rx) = state_cad
                    .session_ctl
                    .liveness_snapshot()
                    .map(|s| (s.keepalive_rx, s.timesync_rx))
                    .unwrap_or((0, 0));
                cprx_life!(
                    "SCREEN_CADENCE",
                    "{cadence} kplv_rx={kplv_rx} ts_rx={ts_rx}"
                );
            },
            move || {
                state_kf.request_keyframe();
            },
            move || {
                state_act.session_ctl.record_screen_activity();
            },
            |err| {
                cprx_err!("SCREEN_ERROR: {err}");
            },
        )?;
        if let Ok(mut g) = self.state.screen_handle.lock() {
            *g = Some(handle);
        }
        log::emit_boot_stage("setup_screen", Some(&format!("port={port}")));
        cprx_life!("SCREEN_SETUP", "data_port={port} conn_id={stream_conn_id}");
        Ok(port)
    }

    fn on_teardown_screen(&self) {
        if let Ok(mut g) = self.state.screen_handle.lock()
            && let Some(h) = g.take()
        {
            h.stop();
        }
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<u16> {
        let mixer = self
            .state
            .audio_mixer()
            .ok_or_else(|| io::Error::other("audio mixer not initialized"))?;

        // Tear down any existing stream of the same type cleanly before re-opening
        self.on_teardown_audio(setup.stream_type);

        let rtp_cfg = RtpAudioStreamConfig {
            stream_type: setup.stream_type,
            stream_connection_id: setup.stream_connection_id,
            audio_format: setup.audio_format,
            audio_type: setup.audio_type.clone(),
            input: setup.input,
            spf: setup.spf,
            peer_ip: setup.peer_ip,
            peer_scope_id: setup.peer_scope_id,
            peer_data_port: setup.peer_data_port,
            shared_secret: setup.shared_secret,
            alsa_dev: self.state.cfg.alsa_dev.clone(),
            mic_tx_sndbuf: self.state.cfg.mic_tx_sndbuf,
        };
        let (port, handle) = spawn_rtp_audio_stream(rtp_cfg, mixer, |msg| {
            if msg.starts_with("AUDIO_RX_ERR:") {
                cprx_err!("{msg}");
            } else if msg.starts_with("CARPLAY_AUDIO_") || msg.starts_with("CARPLAY_MIC_") {
                cprx_life!("AUDIO_DATA", "{msg}");
            } else {
                cprx_err!("AUDIO_STREAM: {msg}");
            }
        })?;
        let all_keys = setup.raw_keys.join(",");
        cprx_life!(
            "CARPLAY_OPEN_AUDIO",
            "stream_type={} audio_type={} duplex={} format=0x{:x} spf={} latency_ms={} ct={:?} peer_data_port={:?} peer_ctrl_port={:?} audio_buf_sz={:?} lane={:?} data_port={} all_keys={all_keys}",
            setup.stream_type,
            setup.audio_type,
            setup.input,
            setup.audio_format,
            setup.spf,
            setup.audio_latency_ms,
            setup.ct,
            setup.peer_data_port,
            setup.peer_control_port,
            setup.audio_buffer_size,
            handle.lane,
            port
        );
        if let Ok(mut g) = self.state.audio_streams.lock() {
            g.push(handle);
        }
        Ok(port)
    }

    fn on_teardown_audio(&self, stream_type: u8) {
        if let Ok(mut g) = self.state.audio_streams.lock() {
            let mut removed = false;
            g.retain(|h| {
                if h.stream_type == stream_type {
                    h.stop();
                    removed = true;
                    false
                } else {
                    true
                }
            });
            if removed {
                cprx_life!("CARPLAY_CLOSE_AUDIO", "stream_type={stream_type}");
            }
        }
    }

    fn on_flush_audio(&self) {
        if let Some(m) = self.state.audio_mixer() {
            m.flush();
        }
        cprx_info!("RTSP FLUSH audio");
    }

    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Some(m) = self.state.audio_mixer() {
            m.on_duck_audio(volume_db, duration_ms);
        }
        cprx_life!(
            "CARPLAY_AUDIO_DUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0}"
        );
    }

    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Some(m) = self.state.audio_mixer() {
            m.on_unduck_audio(volume_db, duration_ms);
        }
        cprx_life!(
            "CARPLAY_AUDIO_UNDUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0}"
        );
    }

    fn on_modes_changed(&self, m: &WireModesState) {
        // Preempt AltAudioState whenever Siri speech or PhoneCall mode is active (§11.2)
        let siri_or_call = m.speech_entity != 0 || m.phone_call_entity != 0;
        if let Some(mixer) = self.state.audio_mixer() {
            mixer.set_modes_preemption(siri_or_call);
        }
        let snapshot = snapshot_from_wire_modes(m, false);
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_oem_return_icon(&self, m: &WireModesState) {
        // Hot-screen OEM Return Icon tap: override ONLY screen ownership to Accessory while
        // preserving active phone_call, turn_by_turn, speech, and main_audio state!
        let snapshot = snapshot_from_wire_modes(m, true);
        cprx_life!(
            "OEM_RETURN_ICON_TAP",
            "hot_screen={}",
            !self.state.cfg.oem_return_take_screen
        );
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        let m = match mode {
            1 => HidInputMode::Character,
            2 => HidInputMode::Scrolling,
            3 => HidInputMode::ScrollingWithCharacters,
            4 => HidInputMode::DialPad,
            _ => HidInputMode::Default,
        };
        self.state
            .continuity_out
            .push(ContinuityEvent::HidSetInputMode {
                uuid: uuid.to_string(),
                mode: m,
            });
    }

    fn on_disable_bluetooth(&self, device_id: &str) {
        let disconnect_acl = self.state.cfg.bt_disable_on_iap2;
        let action = if disconnect_acl {
            "disconnect_acl_and_suppress_paging"
        } else {
            "suppress_paging_only"
        };
        let safe_id: String = device_id
            .chars()
            .take(64)
            .map(|c| if c.is_ascii_graphic() { c } else { '.' })
            .collect();
        cprx_life!(
            "DISABLE_BLUETOOTH",
            "device_id={safe_id} action={action} manage_disc={}",
            self.state.cfg.bt_manage_discoverable
        );
        self.state.pause_bt_paging(Duration::from_secs(10));
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            let mac = if device_id.is_empty() {
                None
            } else {
                Some(device_id.to_string())
            };
            ctl.disable_bluetooth_for_session(mac, disconnect_acl);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::DisableBluetooth {
                device_id: device_id.to_string(),
            });
    }

    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        match event {
            Iap2Event::LocationControl { active, mask } => {
                self.state.location_active.store(active, Ordering::SeqCst);
                if let Ok(mut g) = self.state.location_mask.lock() {
                    *g = mask;
                }
                self.state
                    .continuity_out
                    .push(ContinuityEvent::LocationControl {
                        active,
                        mask: NmeaSentenceMask {
                            gpgga: mask.gpgga,
                            gprmc: mask.gprmc,
                            gpvtg: false,
                            gphdt: mask.gphdt,
                        },
                    });
            }
            Iap2Event::RouteGuidance(rg) => {
                let route_state = match rg.route_state {
                    1 => CarPlayRouteState::Active,
                    2 => CarPlayRouteState::Rerouting,
                    3 => CarPlayRouteState::Arrived,
                    4 => CarPlayRouteState::Paused,
                    5 => CarPlayRouteState::Cancelled,
                    _ => CarPlayRouteState::NotSet,
                };
                let distance_units = rg.distance_units.map(|u| match u {
                    0 => DistanceUnits::Kilometers,
                    1 => DistanceUnits::Miles,
                    2 => DistanceUnits::Meters,
                    3 => DistanceUnits::Yards,
                    _ => DistanceUnits::Feet,
                });
                let maneuver = map_iap2_maneuver(rg.maneuver_type.unwrap_or(0), rg.exit_number);
                self.state
                    .continuity_out
                    .push(ContinuityEvent::RouteGuidance {
                        guidance: CarPlayRouteGuidance {
                            route_state,
                            maneuver,
                            distance_to_maneuver_m: rg.distance_m,
                            distance_units,
                            road_name: rg.road_name,
                            current_road_name: rg.current_road,
                            destination_name: rg.destination,
                            speed_limit_kph: None,
                            eta_seconds: rg.eta_seconds,
                        },
                    });
            }
            Iap2Event::CallState(cs) => {
                let status = match cs.status {
                    1 | 3 => CallStatus::Dialing,
                    2 => CallStatus::Incoming,
                    4 => CallStatus::Active,
                    5 => CallStatus::Holding,
                    6 => CallStatus::Disconnecting,
                    _ => CallStatus::Idle,
                };
                let direction = cs.direction.map(|d| {
                    if d == 0 {
                        CallDirection::Incoming
                    } else {
                        CallDirection::Outgoing
                    }
                });
                self.state.continuity_out.push(ContinuityEvent::CallState {
                    call: CarPlayCallState {
                        status,
                        call_uuid: cs.call_uuid,
                        display_name: cs.display_name,
                        started_mono_ms: (status == CallStatus::Active).then(log::mono_ms),
                        direction,
                        muted: false,
                    },
                });
            }
            other => {
                cprx_info!("Wi-Fi iAP2 event: {other:?}");
            }
        }
    }

    fn on_log_info(&self, msg: &str) {
        cprx_info!("{msg}");
    }
}

fn map_iap2_maneuver(code: u16, exit_number: Option<u8>) -> CarPlayManeuverType {
    match code {
        0 => CarPlayManeuverType::NoTurn,
        1 | 20 => CarPlayManeuverType::Left,
        2 | 21 => CarPlayManeuverType::Right,
        4 | 18 | 19 | 26 => CarPlayManeuverType::UTurnLeft,
        6 | 7 => CarPlayManeuverType::RoundaboutExit {
            exit_number: exit_number.unwrap_or(1).max(1),
        },
        8 | 22 => CarPlayManeuverType::OffRampLeft,
        9 | 53 => CarPlayManeuverType::MergeRight,
        10 | 12 | 27 => CarPlayManeuverType::Arrive,
        13 => CarPlayManeuverType::KeepLeft,
        14 => CarPlayManeuverType::KeepRight,
        23 => CarPlayManeuverType::OffRampRight,
        24 => CarPlayManeuverType::ArriveLeft,
        25 => CarPlayManeuverType::ArriveRight,
        28..=46 => CarPlayManeuverType::RoundaboutExit {
            exit_number: exit_number.unwrap_or((code - 27) as u8).max(1),
        },
        47 => CarPlayManeuverType::SharpLeft,
        48 => CarPlayManeuverType::SharpRight,
        49 => CarPlayManeuverType::SlightLeft,
        50 => CarPlayManeuverType::SlightRight,
        52 => CarPlayManeuverType::MergeLeft,
        _ => CarPlayManeuverType::Straight,
    }
}

/// Spawns the Control NDJSON IPC server thread (`cprxd` binds `/run/cprxd/control.sock` `0660`).
pub fn spawn_continuity_loop(state: Arc<SharedRuntimeState>, stop: Arc<AtomicBool>) {
    let _ = thread::Builder::new()
        .name("cprx-control".into())
        .spawn(move || {
            let mut server = match ControlServer::bind(&state.cfg.control_sock) {
                Ok(s) => {
                    cprx_life!(
                        "CONTROL_LISTENING",
                        "path={}",
                        state.cfg.control_sock.display()
                    );
                    Some(s)
                }
                Err(e) => {
                    cprx_err!(
                        "Control IPC bind failed on {}: {e}",
                        state.cfg.control_sock.display()
                    );
                    None
                }
            };

            while !stop.load(Ordering::Relaxed) {
                // 1. Poll inbound commands first: immediately reaps disconnected peers (freeing
                //    client slots before accept_pending) and ensures synchronous replies such as
                //    NightModeAck / DumpDiag flush in the very same tick!
                if let Some(ref mut srv) = server {
                    for cmd in srv.poll_commands() {
                        state.handle_continuity_command(cmd);
                    }
                }

                // 2. Accept pending connections lazily (zero allocs/locks when no peer is pending)
                if let Some(ref mut srv) = server
                    && srv.accept_pending(log::mono_ms(), || state.initial_control_events()) > 0
                {
                    cprx_info!(
                        "Control Unix IPC client connected (count={})",
                        srv.client_count()
                    );
                }

                // 3. Flush outbound Control events to all connected Unix clients
                let events = state.continuity_out.drain_all();
                if let Some(ref mut srv) = server {
                    for ev in events {
                        srv.broadcast_event(log::mono_ms(), &ev);
                    }
                }

                let has_clients = server.as_ref().is_some_and(|s| s.client_count() > 0);
                thread::sleep(Duration::from_millis(if has_clients { 15 } else { 100 }));
            }
        });
}

/// Bridges `cprx-hid` 50->60 Hz PWL-EMA touch & knob outputs into the active AirPlay session.
pub struct HidBridgeSink {
    pub state: Arc<SharedRuntimeState>,
}

impl HidOutputSink for HidBridgeSink {
    fn send_touch_report(&self, report: &[u8]) -> bool {
        let sent = self.state.session_ctl.event_sender().is_some_and(|tx| {
            tx.send_touch_hid_report(HID_TOUCH_UUID, report, self.state.cfg.touch_coalesce)
        });
        if sent {
            if !self.state.hid_first_touch.swap(true, Ordering::AcqRel) {
                cprx_life!("HID_FIRST_TOUCH", "len={}", report.len());
            }
        } else {
            self.state.log_hid_drop_no_session("touch");
        }
        sent
    }

    fn send_knob_report(&self, report: &[u8; 4]) -> bool {
        let sent = self
            .state
            .session_ctl
            .event_sender()
            .is_some_and(|tx| tx.send_hid_report(HID_KNOB_UUID, report));
        if sent {
            if !self.state.hid_first_knob.swap(true, Ordering::AcqRel) {
                cprx_life!(
                    "HID_FIRST_KNOB",
                    "btn=0x{:02x} dx={} dy={} wheel={}",
                    report[0],
                    report[1] as i8,
                    report[2] as i8,
                    report[3] as i8
                );
            }
        } else {
            self.state.log_hid_drop_no_session("knob");
        }
        sent
    }

    fn hid_ack_counter(&self) -> u32 {
        self.state
            .session_ctl
            .event_sender()
            .map(|tx| tx.hid_ack_count())
            .unwrap_or(0)
    }

    fn take_session_reset(&self) -> bool {
        self.state.hid_session_reset.swap(false, Ordering::AcqRel)
    }

    fn on_parse_error(&self, raw: &[u8]) {
        self.state.log_hid_parse_error(raw);
    }
}

/// Bridges `AudioMixerHandle` edge events (`AltAudioState`, Bose L/R split) into Continuity & LIFE logs.
pub struct DaemonMixerCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl MixerCallbacks for DaemonMixerCallbacks {
    fn on_alt_audio_state(&self, active: bool) {
        cprx_life!("CARPLAY_ALT_AUDIO_STATE", "active={active}");
        self.state
            .continuity_out
            .push(ContinuityEvent::AltAudioState { active });
    }

    fn on_nav_split_state(&self, active: bool) {
        cprx_life!("CARPLAY_AUDIO_NAV_SPLIT", "active={active}");
    }

    fn on_audio_error(&self, msg: &str) {
        cprx_err!("{msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bt_coex_controller_prevents_orphaned_watchdog_toctou_and_shutdown_races() {
        let dir = std::env::temp_dir().join(format!("cprx-coex-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let coex_path = dir.join("bt_coex_state");
        std::fs::write(&coex_path, "1\n").unwrap();

        let stop = AtomicBool::new(false);
        let ctl = BtCoexController::with_path(coex_path.clone());

        // 1) Overlapping enter_off_if_needed + handoff must never drop the watchdog!
        let (g1_opt, t1) = ctl.enter_off_if_needed("mdns_ctrl_found", &stop, || false);
        let g1 = g1_opt.expect("1->0 transition must return watchdog gen");
        assert!(t1);
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // Second enter_off_if_needed while already off must NOT disturb g1
        assert_eq!(
            ctl.enter_off_if_needed("rtsp_accept", &stop, || false),
            (None, false)
        );
        assert_eq!(ctl.current_gen(), g1);

        // Overlapping post-creds handoff allocates g2 and STILL returns run_wd=true so it owns the watchdog
        let g2 = ctl.allocate_handoff_gen();
        assert_ne!(g1, g2);
        assert_eq!(
            ctl.set_off_for_handoff(g2, "post_wifi_creds", &stop, || false),
            (true, false)
        );
        // Stale g1 watchdog is a no-op; live g2 watchdog restores "1\n"
        assert!(!ctl.restore_if_gen(g1, "stale_wd", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        assert!(ctl.restore_if_gen(g2, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        // 2) Stale-gen watchdog after enter_session_live (or when is_active=true) is a no-op
        let (g3_opt, t3) = ctl.enter_off_if_needed("rtsp_accept", &stop, || false);
        let g3 = g3_opt.expect("must transition 1->0");
        assert!(t3);
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // Active session check blocks restore even for matching gen
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || true));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // enter_session_live supersedes g3 atomically under the mutex
        assert!(!ctl.enter_session_live(&stop));
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 2b) Live session + Pair Phone (bt_pairing=true) restores "1\n" and blocks set_off;
        //     closing bt_pairing while session is still live automatically re-applies "0\n"!
        assert_eq!(ctl.set_bt_pairing(true, &stop), Some(false));
        assert!(ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("mdns_during_pair", &stop, || false),
            (None, false)
        );
        let g_pair = ctl.allocate_handoff_gen();
        assert_eq!(
            ctl.set_off_for_handoff(g_pair, "handoff_during_pair", &stop, || false),
            (false, false)
        );
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(ctl.set_bt_pairing(false, &stop), Some(true));
        assert!(!ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 3) Shutdown sets stop=true BEFORE restore_unconditional; subsequent set_off is blocked
        stop.store(true, Ordering::SeqCst);
        assert!(ctl.restore_unconditional("shutdown"));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("late_mdns", &stop, || false),
            (None, false)
        );
        let g4 = ctl.allocate_handoff_gen();
        assert_eq!(
            ctl.set_off_for_handoff(g4, "late_handoff", &stop, || false),
            (false, false)
        );
        assert!(!ctl.enter_session_live(&stop));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oem_return_icon_preserves_call_tbt_speech_and_audio() {
        let modes = WireModesState {
            screen_entity: 1,
            screen_permanent: 1,
            main_audio_entity: 1,
            main_audio_permanent: 2,
            speech_entity: 1,
            speech_mode: 1,
            phone_call_entity: 1,
            turn_by_turn_entity: 1,
        };
        let snap = snapshot_from_wire_modes(&modes, true);
        assert_eq!(snap.screen_owner, Entity::Accessory);
        assert_eq!(snap.screen_permanent_owner, Entity::Accessory);
        assert!(!snap.screen_borrowed);
        assert_eq!(snap.main_audio_owner, Entity::Controller);
        assert_eq!(snap.main_audio_permanent_owner, Entity::Accessory);
        assert!(snap.main_audio_borrowed);
        assert_eq!(snap.phone_call, Some(Entity::Controller));
        assert_eq!(snap.turn_by_turn, Some(Entity::Controller));
        assert_eq!(
            snap.speech,
            Some(SpeechState {
                entity: Entity::Controller,
                mode: SpeechMode::Speaking,
            })
        );
    }

    #[test]
    fn explicit_disconnect_suppresses_indefinitely_until_connect_session_while_pairing_stays_bounded()
     {
        let dir = std::env::temp_dir().join(format!("cprx-p03-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let store = Arc::new(Mutex::new(
            PairingStore::load_or_init(&dir.join("homekit.json")).unwrap(),
        ));
        let st = SharedRuntimeState::new(
            EnvConfig::from_env(),
            Arc::new(AtomicBool::new(false)),
            "02:11:22:33:44:56".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            "02:11:22:33:44:55".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            store,
            ActiveSessionControl::new(),
        );

        // 1) Standalone explicit DisconnectSession arms indefinite user_disconnected suppression
        assert!(!st.is_mdns_autoconnect_suppressed());
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: Some("02:11:22:33:44:99".into()),
        });
        assert!(st.is_user_disconnected());
        assert!(st.is_mdns_autoconnect_suppressed());

        // Opening and canceling SetPairingMode afterward MUST NOT drop user_disconnected!
        st.set_pairing_mode_for(true, Duration::from_secs(60));
        assert!(st.is_mdns_autoconnect_suppressed());
        st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
        assert!(st.is_user_disconnected());
        assert!(st.is_mdns_autoconnect_suppressed());

        // Explicit ConnectSession clears user_disconnected immediately!
        st.handle_continuity_command(ContinuityCommand::ConnectSession {
            bt_mac: Some("02:11:22:33:44:99".into()),
        });
        assert!(!st.is_user_disconnected());
        assert!(!st.is_mdns_autoconnect_suppressed());

        // 2) Pair New Phone sequence: SetPairingMode(true) -> DisconnectSession -> SetPairingMode(false)
        //    MUST stay a bounded pairing hold and clear cleanly when pairing exits!
        st.set_pairing_mode_for(true, Duration::from_secs(60));
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: Some("02:11:22:33:44:99".into()),
        });
        assert!(!st.is_user_disconnected());
        assert!(st.is_mdns_autoconnect_suppressed());
        st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
        assert!(!st.is_mdns_autoconnect_suppressed());

        // 3) Clear via fresh WifiCredentialsSent helper
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: None,
        });
        assert!(st.is_user_disconnected());
        st.clear_mdns_autoconnect_suppression();
        assert!(!st.is_mdns_autoconnect_suppressed());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ios_wire_15_18_26_fixture_verifies_duck_db_opus_48k_radio_priority_and_pairing_rpcs() {
        use cprx_media::codecs::{AudioFormatSpec, DownlinkDecoder, UplinkEncoder};
        use cprx_media::mixer::{MixerCore, MixerLane, db_to_linear};

        let raw_fixture = include_str!("../../../fixtures/ios_wire_15_18_26.json");
        let doc: serde_json::Value =
            serde_json::from_str(raw_fixture).expect("valid ios_wire_15_18_26.json fixture");

        // 1. Verify iOS 15/18/26 duckAudio dB -> linear gain conversion against MixerCore
        for case in doc["duck_audio_cases"].as_array().unwrap() {
            let db = case["volume_db"].as_f64().unwrap();
            let dur_ms = case["duration_ms"].as_f64().unwrap();
            let min_lin = case["expected_linear_min"].as_f64().unwrap() as f32;
            let max_lin = case["expected_linear_max"].as_f64().unwrap() as f32;

            let lin = db_to_linear(db);
            assert!(
                lin >= min_lin && lin <= max_lin,
                "db_to_linear({db}) = {lin:.4} not in [{min_lin}, {max_lin}]"
            );

            let mut mixer = MixerCore::new(false);
            mixer.on_duck_audio(db, dur_ms, 1_000);
            // Feed steady 10_000 media tone and advance past ramp duration (250 ms = 12_000 frames)
            let tone = vec![10_000i16; 480 * 2];
            let mut out = vec![0i16; 480 * 2];
            for step in 0..35u64 {
                mixer.push_pcm(MixerLane::Media, &tone, 1_000 + step * 10);
                let _ = mixer.mix_period(&mut out, 1_000 + step * 10);
            }
            let measured = f32::from(out[out.len() - 2]) / 10_000.0;
            assert!(
                measured >= min_lin && measured <= max_lin,
                "duckAudio {db} dB ({}): measured linear {measured:.4} not in [{min_lin}, {max_lin}]",
                case["ios_family"]
            );
        }

        // 2. Verify iOS 15/18/26 48 kHz omitted-spf (20 ms & 40 ms) and 24 kHz Opus decoding
        for case in doc["opus_48k_cases"].as_array().unwrap() {
            let mask = case["audio_format_mask"].as_u64().unwrap();
            let spf = case["spf_header"].as_u64().unwrap() as u32;
            let rate = case["sample_rate_hz"].as_u64().unwrap() as u32;
            let enc_samples = case["encode_frame_samples"].as_u64().unwrap() as usize;

            let spec = AudioFormatSpec::from_airplay_mask(mask).expect("valid Opus mask");
            assert_eq!(spec.sample_rate, rate);
            let mut enc = UplinkEncoder::new(spec, enc_samples as u32).unwrap();
            let mut dec = DownlinkDecoder::new(spec, spf).unwrap();

            let pcm_in: Vec<i16> = (0..enc_samples)
                .map(|i| (((i * 37) % 200) as i16 - 100) * 80)
                .collect();
            let mut opus_pkt = Vec::new();
            enc.encode(&pcm_in, &mut opus_pkt).unwrap();
            assert!(!opus_pkt.is_empty());

            let mut decoded_pcm = Vec::new();
            dec.decode(&opus_pkt, &mut decoded_pcm).unwrap();
            assert_eq!(
                decoded_pcm.len(),
                enc_samples.min(960),
                "Opus case {} decoded unexpected sample count",
                case["ios_family"]
            );
        }

        // 3. Verify RadioPriority edges under --bt-coex-path=none (ZERO sysfs touches!)
        let dir = std::env::temp_dir().join(format!("cprx-ios-fix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = EnvConfig::from_env();
        cfg.bt_coex_mode = BtCoexMode::None;
        cfg.homekit_path = dir.join("homekit.bin");
        cfg.bt_cache_path = dir.join("bt-last.txt");
        cprx_iap2::bt_cache::write_bt_last(&cfg.bt_cache_path, "02:11:22:33:44:55").unwrap();

        let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
        let pk1 = PairingStore::generate_fresh(dir.join("k1.bin"))
            .unwrap()
            .public_key_bytes();
        let pk2 = PairingStore::generate_fresh(dir.join("k2.bin"))
            .unwrap()
            .public_key_bytes();
        store_init
            .upsert_controller("11111111-1111-4111-8111-111111111111".into(), pk1)
            .unwrap();
        store_init
            .upsert_controller("22222222-2222-4222-8222-222222222222".into(), pk2)
            .unwrap();
        assert_eq!(store_init.paired_count(), 2);

        let store = Arc::new(Mutex::new(store_init));
        let stop = Arc::new(AtomicBool::new(false));
        let st = SharedRuntimeState::new(
            cfg.clone(),
            Arc::clone(&stop),
            "02:11:22:33:44:56".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            "02:11:22:33:44:55".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            Arc::clone(&store),
            ActiveSessionControl::new(),
        );

        let mut last_wd_gen = 0u32;
        for step in doc["radio_priority_edges"].as_array().unwrap() {
            let action = step["action"].as_str().unwrap();
            let expected = step["expected_wifi_priority"].as_bool();
            match action {
                "mdns_ctrl_found" => {
                    let (g, tr) = st
                        .bt_coex
                        .enter_off_if_needed("mdns_ctrl_found", &stop, || false);
                    last_wd_gen = g.unwrap();
                    if tr {
                        st.emit_radio_priority(true);
                    }
                }
                "connect_watchdog" => {
                    if st
                        .bt_coex
                        .restore_if_gen(last_wd_gen, "connect_watchdog", || false)
                    {
                        log::inc_coex_watchdog();
                        st.emit_radio_priority(false);
                    }
                }
                "post_wifi_creds" => {
                    let g = st.bt_coex.allocate_handoff_gen();
                    let (run_wd, tr) =
                        st.bt_coex
                            .set_off_for_handoff(g, "post_wifi_creds", &stop, || false);
                    assert!(run_wd);
                    if tr {
                        st.emit_radio_priority(true);
                    }
                }
                "session_live" => {
                    if st.bt_coex.enter_session_live(&stop) {
                        st.emit_radio_priority(true);
                    }
                }
                "set_pairing_mode_true" => {
                    st.handle_continuity_command(ContinuityCommand::SetPairingMode {
                        active: true,
                    });
                }
                "set_pairing_mode_false" => {
                    st.handle_continuity_command(ContinuityCommand::SetPairingMode {
                        active: false,
                    });
                }
                "session_ended" => {
                    st.restore_bt_coex("session_ended");
                }
                other => panic!("unexpected radio_priority_edges action {other}"),
            }
            let drained = st.continuity_out.drain_all();
            let got = drained.into_iter().find_map(|ev| match ev {
                ContinuityEvent::RadioPriority { wifi_priority } => Some(wifi_priority),
                _ => None,
            });
            assert_eq!(got, expected, "RadioPriority mismatch on action '{action}'");
        }

        // 4. Verify ForgetDevice removes target controller & bt-last.txt, suppresses mDNS
        st.handle_continuity_command(ContinuityCommand::ForgetDevice {
            bt_mac: Some("02:11:22:33:44:55".into()),
            controller_id: Some("11111111-1111-4111-8111-111111111111".into()),
        });
        assert!(st.is_mdns_autoconnect_suppressed());
        assert!(!cfg.bt_cache_path.exists());
        assert_eq!(store.lock().unwrap().paired_count(), 1);
        assert!(
            store
                .lock()
                .unwrap()
                .find_controller("22222222-2222-4222-8222-222222222222")
                .is_some()
        );

        // 5. Verify ClearPairings clears ALL remaining controllers from PairingStore
        st.handle_continuity_command(ContinuityCommand::ClearPairings);
        assert_eq!(store.lock().unwrap().paired_count(), 0);
        let reloaded = PairingStore::load_existing(&cfg.homekit_path).unwrap();
        assert_eq!(reloaded.paired_count(), 0);

        // 6. Verify DumpDiag emits bounded DiagDump (< 16 KiB) with recorded flight ring entries
        log::emit_boot_stage("fixture_diag_marker", Some("ok"));
        st.continuity_out.drain_all();
        st.handle_continuity_command(ContinuityCommand::DumpDiag);
        let diag_ev = st
            .continuity_out
            .drain_all()
            .into_iter()
            .find(|ev| matches!(ev, ContinuityEvent::DiagDump { .. }))
            .expect("DumpDiag must emit ContinuityEvent::DiagDump");
        let line = crate::ipc::ContinuityEnvelope::event(999, diag_ev.clone())
            .to_ndjson_line()
            .expect("DiagDump line must stay <= 16 KiB");
        assert!(line.len() <= crate::ipc::MAX_IPC_LINE_BYTES);
        assert!(line.contains("fixture_diag_marker"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_pairing_mode_suppresses_rtsp_tcp_reconnect_expires_on_timeout_and_logs() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let dir = std::env::temp_dir().join(format!("cprx-pair-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = EnvConfig::from_env();
        cfg.bt_coex_mode = BtCoexMode::None;
        cfg.homekit_path = dir.join("homekit.json");
        let store = Arc::new(Mutex::new(
            PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let session_ctl = ActiveSessionControl::new();

        let st = SharedRuntimeState::new(
            cfg,
            Arc::clone(&stop),
            "02:11:22:33:44:56".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            "02:11:22:33:44:55".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            Arc::clone(&store),
            session_ctl.clone(),
        );
        let rtsp_cb = Arc::new(DaemonRtspCallbacks {
            state: Arc::clone(&st),
        });
        assert!(!rtsp_cb.should_suppress_incoming_session());

        let free_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cprx_rtsp::server::spawn_rtsp_server(
            free_port,
            0,
            Arc::clone(&store),
            None,
            Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
            session_ctl,
            Arc::clone(&stop),
        )
        .unwrap();

        // 1) Simulate live Wi-Fi priority, then enter SetPairingMode(true) with short 120 ms timeout
        assert!(st.bt_coex.enter_session_live(&stop));
        st.set_pairing_mode_for(true, Duration::from_millis(120));

        assert!(st.is_mdns_autoconnect_suppressed());
        assert!(rtsp_cb.should_suppress_incoming_session());
        let evs = st.continuity_out.drain_all();
        assert!(evs.contains(&ContinuityEvent::RadioPriority {
            wifi_priority: false
        }));

        // 2) Real TCP reconnect to RTSP port MUST be dropped immediately while pairing_mode=true
        let mut peer = TcpStream::connect(("127.0.0.1", free_port)).unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let _ = peer.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
        let mut buf = [0u8; 64];
        let closed = match peer.read(&mut buf) {
            Ok(0) => true,
            Err(_) => true,
            Ok(_) => false,
        };
        assert!(
            closed,
            "incoming RTSP TCP MUST be refused during pairing_mode=true"
        );

        let diag = log::snapshot_diag(0);
        assert!(
            diag.lines
                .iter()
                .any(|l| l
                    .contains("pairing_mode=true: suppressing CarPlay auto-reconnect source=rtsp")),
            "expected RTSP suppression marker in flight recorder: {:?}",
            diag.lines
        );

        // 3) After bounded pairing timeout expires, suppression MUST clear and OPTIONS returns 200 OK
        thread::sleep(Duration::from_millis(150));
        assert!(!st.is_mdns_autoconnect_suppressed());
        assert!(!rtsp_cb.should_suppress_incoming_session());

        let mut peer2 = TcpStream::connect(("127.0.0.1", free_port)).unwrap();
        peer2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        peer2
            .write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            .unwrap();
        let n = peer2.read(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap_or("")
                .starts_with("RTSP/1.0 200 OK"),
            "RTSP server MUST accept connections again after pairing timeout expires"
        );

        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phone_time_tracks_sources_independently_replays_when_live_and_invalidates_on_teardown() {
        let dir = std::env::temp_dir().join(format!("cprxd-phone-time-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = EnvConfig::from_env_and_args(&[]).unwrap();
        cfg.bt_coex_mode = BtCoexMode::None;
        cfg.homekit_path = dir.join("homekit.bin");
        cfg.bt_cache_path = dir.join("bt-last.txt");

        let store = Arc::new(Mutex::new(
            PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let session_ctl = ActiveSessionControl::new();
        let st = SharedRuntimeState::new(
            cfg,
            Arc::clone(&stop),
            "02:11:22:33:44:56".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            "02:11:22:33:44:55".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            store,
            session_ctl,
        );
        let rtsp_cb = DaemonRtspCallbacks {
            state: Arc::clone(&st),
        };

        // 1) Teardown with no prior time observations emits NO spurious valid=false TimeObservation
        rtsp_cb.on_session_ended("idle_test");
        let idle_evs = st.continuity_out.drain_all();
        assert!(
            !idle_evs
                .iter()
                .any(|e| matches!(e, ContinuityEvent::TimeObservation { .. })),
            "must not emit spurious time_observation on teardown when none was ever observed"
        );

        // 2) Record two independent sources (order reversed to verify deterministic replay sorting)
        let ts_sample = PhoneTimeSample {
            source: TimeObservationSource::AirplayTimesync,
            observed_mono_ms: 2000,
            utc_ms: 1_765_315_200_123,
            utc_offset_min: None,
            dst_offset_min: None,
            uncertainty_ms: Some(4),
        };
        let iap2_sample = PhoneTimeSample {
            source: TimeObservationSource::Iap2DeviceTime,
            observed_mono_ms: 2010,
            utc_ms: 1_765_315_200_000,
            utc_offset_min: Some(-300),
            dst_offset_min: Some(60),
            uncertainty_ms: Some(1000),
        };
        st.record_phone_time(ts_sample);
        st.record_phone_time(iap2_sample);

        let emitted = st.continuity_out.drain_all();
        assert_eq!(emitted, vec![ts_sample.to_event(), iap2_sample.to_event()]);

        // 3) Late-joining control.sock client receives deterministic replay ONLY when session is active
        let init_idle = st.initial_control_events_inner(false);
        assert_eq!(init_idle.len(), 1);
        assert!(matches!(
            init_idle[0],
            ContinuityEvent::RadioPriority { .. }
        ));

        let init = st.initial_control_events_inner(true);
        assert_eq!(init.len(), 4);
        assert!(matches!(init[0], ContinuityEvent::RadioPriority { .. }));
        assert!(matches!(
            init[1],
            ContinuityEvent::SessionState {
                connected: true,
                ..
            }
        ));
        assert_eq!(init[2], iap2_sample.to_event());
        assert_eq!(init[3], ts_sample.to_event());

        // 4) Single-source invalidation clears only that source and is idempotent on repeat
        st.invalidate_phone_time_source(TimeObservationSource::AirplayTimesync);
        st.invalidate_phone_time_source(TimeObservationSource::AirplayTimesync);
        let inv1 = st.continuity_out.drain_all();
        assert_eq!(inv1.len(), 1);
        assert!(matches!(
            inv1[0],
            ContinuityEvent::TimeObservation {
                source: TimeObservationSource::AirplayTimesync,
                valid: false,
                utc_ms: None,
                utc_offset_min: None,
                dst_offset_min: None,
                uncertainty_ms: None,
                ..
            }
        ));

        // Remaining iAP2 source is still replayed to new clients
        let init2 = st.initial_control_events_inner(true);
        assert_eq!(init2.len(), 3);
        assert_eq!(init2[2], iap2_sample.to_event());

        // 5) Session teardown emits valid=false for remaining active source BEFORE SessionState(false)
        //    and clears cache so subsequent clients see zero stale phone time.
        rtsp_cb.on_session_ended("teardown");
        let end_evs = st.continuity_out.drain_all();
        let inv_pos = end_evs
            .iter()
            .position(|e| {
                matches!(
                    e,
                    ContinuityEvent::TimeObservation {
                        source: TimeObservationSource::Iap2DeviceTime,
                        valid: false,
                        utc_ms: None,
                        ..
                    }
                )
            })
            .expect("expected valid=false TimeObservation for iap2_device_time on teardown");
        let disc_pos = end_evs
            .iter()
            .position(|e| {
                matches!(
                    e,
                    ContinuityEvent::SessionState {
                        connected: false,
                        ..
                    }
                )
            })
            .expect("expected SessionState(false) on teardown");
        assert!(inv_pos < disc_pos);

        let after_end = st.initial_control_events_inner(true);
        assert!(
            !after_end
                .iter()
                .any(|e| matches!(e, ContinuityEvent::TimeObservation { .. })),
            "cache must be empty after teardown"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_disconnect_refuses_rtsp_and_clears_ctrl_inviter_until_connect_session() {
        use cprx_rtsp::mdns::CarPlayCtrlPeer;
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};

        let dir = std::env::temp_dir().join(format!("cprx-disc-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = EnvConfig::from_env();
        cfg.bt_coex_mode = BtCoexMode::None;
        cfg.homekit_path = dir.join("homekit.json");
        let store = Arc::new(Mutex::new(
            PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let session_ctl = ActiveSessionControl::new();
        let st = SharedRuntimeState::new(
            cfg,
            Arc::clone(&stop),
            "02:11:22:33:44:56".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            "02:11:22:33:44:55".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            Arc::clone(&store),
            session_ctl.clone(),
        );

        // Mock `_carplay-ctrl._tcp` peer HTTP listener
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        ctrl_listener.set_nonblocking(true).unwrap();
        let invite_hits = Arc::new(AtomicU32::new(0));
        let hits_t = Arc::clone(&invite_hits);
        let stop_t = Arc::clone(&stop);
        let _ctrl_srv = thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match ctrl_listener.accept() {
                    Ok((mut s, _)) => {
                        hits_t.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        let st_sup = Arc::clone(&st);
        let inviter = CarPlayCtrlInviter::spawn(
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            session_ctl.clone(),
            Arc::clone(&stop),
            move || st_sup.is_mdns_autoconnect_suppressed(),
            |_| {},
        );
        st.set_ctrl_inviter(inviter.clone());

        let rtsp_cb = Arc::new(DaemonRtspCallbacks {
            state: Arc::clone(&st),
        });
        let rtsp_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        cprx_rtsp::server::spawn_rtsp_server(
            rtsp_port,
            0,
            Arc::clone(&store),
            None,
            Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
            session_ctl,
            Arc::clone(&stop),
        )
        .unwrap();

        let peer = CarPlayCtrlPeer {
            instance: "BenchSE._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: ctrl_port,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };

        // 1) Explicit DisconnectSession wipes cached peers and suppresses BOTH RTSP and
        //    CarPlayCtrlInviter (even if another peer discovery races in while suppressed).
        inviter.pause_for(Duration::from_millis(50));
        inviter.on_peer(peer.clone());
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: Some("02:11:22:33:44:99".into()),
        });
        thread::sleep(Duration::from_millis(120));
        assert_eq!(
            invite_hits.load(Ordering::SeqCst),
            0,
            "CarPlayCtrlInviter must not invite cached peer after DisconnectSession"
        );
        // Even a fresh peer fed directly into inviter while user_disconnected=true must not fire.
        inviter.on_peer(peer.clone());
        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            invite_hits.load(Ordering::SeqCst),
            0,
            "CarPlayCtrlInviter must stay suppressed while user_disconnected=true"
        );
        st.handle_continuity_command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: Some("02:11:22:33:44:99".into()),
        });

        let mut tcp = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let _ = tcp.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
        let mut buf = [0u8; 64];
        let refused = matches!(tcp.read(&mut buf), Ok(0) | Err(_));
        assert!(
            refused,
            "RTSP must refuse reconnect while user_disconnected"
        );

        let diag = log::snapshot_diag(0);
        assert!(
            diag.lines
                .iter()
                .any(|l| l.contains("user_disconnected=true: suppressing CarPlay auto-reconnect")),
            "expected user_disconnected suppression marker in flight recorder: {:?}",
            diag.lines
        );

        // 2) ConnectSession clears suppression without firing stale pre-disconnect cache;
        //    RTSP returns 200 OK & new peer discovery invites immediately after probe closes!
        st.handle_continuity_command(ContinuityCommand::ConnectSession { bt_mac: None });
        thread::sleep(Duration::from_millis(120));
        assert_eq!(
            invite_hits.load(Ordering::SeqCst),
            0,
            "stale pre-disconnect peer must have been cleared by DisconnectSession"
        );
        let mut tcp2 = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
        tcp2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tcp2.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
            .unwrap();
        let n = tcp2.read(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap_or("")
                .starts_with("RTSP/1.0 200 OK")
        );
        // Close the pre-auth OPTIONS probe -> on_rtsp_closed(false) clears handshake invite pause!
        drop(tcp2);

        inviter.on_peer(peer);
        for _ in 0..40 {
            if invite_hits.load(Ordering::SeqCst) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            invite_hits.load(Ordering::SeqCst) > 0,
            "CarPlayCtrlInviter must invite again after ConnectSession"
        );

        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hid_bridge_sink_returns_false_when_idle_and_logs_drops_and_parse_errors_rate_limited() {
        let dir = std::env::temp_dir().join(format!(
            "cprxd-hid-obs-test-{}-{}",
            std::process::id(),
            log::mono_us()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let mut cfg = EnvConfig::from_env();
        cfg.homekit_path = dir.join("homekit.bin");
        cfg.bt_cache_path = dir.join("bt-last.txt");
        let store = Arc::new(Mutex::new(
            PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let st = SharedRuntimeState::new(
            cfg,
            stop,
            "02:11:22:33:44:57".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x57],
            "02:11:22:33:44:57".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x57],
            store,
            ActiveSessionControl::new(),
        );
        let sink = HidBridgeSink {
            state: Arc::clone(&st),
        };

        // No active session -> both touch & knob MUST return false (never wedging KnobCoalescer).
        assert!(!sink.send_knob_report(&[0, 0, 0, 1]));
        assert!(!sink.send_touch_report(&[1, 0, 0, 0, 0]));
        assert!(!sink.send_knob_report(&[0, 0, 0, 2]));
        sink.on_parse_error(b"M keyframe\x00bad");
        sink.on_parse_error(b"T 1 999 240");

        let diag = log::snapshot_diag(0);
        assert!(
            diag.lines
                .iter()
                .any(|l| l.contains("HID_DROP_NO_SESSION: kind=knob suppressed=0")),
            "expected HID_DROP_NO_SESSION marker in flight recorder: {:?}",
            diag.lines
        );
        assert!(
            diag.lines.iter().any(
                |l| l.contains("HID_PARSE_ERR: len=14 preview=\"M keyframe.bad\" suppressed=0")
            ),
            "expected sanitized HID_PARSE_ERR marker in flight recorder: {:?}",
            diag.lines
        );
        // Verify rate limiter suppressed back-to-back repeats instead of spamming.
        let limits = st.hid_log_limits.lock().unwrap();
        assert_eq!(limits.suppressed_drops, 2);
        assert_eq!(limits.suppressed_parse_errs, 1);
        drop(limits);

        // Verify ReverseEventSender::send_hid_report returns true while open and false after close.
        let tx = ReverseEventSender::new();
        assert!(tx.send_hid_report(HID_KNOB_UUID, &[0, 0, 0, 1]));
        assert!(tx.send_touch_hid_report(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true));
        tx.close();
        assert!(!tx.send_hid_report(HID_KNOB_UUID, &[0, 0, 0, 1]));
        assert!(!tx.send_touch_hid_report(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oem_icons_monotonic_gen_invalidates_info_cache_and_logs_empty_ready_err() {
        use crate::ipc::OemIconDescriptor;
        use crate::oem_icons::png_crc32;

        fn make_valid_png_with_idat(px: u32, payload_byte: u8) -> Vec<u8> {
            let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
            let mut ihdr = Vec::new();
            ihdr.extend_from_slice(b"IHDR");
            ihdr.extend_from_slice(&px.to_be_bytes());
            ihdr.extend_from_slice(&px.to_be_bytes());
            ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
            out.extend_from_slice(&13u32.to_be_bytes());
            out.extend_from_slice(&ihdr);
            out.extend_from_slice(&png_crc32(&ihdr).to_be_bytes());

            let idat = [b'I', b'D', b'A', b'T', 0x78, 0x9c, payload_byte, 0x00, 0x01];
            out.extend_from_slice(&((idat.len() - 4) as u32).to_be_bytes());
            out.extend_from_slice(&idat);
            out.extend_from_slice(&png_crc32(&idat).to_be_bytes());

            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(b"IEND");
            out.extend_from_slice(&png_crc32(b"IEND").to_be_bytes());
            out
        }

        let dir = std::env::temp_dir().join(format!(
            "cprxd-oem-gen-test-{}-{}",
            std::process::id(),
            log::mono_us()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = EnvConfig::from_env();
        cfg.homekit_path = dir.join("homekit.bin");
        cfg.bt_cache_path = dir.join("bt-last.txt");
        cfg.oem_icon_dir = dir.join("empty-assets");
        assert!(!cfg.advertise_aac_lc, "AAC-LC 102 must default off");
        assert_eq!(
            airplay_features_for_config(false) & crate::AIRPLAY_FEATURE_AUDIO_AAC_LC,
            0
        );
        assert_ne!(
            airplay_features_for_config(true) & crate::AIRPLAY_FEATURE_AUDIO_AAC_LC,
            0
        );

        let store = Arc::new(Mutex::new(
            PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
        ));
        let st = SharedRuntimeState::new(
            cfg,
            Arc::new(AtomicBool::new(false)),
            "02:11:22:33:44:58".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x58],
            "02:11:22:33:44:58".into(),
            [2, 0x11, 0x22, 0x33, 0x44, 0x58],
            store,
            ActiveSessionControl::new(),
        );
        let rtsp_cb = DaemonRtspCallbacks {
            state: Arc::clone(&st),
        };

        // 1) GET /info with 0 icons must log OEM_ICONS_EMPTY loudly and omit stream_type=102
        let empty_info = rtsp_cb.info_bplist_bytes();
        let dec_empty = bplist::decode(&empty_info).expect("decode empty-icon /info");
        assert!(dec_empty.get("oemIcons").is_none());
        let fmts = dec_empty
            .get("audioFormats")
            .and_then(cprx_rtsp::bplist::Plist::as_array)
            .unwrap();
        assert_eq!(fmts.len(), 8);

        // 2) SetOemIcons with 1 valid icon + 1 missing icon logs both OEM_ICON_ERR & OEM_ICONS_READY
        let icon_a = dir.join("icon-a-120.png");
        let icon_b = dir.join("icon-b-120.png");
        let bytes_a = make_valid_png_with_idat(120, 0x63);
        let bytes_b = make_valid_png_with_idat(120, 0x77);
        std::fs::write(&icon_a, &bytes_a).unwrap();
        std::fs::write(&icon_b, &bytes_b).unwrap();

        st.handle_continuity_command(ContinuityCommand::SetOemIcons {
            label: "Vehicle".into(),
            icons: vec![
                OemIconDescriptor {
                    width_px: 120,
                    height_px: 120,
                    prerendered: true,
                    path: Some(icon_a.to_string_lossy().into_owned()),
                    byte_len: bytes_a.len(),
                },
                OemIconDescriptor {
                    width_px: 180,
                    height_px: 180,
                    prerendered: true,
                    path: Some(
                        dir.join("does-not-exist.png")
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    byte_len: 0,
                },
            ],
        });
        assert_eq!(st.oem_icons_gen.load(Ordering::Acquire), 1);
        let info_a = rtsp_cb.info_bplist_bytes();
        assert!(
            info_a
                .windows(bytes_a.len())
                .any(|w| w == bytes_a.as_slice())
        );

        // 3) Replacing 1 icon with a DIFFERENT 1 icon (same count=1, same label="Vehicle") MUST
        //    bump oem_icons_gen and invalidate info_cache!
        st.handle_continuity_command(ContinuityCommand::SetOemIcons {
            label: "Vehicle".into(),
            icons: vec![OemIconDescriptor {
                width_px: 120,
                height_px: 120,
                prerendered: true,
                path: Some(icon_b.to_string_lossy().into_owned()),
                byte_len: bytes_b.len(),
            }],
        });
        assert_eq!(st.oem_icons_gen.load(Ordering::Acquire), 2);
        let info_b = rtsp_cb.info_bplist_bytes();
        assert_ne!(info_a, info_b);
        assert!(
            info_b
                .windows(bytes_b.len())
                .any(|w| w == bytes_b.as_slice())
        );

        // 4) on_disable_bluetooth emits explicit action log & ContinuityEvent::DisableBluetooth
        rtsp_cb.on_disable_bluetooth("aa:bb:cc:dd:ee:ff");
        let evs = st.continuity_out.drain_all();
        assert!(evs.iter().any(|e| matches!(
            e,
            ContinuityEvent::DisableBluetooth { device_id } if device_id == "aa:bb:cc:dd:ee:ff"
        )));

        let diag = log::snapshot_diag(0);
        assert!(
            diag.lines.iter().any(|l| l.contains("OEM_ICONS_EMPTY:")),
            "expected OEM_ICONS_EMPTY in flight recorder: {:?}",
            diag.lines
        );
        assert!(
            diag.lines
                .iter()
                .any(|l| l.contains("OEM_ICON_ERR: source=ipc")),
            "expected OEM_ICON_ERR in flight recorder: {:?}",
            diag.lines
        );
        assert!(
            diag.lines
                .iter()
                .any(|l| l.contains("OEM_ICONS_READY: source=ipc label=\"Vehicle\" count=1")),
            "expected OEM_ICONS_READY in flight recorder: {:?}",
            diag.lines
        );
        assert!(
            diag.lines
                .iter()
                .any(|l| l.contains("DISABLE_BLUETOOTH: device_id=aa:bb:cc:dd:ee:ff action=")),
            "expected explicit DISABLE_BLUETOOTH action log: {:?}",
            diag.lines
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
