// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

use crate::config::{AcHomeMode, EnvConfig, KnobMode};
use crate::ipc::{
    CallDirection, CallStatus, CarPlayCallState, CarPlayHidAction, CarPlayManeuverType,
    CarPlayRouteGuidance, CarPlayRouteState, ContinuityClient, ContinuityCommand,
    ContinuityEnvelope, ContinuityEvent, ContinuityMessage, DistanceUnits, Entity, HidInputMode,
    ModeStateSnapshot, ModeTransferType, NmeaSentenceMask, ResourceConstraint, SpeechMode,
    SpeechState,
};
use crate::log;
use crate::oem_icons::{ValidatedOemIcon, load_oem_icon_file, load_oem_icons_from_dir};
use crate::{AIRPLAY_FEATURES_BASE, cprx_err, cprx_info, cprx_life};
use cprx_hap::store::PairingStore;
use cprx_hid::descriptors::{
    DISPLAY_MAIN_UUID, HID_AC_HOME_UUID, HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID,
    HID_TOUCH_UUID, KnobProfile,
};
use cprx_hid::pll::VideoFramePll;
use cprx_hid::udp_bridge::HidOutputSink;
use cprx_iap2::bt_cache::clear_bt_last;
use cprx_iap2::control::{
    Iap2ControlSession, Iap2Event, Iap2SessionConfig, Iap2TransportMode, LocationMask,
};
use cprx_media::mixer::{AudioMixerHandle, MixerCallbacks};
use cprx_media::rtp_audio::{RtpAudioStreamConfig, RtpAudioStreamHandle, spawn_rtp_audio_stream};
use cprx_media::screen::{ScreenStreamConfig, ScreenStreamHandle, spawn_screen_receiver};
use cprx_rtsp::bplist;
use cprx_rtsp::events::{EventPriority, ReverseEventSender};
use cprx_rtsp::info::{AccessoryInfoConfig, OemIconInfo, build_info_plist};
use cprx_rtsp::server::{
    ActiveSessionControl, AudioStreamSetup, RtspCallbacks, WireModesState,
    build_change_modes_plist,
};
use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, UdpSocket};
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

type InfoCacheEntry = ((bool, String, String, String, usize), Vec<u8>);

#[derive(Default)]
struct BtCoexInner {
    path: Option<std::path::PathBuf>,
    off: bool,
    gen_id: u32,
    bt_pairing: bool,
    session_live: bool,
}

/// Lock-serialized controller for WL12xx Wi-Fi/BT TDM coex (`/sys/.../wl12xx*/bt_coex_state`).
/// Keeping `(path, off, gen_id, bt_pairing, session_live)` behind one `Mutex` eliminates every
/// watchdog/session_live/bt_pairing/shutdown TOCTOU race and guarantees `bt_coex_state=1` is
/// always restored during *Pair Phone*, disconnect, timeout, or daemon exit.
pub(crate) struct BtCoexController {
    inner: Mutex<BtCoexInner>,
}

impl BtCoexController {
    fn new_auto() -> Self {
        Self {
            inner: Mutex::new(BtCoexInner {
                path: discover_wl12xx_bt_coex_path(),
                off: false,
                gen_id: 0,
                bt_pairing: false,
                session_live: false,
            }),
        }
    }

    #[cfg(test)]
    fn with_path(path: std::path::PathBuf) -> Self {
        Self {
            inner: Mutex::new(BtCoexInner {
                path: Some(path),
                off: false,
                gen_id: 0,
                bt_pairing: false,
                session_live: false,
            }),
        }
    }

    fn current_gen(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .gen_id
    }

    fn is_bt_pairing(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .bt_pairing
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace):
    /// - Entering pairing immediately restores `bt_coex_state=1` and cancels any pending handoff.
    /// - Leaving pairing re-applies `bt_coex_state=0` ONLY if a CarPlay session is still live.
    fn set_bt_pairing(&self, active: bool, stop: &AtomicBool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.bt_pairing = active;
        if active {
            st.gen_id = st.gen_id.wrapping_add(1);
            if st.off {
                st.off = false;
                if let Some(ref p) = st.path {
                    let _ = std::fs::write(p, "1\n");
                }
                cprx_life!("BT_COEX", "state=1 reason=bt_pairing");
            }
        } else if st.session_live && !st.off && !stop.load(Ordering::SeqCst) {
            if st.path.is_none() {
                st.path = discover_wl12xx_bt_coex_path();
            }
            if let Some(ref path) = st.path
                && std::fs::write(path, "0\n").is_ok()
            {
                cprx_life!(
                    "BT_COEX",
                    "state=0 reason=bt_pairing_end path={}",
                    path.display()
                );
                st.off = true;
            }
        }
    }

    fn clear_bt_pairing_for_handoff(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.bt_pairing = false;
    }

    fn allocate_handoff_gen(&self) -> u32 {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.gen_id = st.gen_id.wrapping_add(1);
        st.gen_id
    }

    /// Sets `bt_coex_state=0` under `expected_gen`. Returns `true` whenever `st.off` is now `true`
    /// under `expected_gen` (including if it was already `true`), signaling the caller MUST run the
    /// 8 s connect watchdog so an already-off transition never orphans `bt_coex_state=0`.
    fn set_off_for_handoff(
        &self,
        expected_gen: u32,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) || st.bt_pairing || st.gen_id != expected_gen || is_active()
        {
            return false;
        }
        if st.off {
            return true;
        }
        if st.path.is_none() {
            st.path = discover_wl12xx_bt_coex_path();
        }
        let Some(path) = st.path.as_ref() else {
            return false;
        };
        if std::fs::write(path, "0\n").is_ok() {
            cprx_life!("BT_COEX", "state=0 reason={reason} path={}", path.display());
            st.off = true;
            true
        } else {
            false
        }
    }

    /// Immediately sets `bt_coex_state=0` ONLY on an actual `1 -> 0` transition (never disturbing an
    /// active connect watchdog if already `0`, and never while a BT pairing window is open).
    fn enter_off_if_needed(
        &self,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> Option<u32> {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) || st.bt_pairing || st.off {
            return None;
        }
        if st.path.is_none() {
            st.path = discover_wl12xx_bt_coex_path();
        }
        let path = st.path.as_ref()?;
        if std::fs::write(path, "0\n").is_ok() {
            cprx_life!("BT_COEX", "state=0 reason={reason} path={}", path.display());
            st.off = true;
            st.gen_id = st.gen_id.wrapping_add(1);
            if is_active() {
                None
            } else {
                Some(st.gen_id)
            }
        } else {
            None
        }
    }

    /// Atomically supersedes every pending connect watchdog and ensures `bt_coex_state=0` for a
    /// live CarPlay session (strictly serialized against `restore_if_gen` & `set_bt_pairing`).
    fn enter_session_live(&self, stop: &AtomicBool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        if stop.load(Ordering::SeqCst) || st.bt_pairing || st.off {
            return;
        }
        if st.path.is_none() {
            st.path = discover_wl12xx_bt_coex_path();
        }
        if let Some(ref path) = st.path
            && std::fs::write(path, "0\n").is_ok()
        {
            cprx_life!("BT_COEX", "state=0 reason=session_live path={}", path.display());
            st.off = true;
        }
    }

    /// Restores `bt_coex_state=1` ONLY if `expected_gen` is still current AND no CarPlay session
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
        if st.off {
            st.off = false;
            st.gen_id = st.gen_id.wrapping_add(1);
            if let Some(ref p) = st.path {
                let _ = std::fs::write(p, "1\n");
            }
            cprx_life!("BT_COEX", "state=1 reason={reason}");
            true
        } else {
            false
        }
    }

    /// Unconditionally cancels all pending watchdogs and restores `bt_coex_state=1` if disabled.
    fn restore_unconditional(&self, reason: &str) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = false;
        st.gen_id = st.gen_id.wrapping_add(1);
        if st.off {
            st.off = false;
            if let Some(ref p) = st.path {
                let _ = std::fs::write(p, "1\n");
            }
            cprx_life!("BT_COEX", "state=1 reason={reason}");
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
    pub info_cache: Mutex<Option<InfoCacheEntry>>,
    pub location_active: AtomicBool,
    pub location_mask: Mutex<LocationMask>,
    pub pll: Arc<VideoFramePll>,
    pub hid_session_reset: AtomicBool,
    pub screen_handle: Mutex<Option<ScreenStreamHandle>>,
    pub audio_mixer: Mutex<Option<AudioMixerHandle>>,
    pub audio_streams: Mutex<Vec<RtpAudioStreamHandle>>,
    pub session_ctl: ActiveSessionControl,
    pub session_gen: AtomicU32,
    pub continuity_out: ContinuityOutbox,
    pub store: Arc<Mutex<PairingStore>>,
    #[cfg(target_os = "linux")]
    pub mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    bt_coex: BtCoexController,
    disconnect_cmd_active: AtomicBool,
    auto_connect_suppress_until: Mutex<Option<Instant>>,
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
            info_cache: Mutex::new(None),
            location_active: AtomicBool::new(false),
            location_mask: Mutex::new(LocationMask::default()),
            pll: Arc::new(VideoFramePll::new()),
            hid_session_reset: AtomicBool::new(false),
            screen_handle: Mutex::new(None),
            audio_mixer: Mutex::new(None),
            audio_streams: Mutex::new(Vec::new()),
            session_ctl,
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::default(),
            store,
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            bt_coex: BtCoexController::new_auto(),
            disconnect_cmd_active: AtomicBool::new(false),
            auto_connect_suppress_until: Mutex::new(None),
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            bt_ctl: Mutex::new(None),
        })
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

    /// Always restores WL12xx `bt_coex_state=1` (if we disabled it) and cancels any pending handoff
    /// delay or 8 s connect watchdog. Safe to call from any lifecycle exit or shutdown path.
    pub fn restore_bt_coex(&self, reason: &str) {
        let _ = self.bt_coex.restore_unconditional(reason);
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace).
    #[allow(dead_code)]
    pub fn set_bt_pairing_window(&self, active: bool) {
        self.bt_coex.set_bt_pairing(active, &self.stop);
    }

    /// Returns `true` when `_carplay-ctrl` auto-invites and `bt_coex_state=0` must be suppressed
    /// (during the 25 s explicit `DisconnectSession` cooldown OR while BlueZ *Pair Phone* is open).
    #[allow(dead_code)]
    pub fn is_mdns_autoconnect_suppressed(&self) -> bool {
        if self.bt_coex.is_bt_pairing() {
            return true;
        }
        self.auto_connect_suppress_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Suppresses automatic mDNS re-invites and `mdns_ctrl_found` `bt_coex_state=0` for `dur`
    /// (cleared early as soon as a freshly paired/bootstrapped phone sends `WifiCredentialsSent`).
    pub fn suppress_mdns_autoconnect_for(&self, dur: Duration) {
        if let Ok(mut g) = self.auto_connect_suppress_until.lock() {
            *g = Some(Instant::now() + dur);
        }
    }

    pub fn clear_mdns_autoconnect_suppression(&self) {
        if let Ok(mut g) = self.auto_connect_suppress_until.lock() {
            *g = None;
        }
    }

    /// Immediately sets `bt_coex_state=0` (if not already off) and arms an 8 s connect watchdog
    /// that automatically restores `1` if RTSP never reaches `RECORD`.
    pub fn enter_wifi_coex_off(self: &Arc<Self>, reason: &str) {
        let Some(my_gen) =
            self.bt_coex
                .enter_off_if_needed(reason, &self.stop, || self.session_ctl.is_active())
        else {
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
                let _ = st_wd.bt_coex.restore_if_gen(my_gen, "connect_watchdog", || {
                    st_wd.session_ctl.is_active()
                });
            })
            .is_err()
        {
            let _ = self.bt_coex.restore_if_gen(my_gen, "watchdog_spawn_failed", || {
                self.session_ctl.is_active()
            });
        }
    }

    /// Scheduled right after BT iAP2 `WifiCredentialsSent`:
    /// 1) Immediately pauses BT paging 8 s + boosts mDNS discovery.
    /// 2) After 280 ms (once iOS `carkitd` finishes absorbing `0x5703`), disconnects BT ACL cleanly
    ///    (preserving `bt-last.txt`) and sets `bt_coex_state=0` BEFORE Wi-Fi join / DHCP / mDNS / RTSP.
    /// 3) Guards with an 8 s connect watchdog restoring `bt_coex_state=1` if RTSP never opens
    ///    (including if `bt_coex_state` was already `0` or if thread spawn fails).
    #[allow(dead_code)]
    pub fn schedule_post_creds_handoff(self: &Arc<Self>) {
        // Fresh BT iAP2 WifiCredentialsSent clears any prior DisconnectSession / pairing suppression!
        self.clear_mdns_autoconnect_suppression();
        self.disconnect_cmd_active.store(false, Ordering::SeqCst);
        self.bt_coex.clear_bt_pairing_for_handoff();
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
                st.disconnect_bt_acl_keep_cache();
                if !st.bt_coex.set_off_for_handoff(
                    my_gen,
                    "post_wifi_creds",
                    &st.stop,
                    || st.session_ctl.is_active(),
                ) {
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
                let _ = st.bt_coex.restore_if_gen(my_gen, "connect_watchdog", || {
                    st.session_ctl.is_active()
                });
            })
            .is_err()
        {
            let _ = self.bt_coex.restore_if_gen(my_gen, "handoff_spawn_failed", || {
                self.session_ctl.is_active()
            });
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
            features: AIRPLAY_FEATURES_BASE,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: self.cfg.bt_alias.clone(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid,
            pk_bytes,
            night_mode: self.night_mode.load(Ordering::Relaxed),
            right_hand_drive: self.cfg.right_hand_drive,
            max_fps: self.cfg.max_fps,
            primary_input_device: self.cfg.primary_input as u8,
            hid_multitouch: self.cfg.hid_mt,
            knob_profile: match self.cfg.knob_mode {
                KnobMode::Full => KnobProfile::MazdaFull,
                KnobMode::AppleDial => KnobProfile::AppleSpecDial,
            },
            oem_icon_label: oem_label,
            oem_icons,
            // Full 100% GPL-3.0 codec stack: L16 BE PCM + AAC-LC (MPL-2.0) + Opus (BSD-3-Clause)
            advertise_aac_lc: true,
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
        let icon_count = self.oem_icons.lock().map(|g| g.len()).unwrap_or(0);
        let key = (night, wifi_mac, bt_mac, oem_label, icon_count);

        if let Ok(g) = self.info_cache.lock()
            && let Some((ref cached_key, ref bytes)) = *g
            && *cached_key == key
        {
            return bytes.clone();
        }
        let encoded = bplist::encode(&build_info_plist(&self.build_info_config())).unwrap_or_default();
        if let Ok(mut g) = self.info_cache.lock() {
            *g = Some((key, encoded.clone()));
        }
        encoded
    }

    fn load_oem_icons_if_empty(&self) {
        let icons = load_oem_icons_from_dir(&self.cfg.oem_icon_dir);
        if !icons.is_empty()
            && let Ok(mut g) = self.oem_icons.lock()
            && g.is_empty()
        {
            *g = icons;
            drop(g);
            if let Ok(mut c) = self.info_cache.lock() {
                *c = None;
            }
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
                    *g = label;
                }
                let mut loaded = Vec::new();
                for desc in icons {
                    if let Some(p) = desc.path.as_deref()
                        && let Ok(ic) = load_oem_icon_file(Path::new(p), desc.prerendered)
                    {
                        loaded.push(ic);
                    }
                }
                if !loaded.is_empty()
                    && let Ok(mut g) = self.oem_icons.lock()
                {
                    *g = loaded;
                }
                if let Ok(mut c) = self.info_cache.lock() {
                    *c = None;
                }
            }
            ContinuityCommand::SendLocation { nmea_sentences, .. } => {
                if !self.location_active.load(Ordering::Relaxed) {
                    return;
                }
                let mask = self
                    .location_mask
                    .lock()
                    .map(|g| *g)
                    .unwrap_or_default();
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
                cprx_life!(
                    "DISCONNECT_SESSION",
                    "reason=ipc_command clear_bt_last={clear_flag} bt_mac={bt_mac:?}"
                );
                // Suppress automatic `_carplay-ctrl` re-invite & `bt_coex_state=0` for 25 s
                // (cleared early on fresh BT iAP2 `WifiCredentialsSent`) so *Pair New Phone*
                // is never hijacked back by a phone still associated to the Wi-Fi AP!
                self.suppress_mdns_autoconnect_for(Duration::from_secs(25));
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
                    ctl.request_disconnect_with_hold(bt_mac, clear_flag, Duration::from_secs(25));
                }
                self.session_ctl.disconnect_active();
                self.restore_bt_coex("disconnect_cmd");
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
            let _ = thread::Builder::new().name("cprx-hid-pulse".into()).spawn(move || {
                match ac_home_mode {
                    AcHomeMode::SoftHome => {
                        // Synthetic 105 ms touch tap on the CarPlay dock Home button (works on iOS 15-26 with HIGHFI_TOUCH+KNOBS!)
                        let down = build_touch_tap_report(hid_mt, true, soft_home_xy.0, soft_home_xy.1);
                        let up = build_touch_tap_report(hid_mt, false, soft_home_xy.0, soft_home_xy.1);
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
            let _ = thread::Builder::new().name("cprx-siri-pulse".into()).spawn(move || {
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
    let _ = thread::Builder::new().name("cprx-hid-1b".into()).spawn(move || {
        tx.send_hid_report(uuid, &[code]);
        thread::sleep(Duration::from_millis(75));
        tx.send_hid_report(uuid, &[0x00]);
    });
}

fn snapshot_from_wire_modes(m: &WireModesState, screen_accessory_override: bool) -> ModeStateSnapshot {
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
            "GL{:02X}{:02X}{:02X}{:02X}",
            wifi_bssid[2], wifi_bssid[3], wifi_bssid[4], wifi_bssid[5]
        );
        Some(Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: self.state.cfg.bt_alias.clone(),
            model: "Greenlight-Gen1".into(),
            manufacturer: "Greenlight".into(),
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

    fn on_rtsp_accepted(&self, peer: &str) {
        log::emit_boot_stage("rtsp_accept", Some(peer));
        self.state.pause_bt_paging(Duration::from_secs(6));
        self.state.enter_wifi_coex_off("rtsp_accept");
    }

    fn on_pair_verify_ok(&self, controller_id: &str) {
        log::emit_boot_stage("pair_verify_ok", Some(controller_id));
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
        cprx_life!("RTSP_SETUP", "device={device_name:?}");
    }

    fn on_session_live(&self, device_name: Option<String>, _event_tx: ReverseEventSender) {
        cprx_life!(
            "SESSION_CONNECTED",
            "device={device_name:?} wireless=true"
        );
        self.state.hid_session_reset.store(true, Ordering::Release);
        self.state
            .disconnect_cmd_active
            .store(false, Ordering::SeqCst);
        self.state.bt_coex.enter_session_live(&self.state.stop);
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(true);
        }
        self.state.continuity_out.push(ContinuityEvent::SessionState {
            connected: true,
            device_name,
            wireless: true,
        });
        // Defer Wi-Fi iAP2 (`start_wifi_iap2`) until AFTER `SCREEN_FIRST_IDR` (with a 600 ms
        // fallback if Screen stream doesn't open) so MFi I2C + `accessoryd` XPC never contend
        // with `SETUP Screen` / first H.264 IDR frame!
        let sess_gen = self.state.session_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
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
        self.state.location_active.store(false, Ordering::SeqCst);
        self.state.pll.reset();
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
        #[cfg(target_os = "linux")]
        if !from_disconnect_cmd && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.boost_mdns_discovery();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = from_disconnect_cmd;
        self.state.restore_bt_coex("session_ended");
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(false);
        }
        self.state.continuity_out.push(ContinuityEvent::SessionState {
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
            fallback_decoder: self.state.cfg.decoder.clone(),
            screen_rcvbuf: self.state.cfg.screen_rcvbuf,
        };
        let state_kf = Arc::clone(&self.state);
        let state_idr = Arc::clone(&self.state);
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
            |cadence| {
                cprx_life!("SCREEN_CADENCE", "{cadence}");
            },
            move || {
                state_kf.request_keyframe();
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
            if msg.starts_with("CARPLAY_AUDIO_") || msg.starts_with("CARPLAY_MIC_") {
                cprx_life!("AUDIO_DATA", "{msg}");
            } else {
                cprx_err!("AUDIO_STREAM: {msg}");
            }
        })?;
        cprx_life!(
            "CARPLAY_OPEN_AUDIO",
            "stream_type={} audio_type={} duplex={} format=0x{:x} spf={} lane={:?} data_port={}",
            setup.stream_type,
            setup.audio_type,
            setup.input,
            setup.audio_format,
            setup.spf,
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
        cprx_life!("DISABLE_BLUETOOTH", "device_id={device_id}");
        if self.state.cfg.bt_disable_on_iap2 {
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = self.state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                let mac = if device_id.is_empty() {
                    None
                } else {
                    Some(device_id.to_string())
                };
                ctl.request_disconnect(mac, false);
            }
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

/// Spawns the Continuity IPC thread (primary Unix stream + localhost UDP fallback).
pub fn spawn_continuity_loop(state: Arc<SharedRuntimeState>, stop: Arc<AtomicBool>) {
    let _ = thread::Builder::new()
        .name("cprx-continuity".into())
        .spawn(move || {
            let udp_rx = UdpSocket::bind(&state.cfg.continuity_cmd_udp).ok();
            if let Some(ref s) = udp_rx {
                let _ = s.set_nonblocking(true);
            }
            let udp_tx = UdpSocket::bind("127.0.0.1:0").ok();
            let udp_evt_target: Option<SocketAddr> = state.cfg.continuity_evt_udp.parse().ok();

            let mut client: Option<ContinuityClient> = None;
            let mut udp_buf = [0u8; 8192];

            while !stop.load(Ordering::Relaxed) {
                if client.is_none()
                    && let Ok(mut c) = ContinuityClient::connect(&state.cfg.continuity_sock)
                {
                    let _ = c.set_nonblocking(true);
                    if c.send_hello(log::mono_ms()).is_ok() {
                        cprx_info!("Continuity Unix IPC connected");
                        client = Some(c);
                    }
                }

                // Flush outbound Continuity events
                let events = state.continuity_out.drain_all();
                for ev in events {
                    if let Some(ref mut c) = client {
                        if c.send_event(log::mono_ms(), ev.clone()).is_err() {
                            client = None;
                        }
                    } else if let (Some(s), Some(dst)) = (&udp_tx, udp_evt_target)
                        && let Ok(line) = ContinuityEnvelope::event(log::mono_ms(), ev).to_ndjson_line()
                    {
                        let _ = s.send_to(line.as_bytes(), dst);
                    }
                }

                // Poll inbound Continuity commands on Unix stream AND always drain localhost UDP 49877
                // (so bench/HIL injectors work while outbound events stay Unix-only when connected!)
                if let Some(ref mut c) = client {
                    loop {
                        match c.recv_command() {
                            Ok(Some(cmd)) => state.handle_continuity_command(cmd),
                            Ok(None) => {
                                cprx_info!("Continuity Unix IPC EOF; will reconnect");
                                client = None;
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => {
                                cprx_info!("Continuity Unix IPC error ({e}); reconnecting");
                                client = None;
                                break;
                            }
                        }
                    }
                }
                if let Some(ref s) = udp_rx {
                    while let Ok((n, _)) = s.recv_from(&mut udp_buf) {
                        if let Ok(line) = std::str::from_utf8(&udp_buf[..n])
                            && let Ok(env) = ContinuityEnvelope::from_ndjson_line(line)
                            && let ContinuityMessage::Command(cmd) = env.body
                        {
                            state.handle_continuity_command(cmd);
                        }
                    }
                }

                thread::sleep(Duration::from_millis(if client.is_some() { 15 } else { 250 }));
            }
        });
}

/// Bridges `cprx-hid` 50->60 Hz PWL-EMA touch & knob outputs into the active AirPlay session.
pub struct HidBridgeSink {
    pub state: Arc<SharedRuntimeState>,
}

impl HidOutputSink for HidBridgeSink {
    fn send_touch_report(&self, report: &[u8]) {
        if let Some(tx) = self.state.session_ctl.event_sender() {
            tx.send_touch_hid_report(HID_TOUCH_UUID, report, self.state.cfg.touch_coalesce);
        }
    }

    fn send_knob_report(&self, report: &[u8; 4]) {
        if let Some(tx) = self.state.session_ctl.event_sender() {
            tx.send_hid_report(HID_KNOB_UUID, report);
        }
    }

    fn on_keyframe_request(&self) {
        self.state.request_keyframe();
    }

    fn on_mode_take(&self) {
        if let Some(tx) = self.state.session_ctl.event_sender() {
            let pl = build_change_modes_plist(Some((1, 500, 500)), None, None, None, None);
            tx.send_command("changeModes", pl, EventPriority::Control);
        }
    }

    fn on_mode_untake(&self) {
        if let Some(tx) = self.state.session_ctl.event_sender() {
            let pl = build_change_modes_plist(Some((2, 100, 100)), None, None, None, None);
            tx.send_command("changeModes", pl, EventPriority::Control);
            tx.send_request_ui("");
        }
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
        let dir = std::env::temp_dir().join(format!(
            "cprx-coex-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let coex_path = dir.join("bt_coex_state");
        std::fs::write(&coex_path, "1\n").unwrap();

        let stop = AtomicBool::new(false);
        let ctl = BtCoexController::with_path(coex_path.clone());

        // 1) Overlapping enter_off_if_needed + handoff must never drop the watchdog!
        let g1 = ctl
            .enter_off_if_needed("mdns_ctrl_found", &stop, || false)
            .expect("1->0 transition must return watchdog gen");
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // Second enter_off_if_needed while already off must NOT disturb g1
        assert_eq!(
            ctl.enter_off_if_needed("rtsp_accept", &stop, || false),
            None
        );
        assert_eq!(ctl.current_gen(), g1);

        // Overlapping post-creds handoff allocates g2 and STILL returns true so it owns the watchdog
        let g2 = ctl.allocate_handoff_gen();
        assert_ne!(g1, g2);
        assert!(ctl.set_off_for_handoff(g2, "post_wifi_creds", &stop, || false));
        // Stale g1 watchdog is a no-op; live g2 watchdog restores "1\n"
        assert!(!ctl.restore_if_gen(g1, "stale_wd", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        assert!(ctl.restore_if_gen(g2, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        // 2) Stale-gen watchdog after enter_session_live (or when is_active=true) is a no-op
        let g3 = ctl
            .enter_off_if_needed("rtsp_accept", &stop, || false)
            .expect("must transition 1->0");
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // Active session check blocks restore even for matching gen
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || true));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // enter_session_live supersedes g3 atomically under the mutex
        ctl.enter_session_live(&stop);
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 2b) Live session + Pair Phone (bt_pairing=true) restores "1\n" and blocks set_off;
        //     closing bt_pairing while session is still live automatically re-applies "0\n"!
        ctl.set_bt_pairing(true, &stop);
        assert!(ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("mdns_during_pair", &stop, || false),
            None
        );
        let g_pair = ctl.allocate_handoff_gen();
        assert!(!ctl.set_off_for_handoff(
            g_pair,
            "handoff_during_pair",
            &stop,
            || false
        ));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        ctl.set_bt_pairing(false, &stop);
        assert!(!ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 3) Shutdown sets stop=true BEFORE restore_unconditional; subsequent set_off is blocked
        stop.store(true, Ordering::SeqCst);
        assert!(ctl.restore_unconditional("shutdown"));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("late_mdns", &stop, || false),
            None
        );
        let g4 = ctl.allocate_handoff_gen();
        assert!(!ctl.set_off_for_handoff(g4, "late_handoff", &stop, || false));
        ctl.enter_session_live(&stop);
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
    fn disconnect_session_suppresses_mdns_autoconnect_until_cleared_by_wifi_creds() {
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
        assert!(!st.is_mdns_autoconnect_suppressed());
        st.suppress_mdns_autoconnect_for(Duration::from_secs(25));
        assert!(st.is_mdns_autoconnect_suppressed());
        st.clear_mdns_autoconnect_suppression();
        assert!(!st.is_mdns_autoconnect_suppressed());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
