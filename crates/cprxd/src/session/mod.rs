// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

mod bt_map;
mod coex;
mod continuity;
mod hid_sink;
mod info_cache;
mod phone_time;
mod rtsp_callbacks;
#[cfg(test)]
mod tests;

pub use continuity::{ContinuityOutbox, spawn_continuity_loop};
pub use hid_sink::{DaemonMixerCallbacks, HidBridgeSink};
pub use rtsp_callbacks::DaemonRtspCallbacks;

use self::bt_map::{BtControllerMap, map_path_for_homekit};
use self::coex::BtCoexController;
use self::hid_sink::{HID_WARN_LOG_INTERVAL, HidLogLimits};
use self::phone_time::PhoneTimeTracker;
use crate::config::EnvConfig;
use crate::ipc::{ContinuityCommand, ContinuityEvent, PhoneTimeSample, TimeObservationSource};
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
use cprx_rtsp::server::ActiveSessionControl;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type InfoCacheEntry = ((bool, String, String, String, u32), Vec<u8>);

pub const DEFAULT_PAIRING_MODE_TIMEOUT: Duration = Duration::from_secs(180);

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
    pub hid_wake: Option<Arc<WakeNotifier>>,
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
    pub(super) bt_controller_map_lock: Mutex<()>,
    pub(super) last_bt_peer_mac: Mutex<Option<(String, Instant)>>,
    #[cfg(target_os = "linux")]
    pub mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    pub ctrl_inviter: Mutex<Option<CarPlayCtrlInviter>>,
    bt_coex: BtCoexController,
    pub(crate) post_creds_rfcomm: PostCredsRfcommWaiter,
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
            oem_label: Mutex::new(oem_label),
            oem_icons: Mutex::new(Vec::new()),
            oem_icons_gen: AtomicU32::new(0),
            info_cache: Mutex::new(None),
            location_active: AtomicBool::new(false),
            location_mask: Mutex::new(LocationMask::default()),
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
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::new(),
            store,
            bt_controller_map_lock: Mutex::new(()),
            last_bt_peer_mac: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            ctrl_inviter: Mutex::new(None),
            bt_coex: BtCoexController::new(coex_mode),
            post_creds_rfcomm: PostCredsRfcommWaiter::default(),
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
    /// can persist a 1:1 `bt_mac -> controller_id` mapping in `bt-controller-map.txt`.
    #[allow(dead_code)]
    pub fn record_bt_peer_mac(&self, peer_mac: &str) {
        let Some(bytes) = parse_mac(peer_mac) else {
            return;
        };
        if let Ok(mut g) = self.last_bt_peer_mac.lock() {
            *g = Some((format_mac(&bytes), Instant::now()));
        }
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
        let Ok(_guard) = self.bt_controller_map_lock.lock() else {
            return;
        };
        let mut map = match BtControllerMap::load(&map_path) {
            Ok(m) => m,
            Err(e) => {
                cprx_err!(
                    "BT_CONTROLLER_MAP load failed ({}): {e}",
                    map_path.display()
                );
                return;
            }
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

    /// Scheduled right after BT iAP2 `WifiCredentialsSent`:
    /// 1) Immediately pauses BT paging 8 s + boosts mDNS discovery + arms `post_creds_rfcomm`.
    /// 2) Waits directly for `cprx-iap2-bt` to close RFCOMM (`BtStatusEvent::RfcommClosed`, bounded
    ///    by `POST_WIFI_CREDS_CLOSE_WAIT_CAP = 550 ms`), eliminating blind sleep coupling.
    /// 3) Synchronously disconnects BT ACL and waits up to `POST_WIFI_DISCONNECT_WAIT` (`1,200 ms`,
    ///    returning immediately once `Device1.Connected=false`) while `bt_coex_state=1` is still
    ///    active so `LMP_DETACH` finishes cleanly over the air.
    /// 4) Only AFTER BT ACL disconnect completes, requests `wifi_priority=true` (`bt_coex_state=0` /
    ///    `RadioPriority { wifi_priority: true }`) BEFORE Wi-Fi join / DHCP / mDNS / RTSP.
    /// 5) Guards with an 8 s connect watchdog restoring `wifi_priority=false` if RTSP never opens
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
        self.post_creds_rfcomm.arm(my_gen);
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
                            || st.session_ctl.is_active()
                    },
                );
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
        continuity::handle_continuity_command(self, cmd);
    }
}
