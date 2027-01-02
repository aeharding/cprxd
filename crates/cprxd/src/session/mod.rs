// SPDX-License-Identifier: GPL-3.0-or-later
//! Session coordinator bridging RTSP, Screen H.264 -> VPU, Wi-Fi iAP2, BlueZ, and Continuity IPC.

mod coex;
mod continuity;
mod continuity_cmd;
mod handoff;
mod hid_sink;
mod identity_verify;
mod info_cache;
mod location;
mod media_ctl;
mod outbox;
mod peer_cache;
mod peer_identity;
mod phone_time;
mod policy;
mod rtsp_callbacks;
mod telemetry;
mod timers;

#[cfg(test)]
mod tests;

pub use continuity::spawn_continuity_loop;
#[cfg(test)]
pub(in crate::session) use handoff::PostCredsHandoffOutcome;
#[cfg(feature = "sim")]
pub(crate) use hid_sink::format_send_hid_detail;
pub use hid_sink::{DaemonMixerCallbacks, HidBridgeSink};
pub use outbox::ContinuityOutbox;
#[cfg(any(feature = "bluez-dbus", test))]
pub use peer_cache::PairingStoreBtPeerCache;
pub use peer_cache::load_pairing_store;
#[cfg(test)]
pub(in crate::session) use policy::CoexEnterOutcome;
pub use policy::ConnectionPolicy;
pub use rtsp_callbacks::DaemonRtspCallbacks;
#[cfg(feature = "sim")]
pub(crate) use rtsp_callbacks::map_iap2_maneuver;

pub use self::identity_verify::ActiveSessionPeer;
use self::identity_verify::ActiveSessionTracker;
use self::info_cache::AccessoryInfoState;
use self::location::LocationRuntimeState;
#[cfg(feature = "sim")]
pub(crate) use self::location::{LocationForwarder, format_nmea_kinds};
use self::media_ctl::{HidRuntimeState, MediaRuntimeState};
use self::peer_identity::AdapterIdentityState;
use self::phone_time::PhoneTimeTracker;
use self::telemetry::SessionTelemetryState;
use self::timers::SessionTimers;
use crate::config::EnvConfig;
use crate::ipc::{ContinuityCommand, ContinuityEvent, PhoneTimeSample, TimeObservationSource};
use crate::log;
use crate::{cprx_err, cprx_life};
use cprx_hap::store::{PairingStore, is_read_only_fs_error};
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::server::ActiveSessionControl;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_PAIRING_MODE_TIMEOUT: Duration = Duration::from_secs(180);
/// Authorization window after Bluetooth iAP2 `0x5703 WiFiConfigurationInformation`
/// (`WifiCredentialsSent`) during which a single-use `POST /pair-setup` is permitted over Wi-Fi.
/// Never armed on bare `AclConnected`; prevents forgotten phones lingering on the AP from silently
/// re-pairing without Bluetooth!
pub const BT_HANDOFF_AUTH_WINDOW: Duration = Duration::from_secs(120);
/// Affinity window for an explicit `ConnectSession { bt_mac: Some(mac) }` or post-creds handoff
/// preventing a different phone lingering on Wi-Fi from hijacking the connect attempt (covers
/// human dwell time on iOS's first-time `"Use CarPlay?"` consent sheet).
pub const CONNECT_TARGET_WINDOW: Duration = Duration::from_secs(120);
/// Post-`WifiCredentialsSent` outbound BT paging pause for a phone that is NOT yet HAP-paired
/// (prevents `cprxd` from re-paging while RFCOMM holds open for iOS's `"Use CarPlay?"` consent).
pub const POST_CREDS_PAUSE_UNPAIRED: Duration = Duration::from_secs(30);
/// Post-`WifiCredentialsSent` outbound BT paging pause for an already-HAP-paired phone.
pub const POST_CREDS_PAUSE_PAIRED: Duration = Duration::from_secs(20);
/// Connect watchdog restoring balanced radio priority if Wi-Fi CarPlay never opens after mDNS/RTSP.
pub(super) const CONNECT_WATCHDOG_DUR: Duration = Duration::from_secs(8);
/// Post-`WifiCredentialsSent` connect watchdog restoring balanced radio priority if Wi-Fi CarPlay
/// never opens after Bluetooth bootstrap completes.
pub(super) const POST_CREDS_CONNECT_WATCHDOG_DUR: Duration = Duration::from_secs(10);

/// Selects the post-`WifiCredentialsSent` BT paging pause duration:
/// `30 s` for first-time unpaired phones (matching the passive unpaired RFCOMM hold window),
/// `20 s` for already-HAP-paired reconnects.
pub const fn post_creds_paging_pause_duration(is_hap_paired: bool) -> Duration {
    if is_hap_paired {
        POST_CREDS_PAUSE_PAIRED
    } else {
        POST_CREDS_PAUSE_UNPAIRED
    }
}

/// Initialization bundle for [`SharedRuntimeState::new`].
pub struct RuntimeInit {
    pub cfg: EnvConfig,
    pub stop: Arc<AtomicBool>,
    pub wifi_mac_upper: String,
    pub wifi_bssid: [u8; 6],
    pub bt_mac_upper: String,
    pub bt_mac_bytes: [u8; 6],
    pub store: Arc<Mutex<PairingStore>>,
    pub session_ctl: ActiveSessionControl,
}

pub struct SharedRuntimeState {
    pub cfg: EnvConfig,
    #[allow(dead_code)]
    pub stop: Arc<AtomicBool>,
    pub night_mode: AtomicBool,
    pub session_ctl: ActiveSessionControl,
    pub session_gen: AtomicU32,
    pub continuity_out: ContinuityOutbox,
    pub store: Arc<Mutex<PairingStore>>,
    /// Single-lock authoritative connection, pairing, call-hijack, and radio-priority policy.
    pub policy: Arc<ConnectionPolicy>,
    pub(in crate::session) adapter: AdapterIdentityState,
    pub(in crate::session) info: AccessoryInfoState,
    pub(in crate::session) location: LocationRuntimeState,
    pub(in crate::session) hid: HidRuntimeState,
    pub(in crate::session) media: MediaRuntimeState,
    pub(in crate::session) telemetry: SessionTelemetryState,
    pub(in crate::session) active_session: Mutex<ActiveSessionTracker>,
    pub(in crate::session) timers: Mutex<SessionTimers>,
    phone_time: Mutex<PhoneTimeTracker>,
    pub(in crate::session) ctrl_inviter: Mutex<Option<CarPlayCtrlInviter>>,
    #[cfg(target_os = "linux")]
    pub(in crate::session) mdns_ctl: Mutex<Option<cprx_rtsp::mdns::MdnsControl>>,
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    pub(in crate::session) bt_ctl: Mutex<Option<cprx_iap2::bluez::dbus_impl::BluezControl>>,
    #[cfg(test)]
    pub(in crate::session) mock_session_active: AtomicBool,
    #[cfg(test)]
    pub(in crate::session) mdns_boost_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) mdns_goodbye_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) ctrl_inviter_clear_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) ctrl_inviter_pause_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) disconnect_active_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) bt_rfcomm_hold_cancel_count: AtomicU32,
    #[cfg(test)]
    pub(in crate::session) bt_acl_disconnect_calls: Mutex<Vec<Option<String>>>,
}

impl SharedRuntimeState {
    pub fn new(init: RuntimeInit) -> Arc<Self> {
        let oem_label = init.cfg.oem_icon_label.clone();
        let init_nav_split = init.cfg.audio.nav_split;
        let init_audio_output_ready = !init.cfg.audio.start_audio_output_unready;
        let _ = init
            .session_ctl
            .sync_audio_output_ready(init_audio_output_ready);
        Arc::new(Self {
            cfg: init.cfg,
            stop: init.stop,
            night_mode: AtomicBool::new(false),
            session_ctl: init.session_ctl,
            session_gen: AtomicU32::new(0),
            continuity_out: ContinuityOutbox::new(),
            store: init.store,
            policy: Arc::new(ConnectionPolicy::new(init_audio_output_ready)),
            adapter: AdapterIdentityState::new(
                init.wifi_mac_upper,
                init.wifi_bssid,
                init.bt_mac_upper,
                init.bt_mac_bytes,
            ),
            info: AccessoryInfoState::new(oem_label),
            location: LocationRuntimeState::default(),
            hid: HidRuntimeState::new(),
            media: MediaRuntimeState::new(init_nav_split),
            telemetry: SessionTelemetryState::default(),
            active_session: Mutex::new(ActiveSessionTracker::default()),
            timers: Mutex::new(SessionTimers::default()),
            phone_time: Mutex::new(PhoneTimeTracker::default()),
            ctrl_inviter: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mdns_ctl: Mutex::new(None),
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            bt_ctl: Mutex::new(None),
            #[cfg(test)]
            mock_session_active: AtomicBool::new(false),
            #[cfg(test)]
            mdns_boost_count: AtomicU32::new(0),
            #[cfg(test)]
            mdns_goodbye_count: AtomicU32::new(0),
            #[cfg(test)]
            ctrl_inviter_clear_count: AtomicU32::new(0),
            #[cfg(test)]
            ctrl_inviter_pause_count: AtomicU32::new(0),
            #[cfg(test)]
            disconnect_active_count: AtomicU32::new(0),
            #[cfg(test)]
            bt_rfcomm_hold_cancel_count: AtomicU32::new(0),
            #[cfg(test)]
            bt_acl_disconnect_calls: Mutex::new(Vec::new()),
        })
    }

    /// Best-effort flush of deferred early-boot `EROFS` pairing store writes once persistent
    /// storage remounts read-write. Zero disk I/O when nothing is pending.
    pub fn try_flush_pending_store(&self) {
        if let Ok(mut s) = self.store.lock() {
            match s.try_flush_pending() {
                Ok(true) => cprx_life!("PAIRING_STORE_FLUSHED", "path={:?}", s.path()),
                Ok(false) => {}
                Err(e) if is_read_only_fs_error(&e) => {}
                Err(e) => cprx_err!("PAIRING_STORE flush failed ({}): {e}", s.path().display()),
            }
        }
    }

    /// Wakes all eventfd/pipe-blocked worker loops (`cprx-hid-dgram`, `cprx-control`,
    /// `cprx-alsa-mix`) immediately after `stop` is raised during shutdown.
    pub fn signal_shutdown_wakes(&self) {
        self.hid.signal_wake();
        self.continuity_out.signal_wake();
        if let Some(m) = self.audio_mixer() {
            m.signal_wake();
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

    pub(super) fn emit_radio_priority(&self, wifi_priority: bool) {
        self.continuity_out
            .push(ContinuityEvent::RadioPriority { wifi_priority });
    }

    pub(super) fn is_session_active(&self) -> bool {
        #[cfg(test)]
        if self.mock_session_active.load(Ordering::Acquire) {
            return true;
        }
        self.session_ctl.is_active()
    }

    pub(super) fn disconnect_active_session(&self) {
        #[cfg(test)]
        {
            self.disconnect_active_count.fetch_add(1, Ordering::Relaxed);
            self.mock_session_active.store(false, Ordering::Release);
        }
        self.session_ctl.disconnect_active();
    }

    pub fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        self.initial_control_events_inner(self.session_ctl.live_session_id())
    }

    pub(super) fn initial_control_events_inner(
        &self,
        live_session_id: Option<u64>,
    ) -> Vec<ContinuityEvent> {
        let mut evs = vec![ContinuityEvent::RadioPriority {
            wifi_priority: self.policy.is_wifi_priority(),
        }];
        if let Some(expected_sid) = live_session_id.filter(|&id| id >= 1)
            && let Some(active_peer) = self
                .active_session_peer()
                .filter(|p| p.live && p.session_id == expected_sid)
        {
            evs.push(ContinuityEvent::SessionState {
                connected: true,
                device_name: active_peer.device_name,
                wireless: true,
                peer_ip: Some(active_peer.peer_ip.to_string()),
                bt_mac: active_peer.bt_mac,
                session_id: active_peer.session_id,
            });
            if let Some(loc_ev) = self.location.active_replay_event() {
                evs.push(loc_ev);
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

    pub fn handle_continuity_command(self: &Arc<Self>, cmd: ContinuityCommand) {
        continuity_cmd::handle_continuity_command(self, cmd);
    }
}
