// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-driven Control NDJSON IPC server (`control.sock`) and command dispatcher.

use super::bt_map::{BtControllerMap, map_path_for_homekit};
use super::hid_sink::dispatch_continuity_hid;
use super::{DEFAULT_PAIRING_MODE_TIMEOUT, SharedRuntimeState, format_mode_change_request_summary};
use crate::ipc::{
    ContinuityCommand, ContinuityEvent, ControlServer, Entity, GpsDgramServer, ModeTransferType,
    ResourceConstraint, SpeechMode,
};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::bt_cache::{
    bt_rfcomm_channels_path, clear_bt_last, clear_bt_rfcomm_channels, format_mac,
    is_read_only_fs_err, parse_mac, remove_bt_rfcomm_channel,
};
use cprx_rtsp::events::EventPriority;
use cprx_rtsp::server::build_change_modes_plist;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Thread-safe outbound Continuity event queue flushed by the event-driven Control IPC thread.
#[derive(Clone)]
pub struct ContinuityOutbox {
    queue: Arc<Mutex<VecDeque<ContinuityEvent>>>,
    wake: Option<Arc<WakeNotifier>>,
}

impl Default for ContinuityOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl ContinuityOutbox {
    pub fn new() -> Self {
        let wake = match WakeNotifier::new() {
            Ok(w) => Some(Arc::new(w)),
            Err(e) => {
                cprx_err!("ContinuityOutbox WakeNotifier init failed (falling back to poll): {e}");
                None
            }
        };
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            wake,
        }
    }

    pub fn push(&self, evt: ContinuityEvent) {
        if let Ok(mut q) = self.queue.lock() {
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(evt);
        }
        if let Some(ref w) = self.wake {
            w.signal();
        }
    }

    pub fn drain_all(&self) -> Vec<ContinuityEvent> {
        self.queue
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.lock().map(|q| q.is_empty()).unwrap_or(true)
    }

    pub fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        self.wake.clone()
    }

    pub fn signal_wake(&self) {
        if let Some(ref w) = self.wake {
            w.signal();
        }
    }
}

pub(super) fn handle_continuity_command(state: &Arc<SharedRuntimeState>, cmd: ContinuityCommand) {
    match cmd {
        ContinuityCommand::SetNightMode { enabled } => {
            state.night_mode.store(enabled, Ordering::SeqCst);
            if let Some(tx) = state.session_ctl.event_sender()
                && !tx.send_night_mode(enabled)
            {
                cprx_err!("SET_NIGHT_MODE_DROP: reverse event channel closed enabled={enabled}");
            }
            state
                .continuity_out
                .push(ContinuityEvent::NightModeAck { enabled });
        }
        ContinuityCommand::ChangeModes { request } => {
            let Some(tx) = state.session_ctl.event_sender() else {
                cprx_life!("CHANGE_MODES_IGNORED", "reason=no_active_session");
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
            let summary = format_mode_change_request_summary(&request);
            let screen = request.screen.map(map_tr);
            if matches!(screen, Some((1 | 3, _, _))) {
                // Host taking or borrowing MainScreen (e.g. Home/Settings or Reverse camera)
                // -> expect clean Screen TCP EOF right alongside RTSP TEARDOWN streams:[110].
                state.mark_screen_expect_teardown();
            }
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
            cprx_life!("CHANGE_MODES_TX", "dir=host {summary}");
            if !tx.send_command("changeModes", pl, EventPriority::Control) {
                cprx_err!("CHANGE_MODES_DROP: reverse event channel closed {summary}");
            }
        }
        ContinuityCommand::RequestUi { url } => match state.session_ctl.event_sender() {
            Some(tx) => {
                if !tx.send_request_ui(&url) {
                    cprx_err!(
                        "REQUEST_UI_DROP: reverse event channel closed url_len={}",
                        url.len()
                    );
                }
            }
            None => {
                cprx_life!(
                    "REQUEST_UI_IGNORED",
                    "reason=no_active_session url_len={}",
                    url.len()
                );
            }
        },
        ContinuityCommand::RequestKeyframe => {
            state.request_keyframe();
        }
        ContinuityCommand::SendHid { action } => {
            dispatch_continuity_hid(
                state.session_ctl.event_sender(),
                action,
                state.cfg.ac_home_mode,
                state.cfg.soft_home_xy,
                state.cfg.hid_mt,
            );
        }
        ContinuityCommand::SetOemIcons { label, icons } => {
            state.apply_oem_icons_from_ipc(label, icons);
        }
        ContinuityCommand::SendLocation { nmea_sentences, .. } => {
            state.forward_nmea_sentences("ipc", &nmea_sentences);
        }
        ContinuityCommand::SetNavGain { gain_db } => {
            if let Ok(mut g) = state.nav_gain_db.lock() {
                *g = gain_db;
            }
            if let Some(m) = state.audio_mixer() {
                m.set_nav_gain_db(gain_db);
            }
            cprx_info!("SetNavGain gain_db={gain_db:.1}");
        }
        ContinuityCommand::SetNavSplit { enabled, hold } => {
            if let Ok(mut g) = state.nav_split.lock() {
                *g = (enabled, enabled && hold);
            }
            if let Some(m) = state.audio_mixer() {
                m.set_nav_split(enabled, hold);
            }
            cprx_life!("SET_NAV_SPLIT", "enabled={enabled} hold={hold}");
        }
        ContinuityCommand::SetAudioOutputReady { ready } => {
            state.set_audio_output_ready(ready);
        }
        ContinuityCommand::DisconnectSession {
            clear_bt_last: clear_flag,
            bt_mac,
        } => {
            let in_pairing = state.bt_coex.is_bt_pairing();
            cprx_life!(
                "DISCONNECT_SESSION",
                "reason=ipc_command clear_bt_last={clear_flag} bt_mac={bt_mac:?} pairing_window={in_pairing}"
            );
            // Record the disconnected peer's BT MAC, HAP controller_id, and live peer IP BEFORE
            // tearing down the session so a subsequent `ConnectSession(Phone B)` cannot be hijacked
            // by Phone A still associated on Wi-Fi (even when DisconnectSession arrived with bt_mac=None).
            let norm_mac = bt_mac
                .as_deref()
                .and_then(parse_mac)
                .map(|b| format_mac(&b));
            let active_peer = state.active_session_peer();
            let active_cid = active_peer.as_ref().map(|(cid, _)| cid.clone());
            let active_ip = active_peer.as_ref().map(|(_, ip)| *ip);
            let mapped_cid = norm_mac
                .as_deref()
                .and_then(|m| state.lookup_controller_for_mac(m));
            let mapped_mac = active_cid
                .as_deref()
                .and_then(|cid| state.lookup_mac_for_controller(cid));
            let eff_mac = norm_mac.or(mapped_mac);
            let eff_cid = mapped_cid.or(active_cid);
            state.record_peer_disconnected(eff_mac.clone(), eff_cid, active_ip);

            // Standalone DisconnectSession arms INDEFINITE user-disconnect suppression (never
            // auto-reconnecting after 25 s!). When DisconnectSession accompanies an already-open
            // SetPairingMode(true) (*Pair New Phone*), keep the hold bounded by the pairing window.
            if !in_pairing {
                state.set_user_disconnected(true);
            }
            state.clear_ctrl_inviter_peers();
            state.send_mdns_goodbye();
            let was_wifi_active = state.session_ctl.is_active();
            if was_wifi_active {
                state.disconnect_cmd_active.store(true, Ordering::SeqCst);
            }
            if clear_flag {
                clear_bt_last(&state.cfg.bt_cache_path);
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                // Target the resolved displaced phone MAC (`eff_mac`) so `bt_mac=None` during a
                // Wi-Fi CarPlay hot-swap or open pairing window NEVER falls back to disconnecting
                // an unrelated newly pairing/connecting phone's BT ACL!
                if let Some(target_mac) = eff_mac {
                    ctl.request_disconnect_user(Some(target_mac), clear_flag, true);
                } else if in_pairing || was_wifi_active {
                    ctl.suppress_user_disconnect_without_acl_drop(true);
                } else {
                    ctl.request_disconnect_user(None, clear_flag, true);
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = (bt_mac, eff_mac);
            state.session_ctl.disconnect_active();
            state.clear_bt_call_active();
            state.clear_carplay_incoming();
            state.restore_bt_coex("disconnect_cmd");
        }
        ContinuityCommand::ConnectSession { bt_mac } => {
            cprx_life!("CONNECT_SESSION", "bt_mac={bt_mac:?}");
            if let Some(norm_target) = bt_mac
                .as_deref()
                .and_then(parse_mac)
                .map(|b| format_mac(&b))
            {
                let mapped_cid = state.lookup_controller_for_mac(&norm_target);
                state.begin_targeted_connect(&norm_target, mapped_cid.as_deref());
                // Evict cached peers from any previously connected phone so we never waste 2 s
                // inviting a dead or non-target phone during a multi-phone switch.
                state.clear_ctrl_inviter_peers();
                state.clear_mdns_peer_cache();
            } else {
                state.clear_all_peer_suppressions();
            }
            state.clear_mdns_autoconnect_suppression();
            state.disconnect_cmd_active.store(false, Ordering::SeqCst);
            if let Some(wifi_priority) =
                state
                    .bt_coex
                    .set_explicit_pairing(false, Duration::ZERO, &state.stop)
            {
                state.emit_radio_priority(wifi_priority);
            }
            state.clear_ctrl_inviter_pause();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.resume_connect(bt_mac);
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = bt_mac;
            #[cfg(target_os = "linux")]
            if !state.session_ctl.is_active() {
                state.boost_mdns_discovery();
            }
        }
        ContinuityCommand::SetPairingMode { active } => {
            state.set_pairing_mode_for(active, DEFAULT_PAIRING_MODE_TIMEOUT);
        }
        ContinuityCommand::ForgetDevice {
            bt_mac,
            controller_id,
        } => {
            let active_peer = state.active_session_peer();
            state.clear_ctrl_inviter_peers();
            state.send_mdns_goodbye();
            if state.session_ctl.is_active() {
                state.disconnect_cmd_active.store(true, Ordering::SeqCst);
            }
            clear_bt_last(&state.cfg.bt_cache_path);
            let ch_path = bt_rfcomm_channels_path(&state.cfg.bt_cache_path);
            if let Some(ref mac) = bt_mac {
                if let Err(e) = remove_bt_rfcomm_channel(&ch_path, mac)
                    && !is_read_only_fs_err(&e)
                {
                    cprx_err!(
                        "ForgetDevice bt-rfcomm-channels cleanup failed ({}): {e}",
                        ch_path.display()
                    );
                }
            } else {
                clear_bt_rfcomm_channels(&ch_path);
            }

            let norm_mac = bt_mac
                .as_deref()
                .and_then(parse_mac)
                .map(|b| format_mac(&b));
            if let Ok(mut g) = state.last_bt_peer_mac.lock()
                && (norm_mac.is_none()
                    || g.as_ref().map(|(m, _)| m.as_str()) == norm_mac.as_deref())
            {
                *g = None;
            }

            let map_path = map_path_for_homekit(&state.cfg.homekit_path);
            let mut removed = false;
            let mut removed_cid: Option<String> = None;
            let mut matched = "none";
            let mut remaining_controllers = 0usize;

            if let Ok(mut map) = state.bt_controller_map.lock() {
                if let Ok(mut s) = state.store.lock() {
                    s.sync_from_disk();
                    let target_cid: Option<(String, &'static str)> = if let Some(ref cid) =
                        controller_id
                    {
                        Some((cid.clone(), "explicit_id"))
                    } else if let Some(ref mac) = bt_mac {
                        if let Some(mapped) = map.lookup_by_mac(mac) {
                            Some((mapped, "bt_map"))
                        } else if let Some(sole) = s.single_controller_id().map(str::to_string) {
                            let sole_owner = map.lookup_mac_for_controller(&sole);
                            if sole_owner.is_none() || sole_owner == norm_mac {
                                Some((sole, "single_controller_fallback"))
                            } else {
                                matched = "other_phone_mapped";
                                None
                            }
                        } else {
                            if s.paired_count() > 0 {
                                matched = "unmapped";
                            }
                            None
                        }
                    } else {
                        None
                    };

                    if let Some((cid, how)) = target_cid {
                        matched = how;
                        match s.remove_controller(&cid) {
                            Ok(r) => {
                                removed = r;
                                if r {
                                    removed_cid = Some(cid);
                                }
                            }
                            Err(e) => cprx_err!("ForgetDevice remove_controller failed: {e}"),
                        }
                    }
                    remaining_controllers = s.paired_count();
                }

                if map.remove_by_mac_or_controller(
                    bt_mac.as_deref(),
                    removed_cid.as_deref().or(controller_id.as_deref()),
                ) && let Err(e) = map.save_atomic(&map_path)
                {
                    cprx_err!(
                        "ForgetDevice BT_CONTROLLER_MAP save failed ({}): {e}",
                        map_path.display()
                    );
                }
            }

            if removed && let Ok(mut c) = state.info_cache.lock() {
                *c = None;
            }

            // Record the forgotten peer in `peer_access` and clear any active BT Pair-Setup
            // handoff window so the forgotten phone lingering on Wi-Fi can NEVER be auto-invited
            // over mDNS or silently re-paired via `POST /pair-setup` without Bluetooth pairing!
            let active_matches_forget = active_peer.as_ref().is_some_and(|(ac, _)| {
                removed_cid.as_deref() == Some(ac.as_str())
                    || controller_id.as_deref() == Some(ac.as_str())
                    || remaining_controllers == 0
            });
            let forgotten_ip = if active_matches_forget {
                active_peer.as_ref().map(|(_, ip)| *ip)
            } else {
                None
            };
            state.record_peer_forgotten(
                norm_mac,
                removed_cid.clone().or_else(|| controller_id.clone()),
                forgotten_ip,
            );

            // When forgetting the last paired controller (0 remaining), clear suppression just
            // like ClearPairings so no blank `user_disconnected=true` trap blocks the next phone.
            // When other paired controllers remain, suppress auto-reconnect until explicit connect.
            if remaining_controllers == 0 {
                state.clear_mdns_autoconnect_suppression();
                state.pause_ctrl_inviter(Duration::from_secs(3));
            } else {
                state.set_user_disconnected(true);
            }

            cprx_life!(
                "FORGET_DEVICE",
                "bt_mac={bt_mac:?} controller_id={controller_id:?} hap_removed={removed} matched={matched} remaining_controllers={remaining_controllers}"
            );

            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                if remaining_controllers == 0 {
                    ctl.clear_all_pairings_disconnect_peer(bt_mac);
                } else {
                    ctl.request_disconnect_user(bt_mac, true, false);
                }
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = bt_mac;
            state.session_ctl.disconnect_active();
            state.clear_bt_call_active();
            state.clear_carplay_incoming();
            state.restore_bt_coex("forget_device");
        }
        ContinuityCommand::ClearPairings => {
            cprx_life!("CLEAR_PAIRINGS", "reason=ipc_command");
            // Clear all cached/suppressed pairing state WITHOUT arming a blank
            // `(user_disconnected=true, suppressed_mac=None)` rejection trap: wiping
            // `PairingStore` controllers + clearing `bt_handoff_auth_until` rejects BOTH
            // `Pair-Verify` AND `Pair-Setup` AND unsolicited mDNS invites for any prior phone
            // lingering on Wi-Fi, while a freshly BT-paired phone re-arms handoff cleanly.
            state.on_clear_pairings_access_policy();
            state.clear_mdns_autoconnect_suppression();
            state.clear_ctrl_inviter_peers();
            state.pause_ctrl_inviter(Duration::from_secs(3));
            state.send_mdns_goodbye();
            if state.session_ctl.is_active() {
                state.disconnect_cmd_active.store(true, Ordering::SeqCst);
            }
            clear_bt_last(&state.cfg.bt_cache_path);
            clear_bt_rfcomm_channels(&bt_rfcomm_channels_path(&state.cfg.bt_cache_path));
            state.clear_carplay_incoming();
            if let Ok(mut g) = state.last_bt_peer_mac.lock() {
                *g = None;
            }
            let map_path = map_path_for_homekit(&state.cfg.homekit_path);
            if let Ok(mut map) = state.bt_controller_map.lock() {
                *map = BtControllerMap::default();
                if let Err(e) = BtControllerMap::clear(&map_path) {
                    cprx_err!(
                        "ClearPairings BT_CONTROLLER_MAP clear failed ({}): {e}",
                        map_path.display()
                    );
                }
            }
            if let Ok(mut s) = state.store.lock()
                && let Err(e) = s.clear_controllers()
            {
                cprx_err!("ClearPairings clear_controllers failed: {e}");
            }
            if let Ok(mut c) = state.info_cache.lock() {
                *c = None;
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Ok(g) = state.bt_ctl.lock()
                && let Some(ref ctl) = *g
            {
                ctl.clear_all_pairings_disconnect();
            }
            state.session_ctl.disconnect_active();
            state.clear_bt_call_active();
            state.restore_bt_coex("clear_pairings");
        }
        ContinuityCommand::DumpDiag => {
            state.dump_diag(true);
        }
    }
}

/// Spawns the event-driven Control NDJSON IPC server thread (`cprxd` binds `/run/cprxd/control.sock`
/// `0660`), blocking in `poll(2)` over `[outbox_wake_fd, listener_fd, client_fds...]` for sub-ms
/// command/event dispatch and zero idle polling wakeups.
pub fn spawn_continuity_loop(state: Arc<SharedRuntimeState>, stop: Arc<AtomicBool>) {
    if let Err(e) = thread::Builder::new()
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

            let mut gps_server = match GpsDgramServer::bind(&state.cfg.gps_sock) {
                Ok(g) => {
                    cprx_life!("GPS_LISTENING", "unix={}", state.cfg.gps_sock.display());
                    Some(g)
                }
                Err(e) => {
                    cprx_err!(
                        "GPS datagram bind failed on {}: {e}",
                        state.cfg.gps_sock.display()
                    );
                    None
                }
            };

            let wake = state.continuity_out.wake_notifier();
            let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(12);

            while !stop.load(Ordering::Acquire) {
                // Drain wake fd strictly BEFORE checking inbound sockets & outbound queue so any
                // concurrent outbox push or shutdown leaves wake fd readable (zero lost wakeups).
                if let Some(ref w) = wake {
                    w.drain();
                }

                // 0. Drain raw NMEA-0183 datagrams from /run/cprxd/gps.sock (non-blocking, bounded).
                if let Some(ref mut gps) = gps_server {
                    for raw in gps.drain_datagrams(32) {
                        state.handle_gps_datagram(&raw);
                    }
                }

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

                if stop.load(Ordering::Acquire) {
                    break;
                }
                if !state.continuity_out.is_empty() {
                    continue;
                }

                pfds.clear();
                if let Some(ref w) = wake {
                    pfds.push(libc::pollfd {
                        fd: w.read_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }
                if let Some(ref srv) = server {
                    srv.collect_poll_fds(&mut pfds);
                }
                if let Some(ref gps) = gps_server {
                    pfds.push(libc::pollfd {
                        fd: gps.raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                }

                if pfds.is_empty() {
                    thread::sleep(Duration::from_millis(100));
                } else {
                    let timeout_ms: libc::c_int = if wake.is_some() { 500 } else { 20 };
                    let _ = unsafe {
                        libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms)
                    };
                }
            }
        })
    {
        cprx_err!("spawn cprx-control thread failed: {e}");
    }
}
