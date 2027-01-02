// SPDX-License-Identifier: GPL-3.0-or-later
//! Inbound `ContinuityCommand` handlers for `control.sock`.

use super::hid_sink::dispatch_continuity_hid;
use super::policy::{
    DisplacedPeer, ForgetSessionRelation, SetSuspendedOutcome, resolve_disconnect_targets,
};
use super::telemetry::format_mode_change_request_summary;
use super::{DEFAULT_PAIRING_MODE_TIMEOUT, SharedRuntimeState};
use crate::ipc::{
    ContinuityCommand, ContinuityEvent, Entity, ModeChangeRequest, ModeTransferType,
    ResourceConstraint, ResourceTransfer, SpeechMode,
};
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_hap::store::is_read_only_fs_error;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::server::HostChangeModesStatus;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn map_resource_transfer(tr: ResourceTransfer) -> (u8, u16, u16) {
    let tt = match (tr.transfer, tr.entity) {
        (ModeTransferType::Take, Entity::Controller) => 2, // Untake
        (ModeTransferType::Take, Entity::Accessory) => 1,  // Take
        (ModeTransferType::Borrow, _) => 3,
        (ModeTransferType::Unborrow, _) => 4,
    };
    let map_c = |c: Option<ResourceConstraint>| match c {
        Some(ResourceConstraint::Never) => 1000,
        Some(ResourceConstraint::UserInitiated) => 500,
        Some(ResourceConstraint::Anytime) | None => 100,
    };
    (tt, map_c(tr.take_constraint), map_c(tr.borrow_constraint))
}

fn map_optional_entity(e: Option<Entity>) -> u8 {
    match e {
        None => 0,
        Some(Entity::Controller) => 1,
        Some(Entity::Accessory) => 2,
    }
}

pub(super) fn apply_host_screen_timesync_update(
    screen_transfer_type: Option<u8>,
    boost: &cprx_rtsp::timesync::TimeSyncBoostHandle,
    boost_dur: Duration,
) {
    match screen_transfer_type {
        Some(1 | 3) => {
            // Host taking or borrowing MainScreen -> relax active-screen keep-awake.
            boost.set_screen_active(false);
        }
        Some(2) => {
            // Host Untaking MainScreen back to Controller -> restore active-screen keep-awake
            // and trigger an immediate radio wake burst.
            boost.set_screen_active(true);
            boost.boost_for(boost_dur);
        }
        Some(4) => {
            // Host Unborrowing MainScreen returns it to `permanentEntity` (which may be
            // Accessory, e.g. exiting Reverse while on native UI). Trigger only a self-expiring
            // wake burst; if Controller owns the screen, iOS authoritatively restores
            // `screen_active` via `modesChanged(resourceID=1)` / `SETUP type=110`.
            boost.boost_for(boost_dur);
        }
        _ => {}
    }
}

fn handle_change_modes(state: &SharedRuntimeState, request: ModeChangeRequest) {
    let summary = format_mode_change_request_summary(&request);
    let screen = request.screen.map(map_resource_transfer);
    let screen_tt = screen.map(|(tt, _, _)| tt);
    let audio = request.main_audio.map(map_resource_transfer);
    let tbt = request.turn_by_turn.map(map_optional_entity);
    let call = request.phone_call.map(map_optional_entity);
    let speech = request.speech.map(|opt| match opt {
        None => (0u8, -1i8),
        Some(s) => (
            map_optional_entity(Some(s.entity)),
            match s.mode {
                SpeechMode::Speaking => 1,
                SpeechMode::Recognizing => 2,
            },
        ),
    });
    let outcome = state
        .session_ctl
        .send_host_change_modes(screen, audio, tbt, call, speech);
    match outcome.status {
        HostChangeModesStatus::NoSession => {
            cprx_life!("CHANGE_MODES_IGNORED", "reason=no_active_session");
            return;
        }
        HostChangeModesStatus::WireSent => {
            if matches!(screen_tt, Some(1 | 3)) {
                // Host taking or borrowing MainScreen (e.g. Home/Settings or Reverse camera)
                // -> expect clean Screen TCP EOF right alongside RTSP TEARDOWN streams:[110].
                state.mark_screen_expect_teardown();
            }
            if outcome.main_audio_clamped {
                cprx_life!(
                    "CHANGE_MODES_TX",
                    "dir=host {summary} main_audio_clamped=accessory_never"
                );
            } else {
                cprx_life!("CHANGE_MODES_TX", "dir=host {summary}");
            }
        }
        HostChangeModesStatus::SuppressedLocal => {
            let reason = if audio.is_some() {
                "main_audio_already_borrowed"
            } else {
                "empty_request"
            };
            cprx_life!(
                "CHANGE_MODES_SUPPRESSED",
                "dir=host {summary} reason={reason} main_audio_clamped={}",
                outcome.main_audio_clamped
            );
        }
        HostChangeModesStatus::Dropped => {
            cprx_err!("CHANGE_MODES_DROP: reverse event channel closed {summary}");
            return;
        }
    }
    if let Some(ref b) = outcome.timesync_boost {
        apply_host_screen_timesync_update(screen_tt, b, state.cfg.timesync_cfg.boost_duration());
    }
    if let Some(ref modes) = outcome.updated_modes {
        super::rtsp_callbacks::notify_modes_changed(state, modes, "host");
    }
}

fn handle_request_ui(state: &SharedRuntimeState, url: &str) {
    match state.session_ctl.event_sender() {
        Some(tx) => {
            if tx.send_request_ui(url) {
                state.session_ctl.set_timesync_screen_active(true);
                state
                    .session_ctl
                    .boost_timesync(state.cfg.timesync_cfg.boost_duration());
            } else {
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
    }
}

fn handle_disconnect_session(state: &SharedRuntimeState, clear_flag: bool, bt_mac: Option<String>) {
    // Record the disconnected peer's BT MAC, HAP controller_id, and live peer IP BEFORE
    // tearing down the session so a subsequent `ConnectSession(Phone B)` cannot be hijacked
    // by Phone A still associated on Wi-Fi (even when DisconnectSession arrived with bt_mac=None).
    let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
    let active_peer = state.active_session_peer();
    let mapped_cid = norm_mac
        .as_deref()
        .and_then(|m| state.lookup_controller_for_mac(m));
    let active_mapped_mac = active_peer.as_ref().and_then(|p| {
        p.bt_mac
            .clone()
            .or_else(|| state.lookup_mac_for_controller(&p.controller_id))
    });
    let active_pair = active_peer
        .as_ref()
        .map(|p| (p.controller_id.clone(), p.peer_ip));
    let targets = resolve_disconnect_targets(norm_mac, mapped_cid, active_pair, active_mapped_mac);
    let eff_mac = targets.effective_bt_mac;
    let was_wifi_active = state.session_ctl.is_active();
    let in_pairing = state.policy.on_disconnect_session_peers(
        Instant::now(),
        targets.primary,
        targets.displaced_active,
        was_wifi_active,
    );
    state.drain_revoked_provisional_controllers("disconnect_session");
    cprx_life!(
        "DISCONNECT_SESSION",
        "reason=ipc_command clear_bt_last={clear_flag} bt_mac={bt_mac:?} pairing_window={in_pairing}"
    );
    state.teardown_wifi_discovery(None);
    if clear_flag
        && let Ok(mut s) = state.store.lock()
        && let Err(e) = s.clear_last_bt_mac_if_matches(eff_mac.as_deref())
        && !is_read_only_fs_error(&e)
    {
        cprx_err!("DisconnectSession clear_last_bt_mac failed: {e}");
    }
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    if let Some(ctl) = state.bt_ctl() {
        ctl.defer_paging(Duration::from_secs(2));
        if let Some(target_mac) = eff_mac {
            ctl.request_disconnect(Some(target_mac), clear_flag);
        } else if !(in_pairing || was_wifi_active) {
            ctl.request_disconnect(None, clear_flag);
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
    let _ = (bt_mac, eff_mac);
    state.session_ctl.disconnect_active();
    state.restore_bt_coex("disconnect_cmd");
}

fn handle_connect_session(state: &SharedRuntimeState, bt_mac: Option<String>) {
    let norm_target = bt_mac.as_deref().and_then(normalize_mac);
    let mapped_cid = norm_target
        .as_deref()
        .and_then(|m| state.lookup_controller_for_mac(m));
    let connect_out = state.policy.begin_connect(
        Instant::now(),
        norm_target.as_deref(),
        mapped_cid.as_deref(),
        &state.stop,
    );
    if !connect_out.accepted {
        cprx_life!(
            "CONNECT_SESSION_IGNORED",
            "reason=suspended bt_mac={bt_mac:?}"
        );
        return;
    }
    cprx_life!("CONNECT_SESSION", "bt_mac={bt_mac:?}");
    state.drain_revoked_provisional_controllers("connect_session");
    if let Some(wifi_priority) = connect_out.wifi_priority_transition {
        state.emit_radio_priority(wifi_priority);
    }
    if norm_target.is_some() {
        // Evict cached peers from any previously connected phone so we never waste 2 s
        // inviting a dead or non-target phone during a multi-phone switch.
        state.clear_ctrl_inviter_peers();
        state.clear_mdns_peer_cache();
    }
    state.clear_ctrl_inviter_pause();
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    if let Some(ctl) = state.bt_ctl() {
        ctl.trigger_connect_with_pairing_exit(norm_target, connect_out.exited_pairing);
    }
    #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
    let _ = (norm_target, connect_out.exited_pairing);
    #[cfg(target_os = "linux")]
    if !state.session_ctl.is_active() {
        state.boost_mdns_discovery();
    }
}

fn handle_set_suspended(state: &SharedRuntimeState, suspended: bool) {
    let session_active = state.is_session_active();
    let active_bt_mac = suspended
        .then(|| {
            state.active_session_peer().and_then(|p| {
                p.bt_mac
                    .or_else(|| state.lookup_mac_for_controller(&p.controller_id))
            })
        })
        .flatten();
    let out = state
        .policy
        .set_suspended(Instant::now(), suspended, session_active);
    state.drain_revoked_provisional_controllers("set_suspended");
    match out {
        SetSuspendedOutcome::Suspended {
            changed,
            wifi_priority_restored,
        } => {
            cprx_life!(
                "SET_SUSPENDED",
                "suspended=true changed={changed} session_active={session_active} wifi_priority_restored={wifi_priority_restored} user_disconnected={}",
                state.policy.is_user_disconnected()
            );
            if changed || session_active || wifi_priority_restored {
                state.cancel_coex_watchdog();
                if wifi_priority_restored {
                    state.emit_radio_priority(false);
                }
                state.teardown_wifi_discovery(None);
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Some(ctl) = state.bt_ctl() {
                    ctl.on_suspended(active_bt_mac);
                }
                #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
                let _ = active_bt_mac;
                state.disconnect_active_session();
            }
        }
        SetSuspendedOutcome::Resumed {
            changed,
            can_resume_autoconnect,
        } => {
            cprx_life!(
                "SET_SUSPENDED",
                "suspended=false changed={changed} can_resume_autoconnect={can_resume_autoconnect} user_disconnected={}",
                state.policy.is_user_disconnected()
            );
            if changed && can_resume_autoconnect {
                state.clear_ctrl_inviter_pause();
                if !state.is_session_active() {
                    state.boost_mdns_discovery();
                }
                #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
                if let Some(ctl) = state.bt_ctl() {
                    ctl.resume_from_suspend();
                }
            }
        }
    }
}

fn handle_forget_device(
    state: &SharedRuntimeState,
    bt_mac: Option<String>,
    controller_id: Option<String>,
) {
    let raw_mac_supplied = bt_mac
        .as_deref()
        .map(str::trim)
        .is_some_and(|m| !m.is_empty());
    let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
    let req_cid = controller_id
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(ToOwned::to_owned);
    if raw_mac_supplied && norm_mac.is_none() && req_cid.is_none() {
        cprx_err!("FORGET_DEVICE ignored invalid bt_mac={bt_mac:?}");
        return;
    }

    let active_peer = state.active_session_peer();
    let session_active = state.is_session_active();
    let unqualified_forget = !raw_mac_supplied && req_cid.is_none();

    let (active_mapped_mac, removed, removed_cid, matched, remaining_controllers, eff_mac) =
        if let Ok(mut s) = state.store.lock() {
            s.sync_from_disk();
            let active_mapped_mac = active_peer.as_ref().and_then(|p| {
                p.bt_mac.clone().or_else(|| {
                    s.mac_for_controller(&p.controller_id)
                        .map(ToOwned::to_owned)
                })
            });
            let (out, persist_err) =
                s.forget_peer_with_persist_status(bt_mac.as_deref(), req_cid.as_deref());
            if let Some(e) = persist_err
                && !is_read_only_fs_error(&e)
            {
                cprx_err!("ForgetDevice PairingStore update failed: {e}");
            }
            (
                active_mapped_mac,
                out.removed_controller,
                out.removed_controller_id,
                out.matched.as_str(),
                out.remaining_controllers,
                out.resolved_bt_mac.or(norm_mac),
            )
        } else {
            (None, false, None, "error", 0, norm_mac)
        };
    if removed {
        state.info.invalidate_cache();
    }

    let active_matches_forget = active_peer.as_ref().is_some_and(|p| {
        let ac = p.controller_id.as_str();
        unqualified_forget
            || remaining_controllers == 0
            || removed_cid
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(ac))
            || req_cid
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(ac))
            || (eff_mac.is_some() && eff_mac == active_mapped_mac)
    });
    let session_relation = if !session_active {
        ForgetSessionRelation::Idle
    } else if active_peer.is_none() || active_matches_forget {
        ForgetSessionRelation::MatchesActive
    } else {
        ForgetSessionRelation::UnrelatedActive
    };
    let forgotten_ip = active_matches_forget
        .then(|| active_peer.as_ref().map(|p| p.peer_ip))
        .flatten();
    let policy_outcome = state.policy.on_forget_device(
        Instant::now(),
        eff_mac.clone(),
        removed_cid.or(req_cid),
        forgotten_ip,
        remaining_controllers,
        session_relation,
    );
    state.drain_revoked_provisional_controllers("forget_device");

    cprx_life!(
        "FORGET_DEVICE",
        "bt_mac={bt_mac:?} controller_id={controller_id:?} hap_removed={removed} matched={matched} remaining_controllers={remaining_controllers} teardown_session={} teardown_transport={}",
        policy_outcome.teardown_session,
        policy_outcome.teardown_transport
    );

    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    if let Some(ctl) = state.bt_ctl() {
        if policy_outcome.teardown_transport {
            if remaining_controllers == 0 {
                ctl.reset_for_cleared_pairings(eff_mac);
            } else {
                ctl.defer_paging(Duration::from_secs(2));
                ctl.request_disconnect(eff_mac, true);
            }
        } else if let Some(target_mac) = eff_mac {
            ctl.request_disconnect(Some(target_mac), true);
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
    let _ = eff_mac;

    if policy_outcome.teardown_transport {
        state.teardown_wifi_discovery((remaining_controllers == 0).then(|| Duration::from_secs(3)));
        state.restore_bt_coex("forget_device");
    }
    if policy_outcome.teardown_session
        || (policy_outcome.teardown_transport && active_matches_forget)
    {
        state.disconnect_active_session();
    }
}

fn handle_clear_pairings(state: &SharedRuntimeState) {
    cprx_life!("CLEAR_PAIRINGS", "reason=ipc_command");
    let mut cleared_peers: Vec<DisplacedPeer> = Vec::new();
    if let Some(active) = state.active_session_peer() {
        let bt_mac = active
            .bt_mac
            .or_else(|| state.lookup_mac_for_controller(&active.controller_id));
        cleared_peers.push(DisplacedPeer {
            bt_mac,
            controller_id: Some(active.controller_id),
            peer_ip: Some(active.peer_ip),
            persist_after_pairing_exit: true,
        });
    }
    if let Ok(mut s) = state.store.lock() {
        for peer in s.bt_peers() {
            cleared_peers.push(DisplacedPeer {
                bt_mac: Some(peer.bt_mac.clone()),
                controller_id: peer.controller_id.clone(),
                peer_ip: None,
                persist_after_pairing_exit: true,
            });
        }
        for cid in s.controller_ids() {
            if s.mac_for_controller(&cid).is_none() {
                cleared_peers.push(DisplacedPeer {
                    bt_mac: None,
                    controller_id: Some(cid),
                    peer_ip: None,
                    persist_after_pairing_exit: true,
                });
            }
        }
        if let Err(e) = s.clear_all_pairings()
            && !is_read_only_fs_error(&e)
        {
            cprx_err!("ClearPairings clear_all_pairings failed: {e}");
        }
    }
    state
        .policy
        .on_clear_pairings(state.session_ctl.is_active(), cleared_peers);
    state.drain_revoked_provisional_controllers("clear_pairings");
    state.teardown_wifi_discovery(Some(Duration::from_secs(3)));
    state.info.invalidate_cache();
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    if let Some(ctl) = state.bt_ctl() {
        ctl.reset_for_cleared_pairings(None);
    }
    state.session_ctl.disconnect_active();
    state.restore_bt_coex("clear_pairings");
}

pub(super) fn handle_set_night_mode(
    state: &SharedRuntimeState,
    enabled: bool,
    tx: Option<cprx_rtsp::events::ReverseEventSender>,
) {
    state.night_mode.store(enabled, Ordering::SeqCst);
    if let Some(tx) = tx
        && !tx.send_night_mode(enabled)
    {
        cprx_err!("SET_NIGHT_MODE_DROP: reverse event channel closed enabled={enabled}");
        return;
    }
    state
        .continuity_out
        .push(ContinuityEvent::NightModeAck { enabled });
}

pub(super) fn handle_continuity_command(state: &Arc<SharedRuntimeState>, cmd: ContinuityCommand) {
    match cmd {
        ContinuityCommand::SetNightMode { enabled } => {
            handle_set_night_mode(state, enabled, state.session_ctl.event_sender());
        }
        ContinuityCommand::ChangeModes { request } => handle_change_modes(state, request),
        ContinuityCommand::RequestUi { url } => handle_request_ui(state, &url),
        ContinuityCommand::RequestKeyframe => state.request_keyframe(),
        ContinuityCommand::SendHid { action } => {
            dispatch_continuity_hid(
                state.session_ctl.event_sender(),
                state.hid.pulses_ref(),
                action,
                state.cfg.display.soft_home_xy,
                state.cfg.display.hid_mt,
            );
        }
        ContinuityCommand::SetOemIcons { label, icons } => {
            state.apply_oem_icons_from_ipc(label, icons);
        }
        ContinuityCommand::SendLocation { nmea_sentences } => {
            state.forward_nmea_sentences("ipc", &nmea_sentences);
        }
        ContinuityCommand::SetNavGain { gain_db } => {
            state.media.apply_nav_gain_db(gain_db);
            cprx_info!("SetNavGain gain_db={gain_db:.1}");
        }
        ContinuityCommand::SetNavSplit { enabled, hold } => {
            state.media.apply_nav_split(enabled, hold);
            cprx_life!("SET_NAV_SPLIT", "enabled={enabled} hold={hold}");
        }
        ContinuityCommand::SetMediaMuted { muted } => {
            if state.media.apply_media_muted(muted) {
                cprx_life!("SET_MEDIA_MUTED", "muted={muted}");
            }
        }
        ContinuityCommand::SetAudioOutputReady { ready } => state.set_audio_output_ready(ready),
        ContinuityCommand::DisconnectSession {
            clear_bt_last,
            bt_mac,
        } => handle_disconnect_session(state, clear_bt_last, bt_mac),
        ContinuityCommand::ConnectSession { bt_mac } => handle_connect_session(state, bt_mac),
        ContinuityCommand::SetPairingMode { active } => {
            state.set_pairing_mode_for(active, DEFAULT_PAIRING_MODE_TIMEOUT);
        }
        ContinuityCommand::SetSuspended { suspended } => handle_set_suspended(state, suspended),
        ContinuityCommand::ForgetDevice {
            bt_mac,
            controller_id,
        } => handle_forget_device(state, bt_mac, controller_id),
        ContinuityCommand::ClearPairings => handle_clear_pairings(state),
        ContinuityCommand::DumpDiag => state.dump_diag(true),
    }
}
