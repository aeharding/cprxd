// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `MainAudio` withholding (`!audio_output_ready`), inbound `changeModes`
//! Accessory hold, bounded `modesChanged` reactive re-borrow loop guard, refcount-safe `RECORD`
//! `Borrow(Never)` / `HeldFromInfo`, `ready` toggle `Unborrow`/`Borrow`, and host `ChangeModes` clamping.

use super::super::callbacks::RtspCallbacks;
use super::super::command::{CommandContext, WifiIap2Channel, handle_command_at};
use super::super::control::{ActiveSessionControl, AudioReadyWireAction, HostChangeModesStatus};
use super::super::modes::{
    MAIN_AUDIO_BORROW_NEVER, MAIN_AUDIO_RETAKE_COOLDOWN, MAIN_AUDIO_TAKE_NEVER, WireModesState,
    build_change_modes_plist,
};
use super::MockRtspCallbacks;
use crate::bplist::{self, Plist};
use crate::events::ReverseEventSender;
use crate::rtsp_wire::{RtspRequest, SessionLiveness, SessionStopSignal};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn make_change_modes_req(cseq: &str, resources: Vec<Plist>) -> RtspRequest {
    RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), cseq.into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("changeModes".into())),
            (
                "params",
                Plist::dict(vec![("resources", Plist::Array(resources))]),
            ),
        ]))
        .unwrap(),
    }
}

fn make_modes_changed_audio_req(cseq: &str, entity: u64) -> RtspRequest {
    RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), cseq.into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(entity)),
                        ("permanentEntity", Plist::UInt(entity)),
                    ])]),
                )]),
            ),
        ]))
        .unwrap(),
    }
}

fn install_live_session(
    ctl: &ActiveSessionControl,
) -> (
    Arc<SessionStopSignal>,
    Arc<Mutex<WireModesState>>,
    ReverseEventSender,
) {
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let link = Arc::new(Mutex::new(None));
    let modes = Arc::new(Mutex::new(WireModesState::initial()));
    let tx = ReverseEventSender::new();
    let _ = ctl.install_new_session(Arc::clone(&stop), liveness, link, Arc::clone(&modes));
    assert!(ctl.set_event_tx(&stop, tx.clone()));
    (stop, modes, tx)
}

#[test]
fn inbound_change_modes_holds_main_audio_accessory_while_applying_screen_when_unready() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    assert!(ctl.is_audio_output_ready());
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };

    // Peer requests BOTH MainScreen Take and MainAudio Take while unready.
    {
        let mut m = modes.lock().unwrap();
        m.main_audio_entity = 2;
        m.main_audio_permanent = 1;
    }
    let req = make_change_modes_req(
        "1",
        vec![
            Plist::dict(vec![
                ("resourceID", Plist::UInt(1)),
                ("transferType", Plist::UInt(1)),
            ]),
            Plist::dict(vec![
                ("resourceID", Plist::UInt(2)),
                ("transferType", Plist::UInt(1)),
            ]),
        ],
    );
    let resp = handle_command_at(&req, &mut ctx, Instant::now());
    assert_eq!(resp.get("status").and_then(Plist::as_i64), Some(0));
    let res = resp
        .get("params")
        .and_then(|p| p.get("resources"))
        .and_then(Plist::as_array)
        .unwrap();
    let scr = res
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(1))
        .unwrap();
    let aud = res
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        .unwrap();
    assert_eq!(scr.get("entity").and_then(Plist::as_u64), Some(1));
    assert_eq!(aud.get("entity").and_then(Plist::as_u64), Some(2));
    assert_eq!(aud.get("permanentEntity").and_then(Plist::as_u64), Some(1));
    assert!(
        cap.hold_logs
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("inbound_change_modes"))
    );

    // Borrow and Unborrow MainAudio while unready are also held at Accessory (entity=2, perm=1).
    let borrow_req = make_change_modes_req(
        "2",
        vec![Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),
            ("transferType", Plist::UInt(3)),
        ])],
    );
    let _ = handle_command_at(&borrow_req, &mut ctx, Instant::now());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);

    // Flipping audio_output_ready=true allows subsequent inbound changeModes to grant Controller.
    let _ = ctl.sync_audio_output_ready(true);
    let _ = handle_command_at(&req, &mut ctx, Instant::now());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);
}

#[test]
fn inbound_modes_changed_retake_guard_caps_at_three_with_cooldown_and_resets_on_toggle_or_new_session()
 {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let (live_action, _) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::HeldFromInfo));

    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };

    let t0 = Instant::now();
    // Attempt 1 fires immediately.
    let _ = handle_command_at(&make_modes_changed_audio_req("1", 1), &mut ctx, t0);
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // Within 250 ms cooldown -> suppressed, still holds entity=2.
    let _ = handle_command_at(
        &make_modes_changed_audio_req("2", 1),
        &mut ctx,
        t0 + Duration::from_millis(100),
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // Attempts 2 and 3 after cooldown spacing.
    let _ = handle_command_at(
        &make_modes_changed_audio_req("3", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN,
    );
    let _ = handle_command_at(
        &make_modes_changed_audio_req("4", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 2,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    // 4th attempt after cooldown -> budget exhausted, exposes peer truth (1/1).
    let _ = handle_command_at(
        &make_modes_changed_audio_req("5", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 3,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);

    let logs = cap.hold_logs.lock().unwrap().clone();
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=reborrow_borrow_never "))
            .count(),
        3
    );
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=reborrow_cooldown"))
            .count(),
        1
    );
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("action=reborrow_budget_exhausted"))
            .count(),
        1
    );

    // Ready toggle true -> Unborrow without forcing local Controller; false -> fresh budget & clamps entity=2 (perm=1).
    let to_ready = ctl.sync_audio_output_ready(true);
    assert_eq!(to_ready.wire_action, AudioReadyWireAction::UnborrowSent);
    assert!(to_ready.updated_modes.is_none());

    let to_unready = ctl.sync_audio_output_ready(false);
    assert_eq!(
        to_unready.wire_action,
        AudioReadyWireAction::BorrowNeverSent
    );
    assert_eq!(
        to_unready
            .updated_modes
            .as_ref()
            .map(|m| (m.main_audio_entity, m.main_audio_permanent)),
        Some((2, 1))
    );
    let _ = handle_command_at(
        &make_modes_changed_audio_req("6", 1),
        &mut ctx,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 4,
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);

    // Installing a fresh session resets the budget while preserving audio_output_ready == false.
    let (stop2, modes2, tx2) = install_live_session(&ctl);
    assert!(!ctl.is_audio_output_ready());
    let (live2, _) = ctl.on_session_record_live(&stop2, &modes2, false);
    assert_eq!(live2, Some(AudioReadyWireAction::BorrowNeverSent));
    let event_tx2 = Some(tx2);
    let mut reject_reason2 = None;
    let mut ctx2 = CommandContext {
        session_id: 2,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes2,
        session_ctl: &ctl,
        sess_stop: &stop2,
        event_tx: &event_tx2,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason2,
    };
    let _ = handle_command_at(
        &make_modes_changed_audio_req("7", 1),
        &mut ctx2,
        t0 + MAIN_AUDIO_RETAKE_COOLDOWN * 5,
    );
    assert_eq!(modes2.lock().unwrap().main_audio_entity, 2);
}

#[test]
fn host_change_modes_clamps_main_audio_to_accessory_never_while_unready() {
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, _tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, true);

    // Untake / Anytime attempt is clamped & suppressed into active borrow while unready, preserving perm=1.
    let clamped = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(clamped.status, HostChangeModesStatus::SuppressedLocal);
    assert!(clamped.main_audio_clamped);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);

    // Paired screen + Untake transmits ONLY screen on wire (WireSent, main_audio_clamped=true).
    let paired =
        ctl.send_host_change_modes(Some((1, 500, 100)), Some((2, 100, 100)), None, None, None);
    assert_eq!(paired.status, HostChangeModesStatus::WireSent);
    assert!(paired.main_audio_clamped);

    // Exact Borrow(Never) and wire-equivalent Borrow tuples with max(tc, bc) == 1000 are NOT
    // reported as clamped (suppressed cleanly into active borrow).
    for equiv_borrow in [MAIN_AUDIO_BORROW_NEVER, (3, 1000, 100), (3, 100, 1000)] {
        let exact_borrow = ctl.send_host_change_modes(None, Some(equiv_borrow), None, None, None);
        assert_eq!(
            exact_borrow.status,
            HostChangeModesStatus::SuppressedLocal,
            "equivalent Borrow(Never) tuple {equiv_borrow:?} must suppress cleanly"
        );
        assert!(
            !exact_borrow.main_audio_clamped,
            "equivalent Borrow(Never) tuple {equiv_borrow:?} must not report clamped"
        );
    }

    // Exact Accessory Take(Never/Never) (e.g. explicit FM Radio takeover) is preserved unclamped.
    let exact = ctl.send_host_change_modes(None, Some(MAIN_AUDIO_TAKE_NEVER), None, None, None);
    assert_eq!(exact.status, HostChangeModesStatus::WireSent);
    assert!(!exact.main_audio_clamped);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 2);

    // Screen-only transfer leaves MainAudio untouched and unclamped.
    let screen_only = ctl.send_host_change_modes(Some((1, 100, 100)), None, None, None, None);
    assert_eq!(screen_only.status, HostChangeModesStatus::WireSent);
    assert!(!screen_only.main_audio_clamped);

    // Once audio_output_ready becomes true, host Untake passes through unclamped.
    let _ = ctl.sync_audio_output_ready(true);
    let ready_out = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(ready_out.status, HostChangeModesStatus::WireSent);
    assert!(!ready_out.main_audio_clamped);
}

#[test]
fn record_live_emits_unborrow_only_when_info_advertised_unready_before_ready_flip() {
    // Case 1: GET /info advertised AccessoryBorrowNever, then ready flipped true BEFORE RECORD.
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, _tx) = install_live_session(&ctl);
    let pre_record = ctl.sync_audio_output_ready(true);
    assert_eq!(pre_record.wire_action, AudioReadyWireAction::None);

    let (live_action, _) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::UnborrowSent));

    // Case 2: Normal always-ready session (info_advertised_audio_unready == false) emits nothing.
    let (stop2, modes2, _tx2) = install_live_session(&ctl);
    let (normal_action, _) = ctl.on_session_record_live(&stop2, &modes2, false);
    assert_eq!(normal_action, None);
}

#[test]
fn record_live_avoids_double_borrow_after_unready_info_and_borrows_when_info_was_ready() {
    // Case 1: GET /info advertised AccessoryBorrowNever -> RECORD arms depth=1 with zero wire TX.
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, _tx) = install_live_session(&ctl);
    let (live_action, snap) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::HeldFromInfo));
    assert_eq!((snap.main_audio_entity, snap.main_audio_permanent), (2, 1));
    // Redundant ready=false must not send another Borrow (depth already 1).
    let dup_false = ctl.sync_audio_output_ready(false);
    assert_eq!(dup_false.wire_action, AudioReadyWireAction::None);
    // Flipping ready=true drains depth=1 with a single Unborrow.
    let to_ready = ctl.sync_audio_output_ready(true);
    assert_eq!(to_ready.wire_action, AudioReadyWireAction::UnborrowSent);

    // Case 2: GET /info advertised ready (false), then ready flipped false before RECORD ->
    // RECORD sends exactly one Borrow(Never).
    let _ = ctl.sync_audio_output_ready(false);
    let (stop2, modes2, _tx2) = install_live_session(&ctl);
    let (live_action2, snap2) = ctl.on_session_record_live(&stop2, &modes2, false);
    assert_eq!(live_action2, Some(AudioReadyWireAction::BorrowNeverSent));
    assert_eq!(
        (snap2.main_audio_entity, snap2.main_audio_permanent),
        (2, 1)
    );
    let dup_false2 = ctl.sync_audio_output_ready(false);
    assert_eq!(dup_false2.wire_action, AudioReadyWireAction::None);
    let to_ready2 = ctl.sync_audio_output_ready(true);
    assert_eq!(to_ready2.wire_action, AudioReadyWireAction::UnborrowSent);
}

#[test]
fn dropped_reverse_command_never_mutates_local_modes_or_arms_borrow_hold() {
    let ctl = ActiveSessionControl::new();
    let (stop, modes, tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, false);
    {
        let mut m = modes.lock().unwrap();
        m.main_audio_entity = 1;
        m.main_audio_permanent = 1;
    }

    // Close the reverse event channel so send_command returns false.
    tx.close();

    // sync_audio_output_ready(false) must NOT clamp local modes, emit updated_modes, or arm borrow_depth.
    let dropped_tr = ctl.sync_audio_output_ready(false);
    assert_eq!(
        dropped_tr.wire_action,
        AudioReadyWireAction::BorrowNeverDropped
    );
    assert!(dropped_tr.updated_modes.is_none());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);

    // send_host_change_modes() on a closed channel must also preserve local modes untouched.
    let host_drop = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(host_drop.status, HostChangeModesStatus::Dropped);
    assert!(host_drop.main_audio_clamped);
    assert!(host_drop.updated_modes.is_none());
    assert_eq!(modes.lock().unwrap().main_audio_entity, 1);

    // Once a live ReverseEventSender is available, re-syncing false succeeds because borrow_depth
    // was NOT falsely armed when the prior send dropped.
    let fresh_tx = ReverseEventSender::new();
    assert!(ctl.set_event_tx(&stop, fresh_tx));
    let retry_tr = ctl.sync_audio_output_ready(false);
    assert_eq!(retry_tr.wire_action, AudioReadyWireAction::BorrowNeverSent);
    assert_eq!(
        retry_tr
            .updated_modes
            .as_ref()
            .map(|m| (m.main_audio_entity, m.main_audio_permanent)),
        Some((2, 1))
    );
    assert_eq!(modes.lock().unwrap().main_audio_entity, 2);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 1);
}

#[test]
fn pre_record_host_change_modes_and_inbound_modes_changed_do_not_corrupt_borrow_depth() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    // Session is installed with event_tx (post-SETUP) but NOT yet live (pre-RECORD).
    let (stop, modes, tx) = install_live_session(&ctl);
    assert!(ctl.live_session_id().is_none());

    // Pre-RECORD host ChangeModes (both Untake and Take) MUST be rejected cleanly so no
    // premature wire Borrow/Take is emitted before RECORD reconciles /info's initial borrow.
    let pre_untake = ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(pre_untake.status, HostChangeModesStatus::NoSession);
    let pre_take = ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    assert_eq!(pre_take.status, HostChangeModesStatus::NoSession);

    // Pre-RECORD inbound modesChanged asserting Controller MUST NOT queue reactive re-borrow.
    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };
    let _ = handle_command_at(
        &make_modes_changed_audio_req("1", 1),
        &mut ctx,
        Instant::now(),
    );
    assert!(
        cap.hold_logs.lock().unwrap().is_empty(),
        "pre-RECORD modesChanged must not send reactive Borrow(Never)"
    );

    // RECORD reconciles cleanly with /info's borrow (depth=1) and single ready=true Unborrow.
    let (live_action, snap) = ctl.on_session_record_live(&stop, &modes, true);
    assert_eq!(live_action, Some(AudioReadyWireAction::HeldFromInfo));
    assert_eq!((snap.main_audio_entity, snap.main_audio_permanent), (2, 1));
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowSent
    );

    // Interleaving #2: pre-RECORD host ChangeModes + inbound modesChanged + ready=true before RECORD.
    let _ = ctl.sync_audio_output_ready(false);
    let (stop2, modes2, tx2) = install_live_session(&ctl);
    assert_eq!(
        ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None)
            .status,
        HostChangeModesStatus::NoSession
    );
    let event_tx2 = Some(tx2);
    let mut reject_reason2 = None;
    let mut ctx2 = CommandContext {
        session_id: 2,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes2,
        session_ctl: &ctl,
        sess_stop: &stop2,
        event_tx: &event_tx2,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason2,
    };
    let _ = handle_command_at(
        &make_modes_changed_audio_req("2", 1),
        &mut ctx2,
        Instant::now(),
    );
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::None
    );
    let (live2, _) = ctl.on_session_record_live(&stop2, &modes2, true);
    assert_eq!(live2, Some(AudioReadyWireAction::UnborrowSent));
}

#[test]
fn clamped_host_take_accessory_restores_constraints_on_ready_and_clears_on_explicit_never() {
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    assert_eq!(
        ctl.on_session_record_live(&stop, &modes, true).0,
        Some(AudioReadyWireAction::HeldFromInfo)
    );

    // 1) Host Take(Accessory, UserInitiated=500, Anytime=100) while unready clamps to Never/Never
    //    and records pending restore -> ready=true emits Unborrow + Take(500, 100).
    let fm_take = ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    assert_eq!(fm_take.status, HostChangeModesStatus::WireSent);
    assert!(fm_take.main_audio_clamped);
    assert_eq!(modes.lock().unwrap().main_audio_permanent, 2);

    // If channel is closed on ready=true, action reports dropped and retains pending restore for retry.
    tx.close();
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowAndRestoreTakeDropped
    );
    assert!(ctl.set_event_tx(&stop, ReverseEventSender::new()));
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowAndRestoreTakeSent
    );
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::None
    );

    // 2) Explicit Take(Accessory, Never, Never) after a clamped Take clears pending restore.
    assert_eq!(
        ctl.sync_audio_output_ready(false).wire_action,
        AudioReadyWireAction::BorrowNeverSent
    );
    let clamped_take = ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    assert!(clamped_take.main_audio_clamped);
    let explicit_never =
        ctl.send_host_change_modes(None, Some(MAIN_AUDIO_TAKE_NEVER), None, None, None);
    assert_eq!(explicit_never.status, HostChangeModesStatus::WireSent);
    assert!(!explicit_never.main_audio_clamped);
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowSent
    );

    // 3) Clamped Take followed by host Untake while still unready emits Unborrow + bare Untake on ready.
    assert_eq!(
        ctl.sync_audio_output_ready(false).wire_action,
        AudioReadyWireAction::BorrowNeverSent
    );
    let _ = ctl.send_host_change_modes(None, Some((1, 500, 100)), None, None, None);
    let untake_while_unready =
        ctl.send_host_change_modes(None, Some((2, 100, 100)), None, None, None);
    assert_eq!(
        untake_while_unready.status,
        HostChangeModesStatus::SuppressedLocal
    );
    assert!(untake_while_unready.main_audio_clamped);
    assert_eq!(
        ctl.sync_audio_output_ready(true).wire_action,
        AudioReadyWireAction::UnborrowAndRestoreTakeSent
    );
}

#[test]
fn inbound_modes_changed_borrowed_accessory_with_permanent_controller_does_not_reborrow() {
    let cap = Arc::new(MockRtspCallbacks::new(false));
    let cb: Arc<dyn RtspCallbacks> = cap.clone();
    let ctl = ActiveSessionControl::new();
    let _ = ctl.sync_audio_output_ready(false);
    let (stop, modes, tx) = install_live_session(&ctl);
    let _ = ctl.on_session_record_live(&stop, &modes, true);

    let event_tx = Some(tx);
    let mut wifi_iap2 = WifiIap2Channel::new(None);
    let mut reject_reason = None;
    let mut ctx = CommandContext {
        session_id: 1,
        verified_controller_id: None,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        modes: &modes,
        session_ctl: &ctl,
        sess_stop: &stop,
        event_tx: &event_tx,
        timesync_boost: None,
        wifi_iap2: &mut wifi_iap2,
        mfi: None,
        cb: cb.as_ref(),
        reject_reason: &mut reject_reason,
    };
    let req = RtspRequest {
        method: "POST".into(),
        uri: "/command".into(),
        headers: vec![("CSeq".into(), "1".into())],
        body: bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("modesChanged".into())),
            (
                "params",
                Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(2)),
                        ("permanentEntity", Plist::UInt(1)),
                    ])]),
                )]),
            ),
        ]))
        .unwrap(),
    };
    let _ = handle_command_at(&req, &mut ctx, Instant::now());
    let snap = modes.lock().unwrap().clone();
    assert_eq!(snap.main_audio_entity, 2);
    assert_eq!(snap.main_audio_permanent, 1);
    assert!(
        cap.hold_logs.lock().unwrap().is_empty(),
        "normal borrowed state entity=2,perm=1 must not trigger spurious reborrow"
    );
}

#[test]
fn change_modes_plist_encodes_spec_clean_keys_per_transfer_type() {
    let take = build_change_modes_plist(None, Some((1, 500, 1000)), None, None, None);
    let take_r = &take.get("resources").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(take_r.get("transferType").and_then(Plist::as_u64), Some(1));
    assert_eq!(
        take_r.get("transferPriority").and_then(Plist::as_u64),
        Some(500)
    );
    assert_eq!(
        take_r.get("takeConstraint").and_then(Plist::as_u64),
        Some(500)
    );
    assert_eq!(
        take_r.get("borrowConstraint").and_then(Plist::as_u64),
        Some(1000)
    );
    assert!(take_r.get("unborrowConstraint").is_none());

    let borrow = build_change_modes_plist(None, Some((3, 100, 1000)), None, None, None);
    let borrow_r = &borrow.get("resources").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(
        borrow_r.get("transferType").and_then(Plist::as_u64),
        Some(3)
    );
    assert_eq!(
        borrow_r.get("transferPriority").and_then(Plist::as_u64),
        Some(500)
    );
    assert_eq!(
        borrow_r.get("unborrowConstraint").and_then(Plist::as_u64),
        Some(1000)
    );
    assert!(borrow_r.get("takeConstraint").is_none());
    assert!(borrow_r.get("borrowConstraint").is_none());

    for tt in [2u8, 4u8] {
        let rel = build_change_modes_plist(None, Some((tt, 100, 100)), None, None, None);
        let rel_r = &rel.get("resources").and_then(Plist::as_array).unwrap()[0];
        assert_eq!(
            rel_r.get("transferType").and_then(Plist::as_u64),
            Some(u64::from(tt))
        );
        assert!(rel_r.get("transferPriority").is_none());
        assert!(rel_r.get("takeConstraint").is_none());
        assert!(rel_r.get("borrowConstraint").is_none());
        assert!(rel_r.get("unborrowConstraint").is_none());
    }
}
