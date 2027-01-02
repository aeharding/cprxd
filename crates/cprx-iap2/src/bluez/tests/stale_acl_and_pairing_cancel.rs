// SPDX-License-Identifier: GPL-3.0-or-later
//! Regression tests for Bug A (unpaired hold timeout stale-ACL teardown + bounded ECONNREFUSED
//! self-heal) and Bug B (in-flight 5.12 s BR/EDR page cancellation on pairing window, pairing-exit
//! settle delay, explicit-pairing abort gates, and calm InProgress backoff).

use super::super::*;
use crate::bt_mgmt::{
    MGMT_STATUS_DISCONNECTED, MGMT_STATUS_SUCCESS, MgmtDisconnectOutcome,
    is_mgmt_disconnect_confirmed,
};
use crate::rfcomm_runner::RfcommCloseReason;
use std::time::{Duration, Instant};

#[test]
fn should_disconnect_acl_after_rfcomm_tears_down_unpaired_timeout_only() {
    let mac = "58:E2:8F:45:90:A9";

    // Unpaired post-credentials RFCOMM hold: tear down stale ACL ONLY on Timeout.
    assert!(should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::UnpairedCredsSent,
        RfcommCloseReason::Timeout,
        true,
        true,
        mac,
    ));
    for skip_reason in [
        RfcommCloseReason::PeerEof,
        RfcommCloseReason::Cancelled,
        RfcommCloseReason::Acked,
        RfcommCloseReason::Stop,
        RfcommCloseReason::Error,
    ] {
        assert!(
            !should_disconnect_acl_after_rfcomm(
                RfcommBootstrapMode::UnpairedCredsSent,
                skip_reason,
                true,
                true,
                mac,
            ),
            "unpaired {skip_reason:?} must not force synchronous ACL disconnect"
        );
    }

    // Never tear down when Wi-Fi CarPlay is active/stopping, disconnect is disabled, or MAC invalid.
    assert!(!should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::UnpairedCredsSent,
        RfcommCloseReason::Timeout,
        true,
        false,
        mac,
    ));
    assert!(!should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::UnpairedCredsSent,
        RfcommCloseReason::Timeout,
        false,
        true,
        mac,
    ));
    assert!(!should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::UnpairedCredsSent,
        RfcommCloseReason::Timeout,
        true,
        true,
        "00:00:00:00:00:00",
    ));
    assert!(!should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::UnpairedCredsSent,
        RfcommCloseReason::Timeout,
        true,
        true,
        "not-a-mac",
    ));

    // NoCredentialsSent never disconnects; PairedCredsSent always disconnects when idle & enabled.
    assert!(!should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::NoCredentialsSent,
        RfcommCloseReason::Timeout,
        true,
        true,
        mac,
    ));
    assert!(should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::PairedCredsSent,
        RfcommCloseReason::Acked,
        true,
        true,
        mac,
    ));
    assert!(should_disconnect_acl_after_rfcomm(
        RfcommBootstrapMode::PairedCredsSent,
        RfcommCloseReason::Timeout,
        true,
        true,
        mac,
    ));
}

#[test]
fn stale_acl_connection_refused_self_heal_is_bounded_and_scoped_to_open_acl() {
    for refused in [
        (
            Some("org.bluez.Error.Failed"),
            Some("Connection refused (111)"),
        ),
        (
            Some("org.bluez.Error.Failed"),
            Some("br-connection-refused"),
        ),
        (Some("org.bluez.Error.Failed"), Some("ECONNREFUSED")),
        (None, Some("ext_connect(): Connection refused (111)")),
    ] {
        assert!(
            is_connection_refused_dbus_error(refused.0, refused.1),
            "expected connection refused for {refused:?}"
        );
        assert_eq!(
            classify_dbus_page_error(refused.0, refused.1),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported
        );
    }

    for not_refused in [
        (Some("org.bluez.Error.DoesNotExist"), Some("Does Not Exist")),
        (Some("org.bluez.Error.NotSupported"), Some("Not Supported")),
        (
            Some("org.bluez.Error.Failed"),
            Some("br-connection-profile-unavailable"),
        ),
        (
            Some("org.bluez.Error.Failed"),
            Some("Cannot allocate memory"),
        ),
        (
            Some("org.bluez.Error.AuthenticationFailed"),
            Some("Authentication Failed"),
        ),
        (Some("org.bluez.Error.NotAuthorized"), Some("refused")),
        (None, None),
    ] {
        assert!(
            !is_connection_refused_dbus_error(not_refused.0, not_refused.1),
            "must not classify {not_refused:?} as stale-ACL connection refused"
        );
    }

    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let phone_a = "AA:BB:CC:DD:EE:01";

    // Attempt 1: single ECONNREFUSED on open ACL does NOT disconnect yet (protects fresh SSP bond).
    let g1 = pg.begin_attempt_for(phone_a);
    assert_eq!(
        pg.record_outcome(g1, t0, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
        Some(Duration::from_secs(10))
    );
    assert!(!pg.evaluate_stale_acl_disconnect(g1, t0, phone_a, true, true));
    assert!(!pg.is_due(t0 + Duration::from_secs(9)));
    assert!(pg.is_due(t0 + Duration::from_secs(10)));

    // Attempt 2: 2nd consecutive ECONNREFUSED on open ACL triggers ONE bounded self-heal
    // disconnect and schedules a fresh-ACL retry in STALE_ACL_RETRY_DELAY (2 s).
    let t1 = t0 + Duration::from_secs(10);
    let g2 = pg.begin_attempt_for(phone_a);
    assert_eq!(
        pg.record_outcome(g2, t1, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
        Some(Duration::from_secs(20))
    );
    assert!(pg.evaluate_stale_acl_disconnect(g2, t1, phone_a, true, true));
    assert!(!pg.is_due(t1 + STALE_ACL_RETRY_DELAY - Duration::from_millis(1)));
    assert!(pg.is_due(t1 + STALE_ACL_RETRY_DELAY));

    // Attempts 3..6: per-cycle cap (STALE_ACL_MAX_DISCONNECTS_PER_CYCLE == 1) prevents any
    // second disconnect even if the peer keeps refusing with an open ACL.
    let mut now = t1 + STALE_ACL_RETRY_DELAY;
    for _ in 3..=PAGER_MAX_ATTEMPTS {
        let g = pg.begin_attempt_for(phone_a);
        let delay = pg
            .record_outcome(g, now, PageAttemptOutcome::ConnectionRefusedOrUnsupported)
            .expect("outcome applied");
        assert!(!pg.evaluate_stale_acl_disconnect(g, now, phone_a, true, true));
        now += delay;
    }
    assert!(pg.is_exhausted());

    // After a fresh cycle reset, disconnected ACL (eligible_acl_connected=false) never triggers
    // disconnect, and a stale generation never triggers disconnect.
    pg.reset_and_arm(now, Duration::ZERO);
    let g_disc = pg.begin_attempt_for(phone_a);
    assert_eq!(
        pg.record_outcome(
            g_disc,
            now,
            PageAttemptOutcome::ConnectionRefusedOrUnsupported
        ),
        Some(Duration::from_secs(10))
    );
    assert!(!pg.evaluate_stale_acl_disconnect(g_disc, now, phone_a, true, false));
    assert!(!pg.evaluate_stale_acl_disconnect(g_disc.wrapping_add(1), now, phone_a, true, true));
}

#[test]
fn in_progress_backoff_and_timeouts_prevent_500ms_bursts_and_premature_noreply() {
    assert!(
        CONNECT_PROFILE_DBUS_TIMEOUT >= Duration::from_millis(6_200),
        "ConnectProfile D-Bus timeout must exceed 5.12 s BR/EDR Page_Timeout plus handshake margin"
    );
    assert_eq!(PAIRING_EXIT_SETTLE_DELAY, Duration::from_millis(1_500));

    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let mut now = t0;

    // First two InProgress responses step calmly 2 s -> 3 s (no 500 ms bursts) without consuming budget.
    let g1 = pg.begin_attempt();
    assert_eq!(
        pg.record_outcome(g1, now, PageAttemptOutcome::InProgress),
        Some(Duration::from_secs(2))
    );
    assert_eq!(pg.attempts(), 0);
    now += Duration::from_secs(2);

    let g2 = pg.begin_attempt();
    assert_eq!(
        pg.record_outcome(g2, now, PageAttemptOutcome::InProgress),
        Some(Duration::from_secs(3))
    );
    assert_eq!(pg.attempts(), 0);
    now += Duration::from_secs(3);

    // 3rd consecutive InProgress consumes an attempt slot and backs off at least 3 s.
    let g3 = pg.begin_attempt();
    let d3 = pg
        .record_outcome(g3, now, PageAttemptOutcome::InProgress)
        .unwrap();
    assert!(d3 >= Duration::from_secs(3));
    assert_eq!(pg.attempts(), 1);
}

#[test]
fn should_abort_page_worker_enforces_explicit_pairing_epoch_and_event_triggered_rules() {
    // Background page aborts when explicit pairing is active, suppressed, busy, or epoch advanced.
    assert!(!should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::Allowed,
        PageLaunchKind::Background,
        4,
        4,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::ExplicitPairingActive,
        PageLaunchKind::Background,
        4,
        4,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::Suppressed,
        PageLaunchKind::Background,
        4,
        4,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::BusyOrStopping,
        PagePolicyGate::Allowed,
        PageLaunchKind::Background,
        4,
        4,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::Allowed,
        PageLaunchKind::Background,
        4,
        5,
    ));

    // Event-triggered page launched AFTER pairing started (same epoch) is allowed under
    // ExplicitPairingActive so a newly bonded phone connects right away, while a pre-pairing
    // event-triggered page (stale epoch) aborts immediately.
    assert!(!should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::ExplicitPairingActive,
        PageLaunchKind::EventTriggered,
        5,
        5,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::ExplicitPairingActive,
        PageLaunchKind::EventTriggered,
        4,
        5,
    ));
    assert!(should_abort_page_worker(
        PageRuntimeState::Idle,
        PagePolicyGate::Suppressed,
        PageLaunchKind::EventTriggered,
        5,
        5,
    ));
}

#[test]
fn cancel_page_disconnect_mode_lattice_and_mgmt_plus_dbus_resolution() {
    assert_eq!(
        DisconnectMode::Cached.merge(DisconnectMode::ForceAcl),
        DisconnectMode::ForceAcl
    );
    assert_eq!(
        DisconnectMode::ForceAcl.merge(DisconnectMode::CancelPendingPage),
        DisconnectMode::CancelPendingPage
    );
    assert_eq!(
        DisconnectMode::CancelPendingPage.merge(DisconnectMode::Cached),
        DisconnectMode::CancelPendingPage
    );
    assert!(!DisconnectMode::Cached.bypass_cache());
    assert!(DisconnectMode::ForceAcl.bypass_cache());
    assert!(DisconnectMode::CancelPendingPage.bypass_cache());
    assert!(DisconnectMode::CancelPendingPage.cancel_pending_page());

    // Spaced BlueZ error bodies (what dbus::Error::Display returns) must match already-disconnected.
    assert!(is_already_disconnected_dbus_err("Not Connected"));
    assert!(is_already_disconnected_dbus_err("Not connected"));
    assert!(is_already_disconnected_dbus_err("Does Not Exist"));

    let mac = "AA:BB:CC:DD:EE:01";
    let mut dbus_called = false;
    let res = resolve_cancel_page_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_DISCONNECTED),
            elapsed_ms: 1,
            status: MGMT_STATUS_DISCONNECTED,
        })),
        1,
        true,
        || {
            dbus_called = true;
            BtAclDisconnectResult {
                peer_mac: Some(mac.to_string()),
                confirmed: true,
                elapsed_ms: 4,
                via: "dbus",
                error: None,
            }
        },
    );
    assert!(
        dbus_called,
        "CancelPendingPage must still call Device1.Disconnect when D-Bus is ready so queued ConnectProfile cancels"
    );
    assert!(res.confirmed);
    assert_eq!(res.via, "mgmt+dbus_cancel");
    assert_eq!(res.error, None);

    // Without system D-Bus socket (early boot), MGMT confirmation returns cleanly without D-Bus.
    let res_no_dbus = resolve_cancel_page_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS),
            elapsed_ms: 12,
            status: MGMT_STATUS_SUCCESS,
        })),
        12,
        false,
        || panic!("D-Bus cancel must not run when system D-Bus socket is absent"),
    );
    assert!(res_no_dbus.confirmed);
    assert_eq!(res_no_dbus.via, "mgmt");
    assert_eq!(res_no_dbus.error, None);

    // If MGMT confirmed but D-Bus cancel hit an unexpected error, fail loudly instead of hiding it.
    let res_dbus_err = resolve_cancel_page_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS),
            elapsed_ms: 10,
            status: MGMT_STATUS_SUCCESS,
        })),
        10,
        true,
        || BtAclDisconnectResult {
            peer_mac: Some(mac.to_string()),
            confirmed: false,
            elapsed_ms: 1_500,
            via: "dbus",
            error: Some("org.freedesktop.DBus.Error.NoReply".into()),
        },
    );
    assert!(!res_dbus_err.confirmed);
    assert_eq!(res_dbus_err.via, "mgmt+dbus_cancel");
    assert!(res_dbus_err.error.is_some());
}

#[test]
fn active_or_recent_page_mac_tracks_inflight_and_recent_settlement_window() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let mac = "AA:BB:CC:DD:EE:01";
    assert_eq!(pg.active_or_recent_page_mac(t0), None);

    let g = pg.begin_attempt_for(mac);
    assert_eq!(pg.active_or_recent_page_mac(t0), Some(mac.to_string()));

    let t1 = t0 + Duration::from_secs(1);
    pg.record_outcome(g, t1, PageAttemptOutcome::OtherError);
    assert_eq!(
        pg.active_or_recent_page_mac(t1 + Duration::from_secs(2)),
        Some(mac.to_string())
    );
    assert_eq!(
        pg.active_or_recent_page_mac(t1 + SELF_CONNECTED_ECHO_WINDOW),
        None
    );

    let _ = pg.begin_attempt_for(mac);
    pg.on_pairing_started();
    assert_eq!(pg.active_or_recent_page_mac(t1), None);
}

#[test]
fn bt_transport_state_tainted_acl_uses_threshold_1_and_connected_false_clears_taint() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";
    let mut st = BtTransportState::new(t0);

    // 1) Unpaired RFCOMM sends 0x5703, then closes by early PeerEof -> skips sync ACL teardown
    //    but marks `phone_a`'s open ACL as `creds_tainted_acl = true`.
    assert!(st.try_begin_rfcomm(phone_a));
    assert_eq!(
        st.on_rfcomm_wifi_creds_sent(phone_a, false, Duration::from_secs(30)),
        crate::rfcomm_runner::PostWifiClosePolicy::HoldUntilPeerOrCancel {
            max_hold: Duration::from_secs(30)
        }
    );
    let eof_plan = st.plan_rfcomm_close(phone_a, RfcommCloseReason::PeerEof, true, true);
    assert!(eof_plan.wifi_creds_sent);
    assert!(eof_plan.sync_disconnect_epoch.is_none());
    assert!(!eof_plan.is_unpaired_timeout);
    st.release_active_rfcomm();
    assert!(st.peers().is_creds_tainted(phone_a));

    // 2) Retry #1 hits ECONNREFUSED on that tainted open ACL -> triggers ForceAcl on attempt 1
    //    (threshold = 1 instead of 2) and schedules fresh-ACL retry in STALE_ACL_RETRY_DELAY.
    let t1 = t0 + Duration::from_secs(2);
    let active = st
        .begin_page_from_candidates(&[phone_a.to_string()], t1, 0, PageLaunchKind::Background)
        .expect("page starts");
    let immediate = st.complete_page_attempt(PageCompletionInput {
        peer_mac: &active.peer_mac,
        launched_gen: active.gen_id,
        now: t1,
        outcome: PageAttemptOutcome::ConnectionRefusedOrUnsupported,
        connection_refused: true,
        eligible_stale_heal: true,
        bluez_online: true,
    });
    assert!(immediate.is_none());
    st.release_active_page(active.gen_id, t1);
    let queued = st.take_pending_disconnects(None);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].peer_mac, phone_a);
    assert_eq!(queued[0].mode, DisconnectMode::ForceAcl);
    assert!(!queued[0].skip_already_disconnected);
    assert!(!st.pager().is_due(t1 + Duration::from_millis(1_900)));
    assert!(st.pager().is_due(t1 + STALE_ACL_RETRY_DELAY));

    // 3) Device1.PropertiesChanged(Connected=false) clears taint and marks Disconnected.
    st.on_device_disconnected(phone_a);
    assert!(!st.peers().is_creds_tainted(phone_a));
    assert!(st.peers().is_confirmed_disconnected(phone_a));

    // 4) Non-tainted peer requires STALE_ACL_REFUSED_THRESHOLD (2) consecutive refusals.
    let t2 = t1 + Duration::from_secs(5);
    st.reset_pager_for_idle(t2, Duration::ZERO);
    let a1 = st
        .begin_page_from_candidates(&[phone_a.to_string()], t2, 0, PageLaunchKind::Background)
        .expect("attempt 1");
    assert!(
        st.complete_page_attempt(PageCompletionInput {
            peer_mac: &a1.peer_mac,
            launched_gen: a1.gen_id,
            now: t2,
            outcome: PageAttemptOutcome::ConnectionRefusedOrUnsupported,
            connection_refused: true,
            eligible_stale_heal: true,
            bluez_online: true,
        })
        .is_none()
    );
    st.release_active_page(a1.gen_id, t2);
    assert!(st.take_pending_disconnects(None).is_empty());

    let t3 = t2 + Duration::from_secs(10);
    let a2 = st
        .begin_page_from_candidates(&[phone_a.to_string()], t3, 0, PageLaunchKind::Background)
        .expect("attempt 2");
    assert!(
        st.complete_page_attempt(PageCompletionInput {
            peer_mac: &a2.peer_mac,
            launched_gen: a2.gen_id,
            now: t3,
            outcome: PageAttemptOutcome::ConnectionRefusedOrUnsupported,
            connection_refused: true,
            eligible_stale_heal: true,
            bluez_online: true,
        })
        .is_none()
    );
    st.release_active_page(a2.gen_id, t3);
    let queued2 = st.take_pending_disconnects(None);
    assert_eq!(queued2.len(), 1);
    assert_eq!(queued2[0].mode, DisconnectMode::ForceAcl);
}

#[test]
fn bt_transport_state_pairing_started_cancels_pages_deduplicates_and_guards_stale_disconnects() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";
    let mut st = BtTransportState::new(t0);

    // 1) Pre-BlueZ pairing start while a direct boot page is in flight returns immediate
    //    CancelPendingPage with `skip_already_disconnected == false` even if previously disconnected.
    st.on_disconnect_finished(phone_a, Some(0), true, false);
    assert!(st.peers().is_confirmed_disconnected(phone_a));
    let boot = st
        .begin_direct_boot_page(phone_a, 0)
        .expect("boot page starts");
    assert!(!st.peers().is_confirmed_disconnected(phone_a));

    let imm = st.on_pairing_started(t0 + Duration::from_millis(50), false);
    assert_eq!(imm.len(), 1);
    assert_eq!(imm[0].peer_mac, phone_a);
    assert_eq!(imm[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!imm[0].skip_already_disconnected);
    let cancel_epoch = imm[0].acl_epoch;
    st.release_active_page(boot.gen_id, t0 + Duration::from_millis(60));

    // If a fresh reconnect begins BEFORE the old cancel finishes, the stale cancel completion
    // MUST NOT mark `phone_a` as `Disconnected`!
    let t_fresh = t0 + Duration::from_millis(100);
    st.trigger_connect(Some(phone_a.to_string()), t_fresh);
    let fresh = st
        .begin_page_from_candidates(
            &[phone_a.to_string()],
            t_fresh,
            1,
            PageLaunchKind::EventTriggered,
        )
        .expect("fresh page starts");
    st.on_disconnect_finished(phone_a, Some(cancel_epoch), true, false);
    assert!(
        !st.peers().is_confirmed_disconnected(phone_a),
        "stale cancel completion must not overwrite newer Paging state"
    );

    // 2) With BlueZ online, `on_pairing_started` + `request_disconnect` deduplicate into ONE
    //    `CancelPendingPage` disconnect request.
    let t_pair2 = t_fresh + Duration::from_millis(50);
    assert!(st.on_pairing_started(t_pair2, true).is_empty());
    let plan = st.request_disconnect(Some(phone_a.to_string()), None, false, true, t_pair2);
    assert!(plan.abort_pages);
    assert!(plan.immediate_disconnects.is_empty());
    let drained = st.take_pending_disconnects(None);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].peer_mac, phone_a);
    assert_eq!(drained[0].mode, DisconnectMode::CancelPendingPage);
    assert!(!drained[0].skip_already_disconnected);
    st.release_active_page(fresh.gen_id, t_pair2);

    // 3) Unpaired Timeout close plan requests sync disconnect + 500 ms post-disconnect settle.
    assert!(st.try_begin_rfcomm(phone_a));
    let _ = st.on_rfcomm_wifi_creds_sent(phone_a, false, Duration::from_secs(30));
    let timeout_plan = st.plan_rfcomm_close(phone_a, RfcommCloseReason::Timeout, true, true);
    assert!(timeout_plan.wifi_creds_sent);
    assert!(timeout_plan.is_unpaired_timeout);
    let ep = timeout_plan
        .sync_disconnect_epoch
        .expect("unpaired Timeout must request sync ACL disconnect");
    let t_done = t_pair2 + Duration::from_secs(1);
    st.finish_rfcomm_sync_disconnect(phone_a, ep, true, false, true, t_done);
    st.release_active_rfcomm();
    assert!(!st.peers().is_creds_tainted(phone_a));
    assert!(st.peers().is_confirmed_disconnected(phone_a));
    assert!(
        !st.pager()
            .is_due(t_done + UNPAIRED_TIMEOUT_POST_DISCONNECT_SETTLE - Duration::from_millis(1))
    );
    assert!(
        st.pager()
            .is_due(t_done + UNPAIRED_TIMEOUT_POST_DISCONNECT_SETTLE)
    );
}

#[test]
fn unqualified_request_disconnect_cancels_active_pages_while_targeted_stays_scoped() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    // Unqualified request_disconnect(None) with no last_connected_mac / cached fallback
    // still cancels an actively paged Phone B (both BlueZ-online and pre-BlueZ paths).
    let mut st = BtTransportState::new(t0);
    let page_b = st
        .begin_page_from_candidates(&[phone_b.to_string()], t0, 0, PageLaunchKind::Background)
        .expect("page B starts");
    let plan_online = st.request_disconnect(None, None, false, true, t0);
    assert!(plan_online.abort_pages);
    assert!(plan_online.immediate_disconnects.is_empty());
    let drained = st.take_pending_disconnects(None);
    assert_eq!(drained.len(), 1);
    assert_eq!(
        (drained[0].peer_mac.as_str(), drained[0].mode),
        (phone_b, DisconnectMode::CancelPendingPage)
    );

    let plan_offline = st.request_disconnect(None, None, false, false, t0);
    assert!(plan_offline.abort_pages);
    assert_eq!(plan_offline.immediate_disconnects.len(), 1);
    assert_eq!(
        (
            plan_offline.immediate_disconnects[0].peer_mac.as_str(),
            plan_offline.immediate_disconnects[0].mode,
        ),
        (phone_b, DisconnectMode::CancelPendingPage)
    );

    // Targeted request_disconnect(Some(Phone A)) stays strictly scoped to Phone A and does
    // NOT cancel Phone B's active page.
    let targeted = st.request_disconnect(Some(phone_a.to_string()), None, false, true, t0);
    assert!(!targeted.abort_pages);
    let drained_t = st.take_pending_disconnects(None);
    assert_eq!(drained_t.len(), 1);
    assert_eq!(
        (drained_t[0].peer_mac.as_str(), drained_t[0].mode),
        (phone_a, DisconnectMode::Cached)
    );
    st.release_active_page(page_b.gen_id, t0);
}

#[test]
fn unqualified_disconnect_and_clear_pairings_cancel_round_robin_page_alongside_last_connected() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    let mut st = BtTransportState::new(t0);
    st.set_last_connected_mac(Some(phone_a.to_string()));
    let page_b = st
        .begin_page_from_candidates(&[phone_b.to_string()], t0, 0, PageLaunchKind::Background)
        .expect("page B starts");

    // Unqualified request_disconnect(None) when last_connected_mac == Phone A while round-robin
    // is paging Phone B disconnects Phone A (Cached) AND cancels Phone B (CancelPendingPage).
    let plan_rr = st.request_disconnect(None, None, false, true, t0);
    assert!(plan_rr.abort_pages);
    let drained_rr: Vec<(&str, DisconnectMode)> = st
        .take_pending_disconnects(None)
        .into_iter()
        .map(|p| {
            (
                if p.peer_mac == phone_a {
                    phone_a
                } else {
                    phone_b
                },
                p.mode,
            )
        })
        .collect();
    assert_eq!(
        drained_rr,
        vec![
            (phone_a, DisconnectMode::Cached),
            (phone_b, DisconnectMode::CancelPendingPage),
        ]
    );

    // reset_for_cleared_pairings(None) also cancels active Phone B page alongside Phone A.
    let plan_clear = st.reset_for_cleared_pairings(None, Some(phone_a.to_string()), true, t0);
    assert!(plan_clear.abort_pages);
    let drained_clear: Vec<(String, DisconnectMode)> = st
        .take_pending_disconnects(None)
        .into_iter()
        .map(|p| (p.peer_mac, p.mode))
        .collect();
    assert_eq!(
        drained_clear,
        vec![
            (phone_a.to_string(), DisconnectMode::Cached),
            (phone_b.to_string(), DisconnectMode::CancelPendingPage),
        ]
    );
    st.release_active_page(page_b.gen_id, t0);
}

#[test]
fn paging_pause_gates_stale_acl_heal_and_cancel_dbus_budget_is_independent() {
    let t0 = Instant::now();
    let phone_a = "AA:BB:CC:DD:EE:01";

    // Paging pause (e.g. prepare_mdns_ctrl_handoff 6 s pause) suppresses stale-ACL ForceAcl
    // self-heal even on a tainted peer.
    let mut st_pause = BtTransportState::new(t0);
    assert!(st_pause.try_begin_rfcomm(phone_a));
    let _ = st_pause.on_rfcomm_wifi_creds_sent(phone_a, false, Duration::from_secs(30));
    st_pause.release_active_rfcomm();
    let p = st_pause
        .begin_page_from_candidates(&[phone_a.to_string()], t0, 0, PageLaunchKind::Background)
        .expect("page starts");
    st_pause.pause_paging_generic(t0, Duration::from_secs(6));
    assert!(
        st_pause
            .complete_page_attempt(PageCompletionInput {
                peer_mac: &p.peer_mac,
                launched_gen: p.gen_id,
                now: t0 + Duration::from_millis(100),
                outcome: PageAttemptOutcome::ConnectionRefusedOrUnsupported,
                connection_refused: true,
                eligible_stale_heal: true,
                bluez_online: true,
            })
            .is_none()
    );
    assert!(st_pause.take_pending_disconnects(None).is_empty());
    st_pause.release_active_page(p.gen_id, t0 + Duration::from_millis(100));

    // CancelPendingPage D-Bus call timeout uses its own budget (1,500 ms fresh, 250 ms floor
    // only when exhausted) while normal disconnects retain [3,000 ms, 3,500 ms] clamp.
    assert_eq!(
        dbus_disconnect_call_timeout(CANCEL_PAGE_DBUS_TIMEOUT, Duration::ZERO),
        CANCEL_PAGE_DBUS_TIMEOUT
    );
    assert_eq!(
        dbus_disconnect_call_timeout(CANCEL_PAGE_DBUS_TIMEOUT, Duration::from_secs(5)),
        Duration::from_millis(250)
    );
    assert_eq!(
        dbus_disconnect_call_timeout(POST_WIFI_DISCONNECT_WAIT, Duration::from_secs(2)),
        BT_DISCONNECT_DBUS_TIMEOUT_MIN
    );
}
