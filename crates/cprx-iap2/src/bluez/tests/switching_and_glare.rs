// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for Pillar 3 `on_wifi_carplay_inactive` event-triggered preservation and Pillar 2
//! `trigger_connect_with_pairing_exit` RFCOMM glare settle delay.

use super::super::CONNECTED_SETTLE_DELAY;
use super::super::state::{BtTransportState, PeerAclState};
use std::time::{Duration, Instant};

#[test]
fn on_wifi_carplay_inactive_preserves_armed_connect_session_wake_and_arms_idle_fallback() {
    let t0 = Instant::now();
    let mac_b = "58:E2:8F:45:90:A9";
    let mut state = BtTransportState::new(t0);

    // 1) Explicit ConnectSession armed an immediate event-triggered wake BEFORE late
    //    `wifi_carplay_active: true -> false` ran in sync_wifi_active().
    let t1 = t0 + Duration::from_secs(2);
    state.trigger_connect_with_pairing_exit(Some(mac_b.into()), t1, false);
    assert!(state.pager().is_event_triggered());
    assert!(state.pager().is_due(t1));

    // Late wifi_carplay_active=false MUST NOT overwrite the event-triggered wake with a 300 ms
    // non-triggered idle reset!
    state.on_wifi_carplay_inactive(t1 + Duration::from_millis(5), Duration::from_millis(300));
    assert!(state.pager().is_event_triggered());
    assert!(state.pager().is_due(t1 + Duration::from_millis(5)));

    // 2) Normal passive teardown (no event-triggered ConnectSession armed) resets pager cleanly
    //    with the requested 300 ms idle delay.
    let mut idle_state = BtTransportState::new(t0);
    assert!(!idle_state.pager().is_event_triggered());
    idle_state.on_wifi_carplay_inactive(t1, Duration::from_millis(300));
    assert!(!idle_state.pager().is_event_triggered());
    assert!(!idle_state.pager().is_due(t1 + Duration::from_millis(100)));
    assert!(idle_state.pager().is_due(t1 + Duration::from_millis(300)));
}

#[test]
fn trigger_connect_with_pairing_exit_applies_300ms_glare_settle_when_exiting_pairing_or_acl_open() {
    let t0 = Instant::now();
    let mac_a = "58:E2:8F:45:90:A9";
    let mac_b = "E4:53:41:B8:C2:05";

    // 1) Disconnected peer, not exiting pairing -> immediate (0 ms) event-triggered page.
    let mut s1 = BtTransportState::new(t0);
    s1.trigger_connect_with_pairing_exit(Some(mac_a.into()), t0, false);
    assert!(s1.pager().is_event_triggered());
    assert!(s1.pager().is_due(t0));

    // 2) Exiting pairing mode -> defers outbound ConnectProfile by CONNECTED_SETTLE_DELAY (300 ms)
    //    so newly bonded phone's inbound RFCOMM connection wins cleanly without glare.
    let mut s2 = BtTransportState::new(t0);
    s2.trigger_connect_with_pairing_exit(Some(mac_a.into()), t0, true);
    assert!(s2.pager().is_event_triggered());
    assert!(!s2.pager().is_due(t0 + Duration::from_millis(150)));
    assert!(s2.pager().is_due(t0 + CONNECTED_SETTLE_DELAY));

    // 3) Target already has an open BR/EDR ACL -> also applies CONNECTED_SETTLE_DELAY (300 ms).
    let mut s3 = BtTransportState::new(t0);
    assert!(s3.try_begin_rfcomm(mac_b));
    s3.release_active_rfcomm();
    assert_eq!(s3.peers().acl_state(mac_b), Some(PeerAclState::Connected));
    s3.trigger_connect_with_pairing_exit(Some(mac_b.into()), t0, false);
    assert!(s3.pager().is_event_triggered());
    assert!(!s3.pager().is_due(t0 + Duration::from_millis(150)));
    assert!(s3.pager().is_due(t0 + CONNECTED_SETTLE_DELAY));

    // 4) Target has an open post-0x5703 tainted BR/EDR ACL -> MUST ALSO apply CONNECTED_SETTLE_DELAY
    //    (regression guard against the old CredsSentAclOpen variant lookup miss).
    let mut s4 = BtTransportState::new(t0);
    assert!(s4.try_begin_rfcomm(mac_b));
    let _ = s4.on_rfcomm_wifi_creds_sent(mac_b, false, Duration::from_secs(30));
    s4.release_active_rfcomm();
    assert!(s4.peers().is_creds_tainted(mac_b));
    assert_eq!(s4.peers().acl_state(mac_b), Some(PeerAclState::Connected));
    s4.trigger_connect_with_pairing_exit(Some(mac_b.into()), t0, false);
    assert!(s4.pager().is_event_triggered());
    assert!(!s4.pager().is_due(t0 + Duration::from_millis(150)));
    assert!(s4.pager().is_due(t0 + CONNECTED_SETTLE_DELAY));
}
