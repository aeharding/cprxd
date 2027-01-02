// SPDX-License-Identifier: GPL-3.0-or-later
//! Comprehensive tests for unified [`ConnectionPolicy`] spanning Bluetooth `BtTransportPolicy`,
//! mDNS/RTSP peer suppression, pairing-window orthogonality, targeted multi-phone switching,
//! forgotten-peer persistence, and call-hijack deferral.

use super::*;
use cprx_iap2::bluez::{BtPagerState, BtTransportPolicy, PAGER_MAX_ATTEMPTS, PageAttemptOutcome};
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

fn displaced_mac(mac: &str) -> Option<DisplacedPeer> {
    Some(DisplacedPeer {
        bt_mac: Some(mac.to_string()),
        controller_id: None,
        peer_ip: None,
        persist_after_pairing_exit: true,
    })
}

#[test]
fn pairing_window_bounded_hold_and_disconnect_during_pairing() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    assert!(!policy.is_paging_suppressed(t0));
    policy.enter_pairing_mode(
        t0,
        pair_dur,
        displaced_mac(&phone_a.to_ascii_lowercase()),
        false,
        &stop,
    );
    assert!(policy.is_explicit_pairing_active(t0 + Duration::from_secs(1)));
    assert!(!policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(t0 + Duration::from_secs(1)));

    // Displaced Phone A bouncing Connected/ServicesResolved stays suppressed.
    assert!(!policy.on_device_connected(Some(phone_a), t0 + Duration::from_secs(2), true));
    assert!(policy.is_paging_suppressed(t0 + Duration::from_secs(2)));

    // Newly paired Phone B connecting clears the hold while keeping explicit pairing alive.
    assert!(policy.on_device_connected(Some(phone_b), t0 + Duration::from_secs(3), true));
    assert!(!policy.is_paging_suppressed(t0 + Duration::from_secs(3)));
    assert!(policy.is_explicit_pairing_active(t0 + Duration::from_secs(3)));

    // Re-entering pairing and letting the bounded timeout expire naturally re-allows Phone A.
    let policy2 = ConnectionPolicy::new(true);
    policy2.enter_pairing_mode(t0, pair_dur, displaced_mac(phone_a), false, &stop);
    assert!(!policy2.is_paging_suppressed(t0 + pair_dur));
    assert!(policy2.on_device_connected(Some(phone_a), t0 + pair_dur, false));

    // DisconnectSession during an open SetPairingMode(true) stays bounded and clears on exit.
    let policy3 = ConnectionPolicy::new(true);
    policy3.enter_pairing_mode(t0, pair_dur, None, false, &stop);
    assert!(policy3.on_disconnect_session(
        t0 + Duration::from_millis(10),
        Some(phone_a.into()),
        None,
        None,
        false,
    ));
    assert!(!policy3.is_user_disconnected());
    assert!(!policy3.on_device_connected(Some(phone_a), t0 + Duration::from_secs(120), true));
    policy3.exit_pairing_mode(&stop);
    assert!(!policy3.is_paging_suppressed(t0 + Duration::from_secs(121)));
}

#[test]
fn indefinite_user_disconnect_survives_pairing_cancel_and_allows_distinct_peer() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let after_25s = t0 + Duration::from_secs(26);
    let after_1h = t0 + Duration::from_secs(3600);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    assert!(!policy.on_disconnect_session(t0, Some(phone_a.into()), None, None, false));
    assert!(policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(after_25s));
    assert!(policy.is_paging_suppressed(after_1h));
    assert!(!policy.on_device_connected(Some(phone_a), after_25s, false));
    assert!(!policy.on_device_connected(Some(phone_a), after_1h, false));

    // Opening and canceling pairing mode after explicit disconnect MUST restore UserDisconnected.
    policy.enter_pairing_mode(after_25s, pair_dur, None, false, &stop);
    policy.exit_pairing_mode(&stop);
    assert!(policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(after_1h));
    assert!(!policy.on_device_connected(Some(phone_a), after_1h, false));

    // Distinct Phone B connecting clears the global hold while keeping Phone A suppressed.
    assert!(policy.on_device_connected(Some(phone_b), after_1h, false));
    assert!(!policy.is_user_disconnected());
    assert!(!policy.is_paging_suppressed(after_1h));
    assert!(!policy.on_device_connected(Some(phone_a), after_1h, false));

    // Untargeted ConnectSession re-allows Phone A immediately.
    policy.begin_connect(after_1h, None, None, &stop);
    assert!(policy.on_device_connected(Some(phone_a), after_1h + Duration::from_secs(1), false));
}

#[test]
fn inbound_profile_connection_handles_same_phone_repairing_and_clear_pairings() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "AA:BB:CC:DD:EE:01";
    let phone_b = "AA:BB:CC:DD:EE:02";

    // Forgotten/disconnected Phone A stays suppressed on Device1.Connected during pairing,
    // but explicit inbound Profile1.NewConnection during pairing is accepted and clears the hold.
    policy.on_disconnect_session(t0, Some(phone_a.into()), None, None, false);
    policy.enter_pairing_mode(t0 + Duration::from_secs(1), pair_dur, None, false, &stop);
    assert!(!policy.on_device_connected(Some(phone_a), t0 + Duration::from_secs(2), true));
    assert!(policy.on_inbound_profile_connection(
        Some("aa:bb:cc:dd:ee:01"),
        t0 + Duration::from_secs(3),
        true,
    ));
    assert!(!policy.is_user_disconnected());
    assert!(!policy.is_paging_suppressed(t0 + Duration::from_secs(3)));

    // Outside pairing mode, explicit user disconnect still rejects Phone A inbound indefinitely.
    policy.exit_pairing_mode(&stop);
    policy.on_disconnect_session(t0, Some(phone_a.into()), None, None, false);
    assert!(!policy.on_inbound_profile_connection(
        Some(phone_a),
        t0 + Duration::from_secs(3600),
        false
    ));
    assert!(policy.on_inbound_profile_connection(
        Some(phone_b),
        t0 + Duration::from_secs(3600),
        false
    ));

    // ClearPairings clears hold without leaving a blank rejection trap.
    policy.on_disconnect_session(t0, Some(phone_a.into()), None, None, false);
    policy.on_clear_pairings(false, Vec::new());
    assert!(!policy.is_user_disconnected());
    assert!(!policy.is_paging_suppressed(t0 + Duration::from_secs(1)));
    assert!(policy.on_inbound_profile_connection(
        Some(phone_a),
        t0 + Duration::from_secs(2),
        false
    ));

    // Blank UserDisconnected (no MAC) allows explicit inbound Profile1.NewConnection.
    policy.on_disconnect_session(t0, None, None, None, false);
    assert!(!policy.on_device_connected(
        Some("AA:BB:CC:DD:EE:03"),
        t0 + Duration::from_secs(4),
        false
    ));
    assert!(policy.on_inbound_profile_connection(
        Some("AA:BB:CC:DD:EE:03"),
        t0 + Duration::from_secs(5),
        false
    ));
}

#[test]
fn forget_device_mid_pairing_preserves_deadline_and_keeps_forgotten_peer_across_other_live() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let ip_a: IpAddr = "192.168.100.101".parse().unwrap();

    policy.enter_pairing_mode(t0, pair_dur, None, false, &stop);
    let t1 = t0 + Duration::from_secs(5);
    let out = policy.on_forget_device(
        t1,
        Some(phone_a.into()),
        Some(cid_a.into()),
        Some(ip_a),
        1,
        ForgetSessionRelation::Idle,
    );
    assert_eq!(
        out,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: true,
        }
    );
    assert!(policy.is_explicit_pairing_active(t1));
    assert!(policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(t1));

    // Exiting pairing restores indefinite UserDisconnected hold.
    policy.exit_pairing_mode(&stop);
    assert!(policy.is_user_disconnected());
    assert!(!policy.on_inbound_profile_connection(
        Some(phone_a),
        t0 + Duration::from_secs(3600),
        false
    ));

    // Phone B connects and goes live -> Phone A (Forgotten!) MUST stay suppressed across live.
    policy.begin_connect(t1 + Duration::from_secs(1), Some(phone_b), None, &stop);
    assert!(policy.on_session_live(1, &stop));
    assert!(!policy.is_user_disconnected());
    assert!(policy.is_peer_ip_suppressed(ip_a));
    assert!(!policy.on_device_connected(Some(phone_a), t1 + Duration::from_secs(5), false));
    assert!(
        policy
            .should_allow_verified_controller(cid_a, Some(phone_a), ip_a)
            .is_err()
    );
}

#[test]
fn walkup_multi_phone_handoff_never_pages_displaced_phone_and_releases_displaced_on_live() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    // 1) Pair New Phone displaces Phone A; Phone B connects & gets WifiCredentialsSent.
    policy.enter_pairing_mode(
        t0,
        Duration::from_secs(180),
        displaced_mac(phone_a),
        false,
        &stop,
    );
    let t_conn = t0 + Duration::from_secs(47);
    policy.begin_connect(t_conn, Some(phone_b), None, &stop);
    let t_creds = t_conn + Duration::from_secs(13);
    assert_eq!(
        policy.begin_post_creds_handoff(t_creds, Some(phone_b), None, false),
        Ok(None)
    );
    assert!(!policy.is_bt_bootstrap_in_flight());

    // 2) User dwells past 30 s and 120 s on "Use CarPlay?": Phone A MUST NEVER be paged.
    for dt_s in [45u64, 130u64] {
        let t_probe = t_creds + Duration::from_secs(dt_s);
        assert!(policy.on_device_connected(Some(phone_b), t_probe, false));
        assert!(!policy.on_device_connected(Some(phone_a), t_probe, false));
        assert!(!policy.on_inbound_profile_connection(Some(phone_a), t_probe, false));

        let candidates =
            policy.filter_paging_candidates(vec![phone_b.into(), phone_a.into()], t_probe);
        assert_eq!(candidates, vec![phone_b.to_string()]);

        let mut pg = BtPagerState::new(t_probe);
        let mut now = t_probe;
        for _ in 0..PAGER_MAX_ATTEMPTS {
            let picked = pg.pick_candidate(&candidates).expect("target candidate");
            assert_eq!(picked, phone_b);
            let g = pg.begin_attempt();
            now += pg
                .record_outcome(g, now, PageAttemptOutcome::OtherError)
                .unwrap();
        }
    }

    // 3) Once Phone B reaches live CarPlay (`on_session_live`), displaced Phone A is released cleanly.
    assert!(policy.on_session_live(1, &stop));
    let t_live = t_creds + Duration::from_secs(140);
    assert!(policy.on_device_connected(Some(phone_a), t_live, false));
    assert!(policy.on_inbound_profile_connection(Some(phone_a), t_live, false));
}

#[test]
fn explicit_pairing_deadline_stays_orthogonal_across_device_and_profile_signals() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let pair_dur = Duration::from_secs(180);
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    policy.enter_pairing_mode(t0, pair_dur, displaced_mac(phone_a), false, &stop);
    let t1 = t0 + Duration::from_secs(10);
    assert!(policy.is_explicit_pairing_active(t1));

    // Phone B emitting Device1.Connected moves hold -> Open while keeping Phone A displaced
    // AND keeping `explicit_pairing_until` alive!
    assert!(policy.on_device_connected(Some(phone_b), t1, false));
    assert!(policy.is_explicit_pairing_active(t1 + Duration::from_secs(1)));
    assert!(!policy.on_device_connected(Some(phone_a), t1 + Duration::from_secs(1), false));

    // Same-phone inbound re-pairing of Phone A is STILL accepted inside the 180 s window.
    let t2 = t1 + Duration::from_secs(5);
    assert!(policy.on_inbound_profile_connection(Some(phone_a), t2, false));
    assert!(policy.is_explicit_pairing_active(t2));
    assert!(!policy.is_explicit_pairing_active(t0 + pair_dur));

    // Explicit exit clears explicit_pairing_until atomically.
    policy.exit_pairing_mode(&stop);
    assert!(!policy.is_explicit_pairing_active(t2));
}

#[test]
fn early_pairing_exit_keeps_displaced_phone_suppressed_until_explicit_connect_or_live() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    policy.enter_pairing_mode(
        t0,
        Duration::from_secs(180),
        displaced_mac(phone_a),
        false,
        &stop,
    );
    policy.exit_pairing_mode(&stop);
    let t1 = t0 + Duration::from_secs(2);
    assert!(!policy.is_paging_suppressed(t1));
    assert_eq!(
        policy.filter_paging_candidates(vec![phone_a.into(), phone_b.into()], t1),
        vec![phone_b.to_string()]
    );
    assert!(!policy.on_device_connected(Some(phone_a), t1, false));
    assert!(!policy.on_inbound_profile_connection(Some(phone_a), t1, false));
    assert!(policy.on_device_connected(Some(phone_b), t1, false));
    assert!(!policy.on_device_connected(Some(phone_a), t1, false));

    // Even past the original 180 s timeout, early-exit displacement holds until cleared.
    let t_late = t0 + Duration::from_secs(300);
    assert!(!policy.on_device_connected(Some(phone_a), t_late, false));
    policy.begin_connect(t_late, None, None, &stop);
    assert!(policy.on_device_connected(Some(phone_a), t_late, false));
}

#[test]
fn disconnect_session_arms_and_preserves_user_disconnect_when_pairing_lacks_hold() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    // 1) External adapter discoverable (no PairingWindow hold): DisconnectSession MUST arm
    //    UserDisconnected and repeated DisconnectSession MUST NOT downgrade it to Open.
    policy.set_adapter_pairing(true, &stop);
    assert!(policy.on_disconnect_session(t0, Some(phone_a.into()), None, None, false));
    assert!(policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(t0));
    assert!(policy.on_disconnect_session(
        t0 + Duration::from_secs(1),
        Some(phone_a.into()),
        None,
        None,
        false,
    ));
    assert!(policy.is_user_disconnected());
    policy.set_adapter_pairing(false, &stop);
    assert!(policy.is_user_disconnected());

    // 2) Explicit pairing deadline surviving after Device1.Connected moved hold PairingWindow -> Open:
    //    DisconnectSession MUST arm UserDisconnected rather than staying Open.
    let policy2 = ConnectionPolicy::new(true);
    policy2.enter_pairing_mode(
        t0,
        Duration::from_secs(180),
        displaced_mac(phone_a),
        false,
        &stop,
    );
    let t1 = t0 + Duration::from_secs(5);
    assert!(policy2.on_device_connected(Some(phone_b), t1, false));
    assert!(policy2.is_explicit_pairing_active(t1));
    assert!(!policy2.is_user_disconnected());
    assert!(policy2.on_disconnect_session(
        t1 + Duration::from_secs(1),
        Some(phone_b.into()),
        None,
        None,
        true,
    ));
    assert!(policy2.is_user_disconnected());
    assert!(policy2.is_paging_suppressed(t1 + Duration::from_secs(2)));
    policy2.exit_pairing_mode(&stop);
    assert!(policy2.is_user_disconnected());
}

#[test]
fn record_suppressed_does_not_merge_distinct_phones_on_dhcp_ip_reuse() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let recycled_ip: IpAddr = "198.51.100.5".parse().unwrap();
    let other_ip: IpAddr = "198.51.100.9".parse().unwrap();

    // 1) Phone A is forgotten while holding DHCP lease 198.51.100.5.
    let out = policy.on_forget_device(
        t0,
        Some(phone_a.into()),
        Some(cid_a.into()),
        Some(recycled_ip),
        1,
        ForgetSessionRelation::MatchesActive,
    );
    assert_eq!(
        out,
        ForgetPolicyOutcome {
            teardown_session: true,
            teardown_transport: true,
        }
    );

    // 2) Phone B reuses DHCP lease 198.51.100.5 and disconnects -> MUST create a distinct entry
    //    without overwriting Phone A's Forgotten MAC/controller_id, and move 198.51.100.5 to Phone B.
    let t1 = t0 + Duration::from_secs(10);
    policy.on_disconnect_session(
        t1,
        Some(phone_b.into()),
        Some(cid_b.into()),
        Some(recycled_ip),
        true,
    );
    assert!(policy.is_peer_ip_suppressed(recycled_ip));
    assert!(!policy.on_device_connected(Some(phone_a), t1 + Duration::from_secs(1), false));
    assert!(
        policy
            .should_allow_verified_controller(cid_a, Some(phone_a), other_ip)
            .is_err()
    );
    assert!(
        policy
            .should_allow_verified_controller(cid_a, None, other_ip)
            .is_err()
    );

    // 3) Releasing Phone B releases recycled_ip cleanly while keeping Phone A Forgotten.
    policy.begin_connect(
        t1 + Duration::from_secs(2),
        Some(phone_b),
        Some(cid_b),
        &stop,
    );
    assert!(!policy.is_peer_ip_suppressed(recycled_ip));
    assert!(!policy.on_device_connected(Some(phone_a), t1 + Duration::from_secs(3), false));
    assert!(
        policy
            .should_allow_verified_controller(cid_a, Some(phone_a), other_ip)
            .is_err()
    );
    assert!(
        policy
            .should_allow_verified_controller(cid_b, Some(phone_b), recycled_ip)
            .is_ok()
    );
}

impl ConnectionPolicy {
    pub fn on_disconnect_session(
        &self,
        now: Instant,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
        session_active: bool,
    ) -> bool {
        let primary = if bt_mac.is_some() || controller_id.is_some() || peer_ip.is_some() {
            Some(DisplacedPeer {
                bt_mac,
                controller_id,
                peer_ip,
                persist_after_pairing_exit: true,
            })
        } else {
            None
        };
        self.on_disconnect_session_peers(now, primary, None, session_active)
    }

    pub fn record_peer_disconnected(
        &self,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
    ) {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        st.clear_pending_first_pair();
        if matches!(st.hold, HoldMode::TargetedConnect { .. }) {
            st.hold = HoldMode::Open;
        }
        st.record_suppressed(
            bt_mac,
            controller_id,
            peer_ip,
            SuppressionKind::Displaced {
                expires_with_pairing_until: None,
                persist_after_pairing_exit: true,
            },
        );
    }

    pub fn apply_post_creds_coex_off(
        &self,
        my_gen: u32,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (bool, bool) {
        let now = Instant::now();
        let mut st = self.lock();
        let pairing_active = st.is_bt_pairing(now);
        st.coex
            .set_off_for_handoff(my_gen, "post_wifi_creds", pairing_active, stop, is_active)
    }

    pub fn allocate_handoff_gen_for_test(&self) -> u32 {
        let mut st = self.lock();
        let g = st.coex.begin_bootstrap_handoff();
        st.coex.clear_pending_bootstrap();
        g
    }

    pub fn enter_coex_session_live_for_test(&self, stop: &AtomicBool) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        let pairing_active = st.is_bt_pairing(now);
        st.coex.enter_session_live(pairing_active, stop)
    }

    pub fn set_user_disconnected(&self, active: bool) {
        let mut st = self.lock();
        if active {
            st.hold = HoldMode::UserDisconnected {
                scoped_to_mac: false,
            };
        } else if matches!(st.hold, HoldMode::UserDisconnected { .. }) {
            st.hold = HoldMode::Open;
        } else if let HoldMode::PairingWindow {
            ref mut restore_user_disconnect,
            ..
        } = st.hold
        {
            *restore_user_disconnect = None;
        }
    }

    pub fn take_disconnect_cmd_active(&self) -> bool {
        let mut st = self.lock();
        std::mem::replace(&mut st.disconnect_cmd_active, false)
    }
}

#[test]
fn unrelated_forgotten_peer_never_defeats_unscoped_user_disconnected_hold() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let phone_c = "02:AA:BB:CC:DD:03";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_c = "33333333-3333-4333-8333-333333333333";
    let ip_a: IpAddr = "198.51.100.11".parse().unwrap();

    // 1) Earlier in the drive, Phone C is forgotten; Phone A later connects and goes live.
    let out = policy.on_forget_device(
        t0,
        Some(phone_c.into()),
        Some(cid_c.into()),
        None,
        1,
        ForgetSessionRelation::Idle,
    );
    assert_eq!(
        out,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: true,
        }
    );
    assert!(policy.on_session_live(1, &stop));
    assert!(!policy.is_user_disconnected());

    // 2) Later unscoped DisconnectSession (idle or unmapped active Wi-Fi) arms a blank hold.
    let t1 = t0 + Duration::from_secs(30);
    policy.on_disconnect_session(t1, None, Some(cid_a.into()), Some(ip_a), true);
    assert!(policy.is_user_disconnected());

    // 3) Background Device1.Connected from Phone A MUST NOT clear the blank hold just because
    //    unrelated Forgotten Phone C is still in suppressed_peers.
    let t2 = t1 + Duration::from_secs(2);
    assert!(!policy.on_device_connected(Some(phone_a), t2, false));
    assert!(policy.is_user_disconnected());
    assert!(policy.is_paging_suppressed(t2));

    // 4) Explicit inbound Profile1.NewConnection from Phone A clears the blank hold while keeping
    //    Forgotten Phone C blocked.
    let t3 = t2 + Duration::from_secs(2);
    assert!(policy.on_inbound_profile_connection(Some(phone_a), t3, false));
    assert!(!policy.is_user_disconnected());
    assert!(!policy.on_device_connected(Some(phone_c), t3, false));
    assert!(!policy.on_inbound_profile_connection(Some(phone_c), t3, false));

    // 5) Scoped DisconnectSession(Phone A) still allows unsuppressed Phone B to clear the hold
    //    on Device1.Connected while keeping both Phone A and Forgotten Phone C blocked.
    let t4 = t3 + Duration::from_secs(5);
    policy.on_disconnect_session(t4, Some(phone_a.into()), Some(cid_a.into()), None, false);
    assert!(!policy.on_device_connected(Some(phone_a), t4, false));
    assert!(!policy.on_device_connected(Some(phone_c), t4, false));
    assert!(policy.on_device_connected(Some(phone_b), t4, false));
    assert!(!policy.is_user_disconnected());
    assert!(!policy.on_device_connected(Some(phone_a), t4, false));
}
