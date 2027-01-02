// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for pure BlueZ transport state (`AdapterPairingTracker`, `PagingPause`,
//! `PeerLinkMap` and `AllowAllBtPolicy`).

use super::super::*;
use std::time::{Duration, Instant};

#[test]
fn adapter_pairing_tracker_handles_ssp_grace_and_stock_bluez_defaults() {
    // Stock BlueZ boot (Discoverable=false, Pairable=true) MUST NOT trigger pairing window.
    let mut tr = AdapterPairingTracker::new(false, true);
    assert!(!tr.is_active());
    assert_eq!(tr.update(None, Some(true)), None);
    assert!(!tr.is_active());

    // Host supervisor *Pair Phone*: Discoverable=true enters pairing window.
    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert!(tr.is_active());

    // SSP Accept: Discoverable=false while Pairable stays true during post-SSP grace.
    assert_eq!(tr.update(Some(false), None), None);
    assert!(tr.is_active());

    // Grace ends / Pairable=false exits pairing window.
    assert_eq!(tr.update(None, Some(false)), Some(false));
    assert!(!tr.is_active());

    // Cancel sets both false in one signal -> exits immediately.
    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert_eq!(tr.update(Some(false), Some(false)), Some(false));
    assert!(!tr.is_active());
}

#[test]
fn adapter_pairing_state_transitions_cover_idle_discoverable_and_post_ssp_grace() {
    let mut tr = AdapterPairingTracker::new(false, true);
    assert_eq!(tr.state(), AdapterPairingState::Idle { pairable: true });

    assert_eq!(tr.update(Some(true), Some(true)), Some(true));
    assert_eq!(
        tr.state(),
        AdapterPairingState::Discoverable { pairable: true }
    );
    assert!(tr.is_discoverable());

    assert_eq!(tr.update(Some(false), None), None);
    assert_eq!(tr.state(), AdapterPairingState::PostSspGrace);
    assert!(tr.is_active());
    assert!(!tr.is_discoverable());

    // Fresh Discoverable=true edge during PostSspGrace re-notifies callers.
    assert_eq!(tr.update(Some(true), None), Some(true));
    assert_eq!(
        tr.state(),
        AdapterPairingState::Discoverable { pairable: true }
    );

    assert_eq!(tr.update(Some(false), None), None);
    assert_eq!(tr.update(None, Some(false)), Some(false));
    assert_eq!(tr.state(), AdapterPairingState::Idle { pairable: false });
}

#[test]
fn post_creds_paging_pause_survives_same_mac_device_connected_and_short_generic_pause() {
    let mut pause = PagingPause::default();
    let t0 = Instant::now();
    let phone_b = "02:AA:BB:CC:DD:02";
    let phone_c = "02:AA:BB:CC:DD:03";

    // 1) Unpaired first-time phone: 30 s post-creds pause protects iOS "Use CarPlay?" modal.
    pause.pause_for_post_creds(Some(phone_b), t0, Duration::from_secs(30));
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));
    assert!(!pause.is_paused(t0 + Duration::from_secs(31)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(10)),
        Some(phone_b)
    );

    // 2) Shorter generic pause MUST NOT shorten the 30 s pause or strip handoff_mac.
    pause.pause_generic(t0 + Duration::from_secs(5), Duration::from_secs(12));
    assert!(pause.is_paused(t0 + Duration::from_secs(28)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(28)),
        Some(phone_b)
    );

    // 3) `clear_generic()` MUST preserve an active post-creds pause and return `false`.
    assert!(!pause.clear_generic(t0 + Duration::from_secs(8)));
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));
    assert_eq!(
        pause.handoff_mac(t0 + Duration::from_secs(29)),
        Some(phone_b)
    );

    // 4) Same-MAC or unparseable signal MUST NOT wipe the post-creds pause or wake pager.
    assert!(
        !pause.should_wake_on_device_connected(
            Some("02:aa:bb:cc:dd:02"),
            t0 + Duration::from_secs(10)
        )
    );
    assert!(!pause.should_wake_on_device_connected(None, t0 + Duration::from_secs(12)));
    assert!(pause.is_paused(t0 + Duration::from_secs(29)));

    // 5) Distinct allowed phone wakes cleanly and clears the pause.
    assert!(pause.should_wake_on_device_connected(Some(phone_c), t0 + Duration::from_secs(15)));
    assert!(!pause.is_paused(t0 + Duration::from_secs(15)));

    // 6) Generic non-handoff pause IS cleared by `clear_generic()`, returning `true`.
    let t_gen = t0 + Duration::from_secs(50);
    pause.pause_generic(t_gen, Duration::from_secs(12));
    assert!(pause.is_paused(t_gen + Duration::from_secs(5)));
    assert!(pause.clear_generic(t_gen + Duration::from_secs(5)));
    assert!(!pause.is_paused(t_gen + Duration::from_secs(5)));

    // 7) Paired 20 s pause: preserved across same-MAC signal & clear_generic until expiry.
    let t1 = t0 + Duration::from_secs(60);
    pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
    assert!(!pause.clear_generic(t1 + Duration::from_secs(5)));
    assert!(!pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(8)));
    assert!(pause.is_paused(t1 + Duration::from_secs(19)));
    assert!(pause.clear_generic(t1 + Duration::from_secs(20)));
    assert!(pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(20)));
    pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
    pause.clear();
    assert!(!pause.is_paused(t1 + Duration::from_secs(1)));
}

#[test]
fn paging_pause_variants_separate_generic_and_peer_bound_handoff() {
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";

    let mut pause = PagingPause::default();
    assert_eq!(pause, PagingPause::Active);

    // Invalid/missing peer MAC falls back cleanly to Generic rather than invalid PostCredsHandoff.
    pause.pause_for_post_creds(None, t0, Duration::from_secs(10));
    assert_eq!(
        pause,
        PagingPause::Generic {
            until: t0 + Duration::from_secs(10)
        }
    );
    pause.pause_for_post_creds(Some("not-a-mac"), t0, Duration::from_secs(15));
    assert_eq!(
        pause,
        PagingPause::Generic {
            until: t0 + Duration::from_secs(15)
        }
    );

    // Valid peer enters PostCredsHandoff and extends monotonically for same peer.
    pause.pause_for_post_creds(Some("02:aa:bb:cc:dd:01"), t0, Duration::from_secs(20));
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(20),
            peer_mac: phone_a.to_string(),
        }
    );
    pause.pause_for_post_creds(
        Some(phone_a),
        t0 + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(20),
            peer_mac: phone_a.to_string(),
        }
    );

    // Different peer replaces PostCredsHandoff cleanly.
    pause.pause_for_post_creds(
        Some(phone_b),
        t0 + Duration::from_secs(6),
        Duration::from_secs(30),
    );
    assert_eq!(
        pause,
        PagingPause::PostCredsHandoff {
            until: t0 + Duration::from_secs(36),
            peer_mac: phone_b.to_string(),
        }
    );
}

#[test]
fn peer_link_map_tracks_acl_lifecycle_taint_and_stale_epoch_guards() {
    let t0 = Instant::now();
    let mac = "58:E2:8F:45:90:A9";
    let mac_lower = "58:e2:8f:45:90:a9";
    let other = "AA:BB:CC:DD:EE:01";
    let mut peers = PeerLinkMap::default();

    assert!(!peers.is_confirmed_disconnected(mac));
    // Unconfirmed or errored disconnects must NOT latch `Disconnected`.
    peers.on_disconnect_confirmed(mac, Some(0), false, false);
    peers.on_disconnect_confirmed(mac, Some(0), true, true);
    assert!(!peers.is_confirmed_disconnected(mac));

    // Confirmed clean disconnect latches `Disconnected` (case-insensitively).
    peers.on_disconnect_confirmed(mac, Some(0), true, false);
    assert!(peers.is_confirmed_disconnected(mac));
    assert!(peers.is_confirmed_disconnected(mac_lower));
    assert!(!peers.is_confirmed_disconnected(other));

    // Starting an outbound page clears `Disconnected`, enters `Paging`, and bumps `acl_epoch`.
    let page_ep = peers.on_page_started(mac_lower);
    assert!(!peers.is_confirmed_disconnected(mac));
    assert!(peers.is_paging_or_recent(mac, t0));
    assert_eq!(peers.recent_paging_macs(t0), vec![mac.to_string()]);

    // A stale async disconnect completion from an older epoch MUST NOT clobber `Paging`!
    peers.on_disconnect_confirmed(mac, Some(page_ep.wrapping_sub(1)), true, false);
    assert!(peers.is_paging_or_recent(mac, t0));
    assert!(!peers.is_confirmed_disconnected(mac));

    // Sending 0x5703 marks the ACL `Connected` + tainted; taint survives subsequent paging attempts
    // until an actual `Connected=false` or matching confirmed disconnect clears it.
    let creds_ep = peers.on_wifi_creds_sent(mac);
    assert!(peers.is_creds_tainted(mac));
    assert_eq!(peers.acl_state(mac), Some(PeerAclState::Connected));
    let retry_ep = peers.on_page_started(mac);
    assert!(peers.is_creds_tainted(mac));
    peers.on_page_finished(mac, t0 + Duration::from_secs(2));
    assert!(peers.is_creds_tainted(mac));

    // Device1.Connected=false is ignored while an active worker owns `mac`, and clears taint +
    // latches `Disconnected` once idle.
    peers.on_device_disconnected(mac, true);
    assert!(peers.is_creds_tainted(mac));
    assert!(!peers.is_confirmed_disconnected(mac));
    peers.on_device_disconnected(mac, false);
    assert!(!peers.is_creds_tainted(mac));
    assert!(peers.is_confirmed_disconnected(mac));

    // Stale disconnect completion from creds_ep / retry_ep cannot clobber a newer `Unknown` latch clear.
    let cleared_ep = peers.clear_disconnected_latch(mac);
    assert_eq!(peers.acl_state(mac), Some(PeerAclState::Unknown));
    assert!(!peers.is_confirmed_disconnected(mac));
    peers.on_disconnect_confirmed(mac, Some(creds_ep), true, false);
    peers.on_disconnect_confirmed(mac, Some(retry_ep), true, false);
    assert_eq!(peers.acl_state(mac), Some(PeerAclState::Unknown));
    peers.on_disconnect_confirmed(mac, Some(cleared_ep), true, false);
    assert!(peers.is_confirmed_disconnected(mac));

    // `clear_all_disconnected_latches` clears `Disconnected` -> `Unknown` without losing `acl_epoch`.
    let ep_before = peers.acl_epoch(mac);
    peers.clear_all_disconnected_latches();
    assert_eq!(peers.acl_state(mac), Some(PeerAclState::Unknown));
    assert_ne!(peers.acl_epoch(mac), ep_before);
}

#[test]
fn peer_link_map_evicts_idle_entries_before_active_or_tainted_peers() {
    let t0 = Instant::now();
    let mut cap_peers = PeerLinkMap::default();
    let active_paging = "AA:BB:CC:DD:EE:10";
    let active_tainted = "AA:BB:CC:DD:EE:11";
    cap_peers.on_page_started(active_paging);
    cap_peers.on_wifi_creds_sent(active_tainted);
    for idx in 1u8..=10 {
        let idle = format!("02:00:00:00:00:{idx:02X}");
        cap_peers.on_device_disconnected(&idle, false);
    }
    assert!(cap_peers.is_paging_or_recent(active_paging, t0));
    assert!(cap_peers.is_creds_tainted(active_tainted));
}

#[test]
fn transport_default_allow_all_policy_permits_all_events() {
    let now = Instant::now();
    let policy = AllowAllBtPolicy;
    assert!(!policy.is_explicit_pairing_active(now));
    assert!(!policy.is_paging_suppressed(now));
    assert_eq!(
        policy.filter_paging_candidates(vec!["AA:BB:CC:DD:EE:01".into()], now),
        vec!["AA:BB:CC:DD:EE:01".to_string()]
    );
    assert!(policy.on_device_connected(Some("AA:BB:CC:DD:EE:01"), now, false));
    assert!(policy.on_inbound_profile_connection(Some("AA:BB:CC:DD:EE:01"), now, false));
}

#[test]
fn transport_state_suspend_aborts_pages_preserves_cache_and_resume_rearms_cleanly() {
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let mut st = BtTransportState::new(t0);
    st.set_last_connected_mac(Some(phone_a.into()));
    st.record_refused_rfcomm(phone_a, 12);
    st.pause_paging_for_post_creds(Some(phone_a), t0, Duration::from_secs(30));

    // Start an in-flight outbound page to Phone A and latch Phone B as previously disconnected.
    let active = st
        .begin_direct_boot_page(phone_a, 7)
        .expect("direct boot page should begin");
    assert_eq!(active.peer_mac, phone_a);
    let gen_before = st.pager().gen_id();

    // Suspend while BlueZ is online: cancels active page, queues disconnect for active Wi-Fi peer,
    // bumps pager gen, clears stale post-creds pause, and preserves last_connected_mac + refused cache.
    let plan = st.on_suspended(Some(phone_b), Some(phone_a.into()), true, t0);
    assert!(plan.cancel_rfcomm_hold);
    assert!(plan.abort_pages);
    assert!(plan.immediate_disconnects.is_empty());
    assert_eq!(st.last_connected_mac(), Some(phone_a));
    assert!(st.is_refused_rfcomm(phone_a, 12));
    assert!(!st.is_paging_paused(t0));
    assert_ne!(st.pager().gen_id(), gen_before);

    // Enqueue a cache-clearing forget disconnect while suspended; rapid resume MUST keep the
    // cache-clearing forget disconnect while dropping the undrained non-cache-clearing suspend ones.
    let _ = st.request_disconnect(Some(phone_b.into()), None, true, true, t0);

    // Resume when policy_suppressed=true (e.g. UserDisconnected preserved): MUST NOT arm pager.
    let t1 = t0 + Duration::from_millis(5);
    assert!(!st.resume_from_suspend(t1, true, false));

    // Resume when policy_suppressed=false and idle: immediately re-arms pager at 0 ms delay.
    assert!(st.resume_from_suspend(t1, false, false));
    assert!(!st.is_paging_paused(t1));
    assert!(st.pager().is_due(t1));
    assert_eq!(st.pager().attempts(), 0);
    let remaining_disc = st.take_pending_disconnects(None);
    assert_eq!(remaining_disc.len(), 1);
    assert_eq!(remaining_disc[0].peer_mac, phone_b);
}
