// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for `MdnsDiscoveryMode`, `MdnsDiscoveryState`, calm empty-AP startup, and trace caps.

use super::super::*;
use std::time::{Duration, Instant};

#[test]
fn mdns_discovery_calm_startup_and_explicit_burst_cadence() {
    assert_eq!(MDNS_BURST_SCHEDULE_MS, [150, 500]);
    assert_eq!(MDNS_BOOSTED_QUERY_INTERVAL, Duration::from_millis(400));
    assert_eq!(MDNS_STEADY_QUERY_INTERVAL, Duration::from_millis(1500));
    assert_eq!(MDNS_NEIGH_BURST_COOLDOWN, Duration::from_secs(3));
    assert_eq!(MDNS_CTRL_ANNOUNCE_THROTTLE, Duration::from_secs(1));

    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);

    // Empty-AP startup stays in Calm (no unsolicited [150, 500] ms or 400 ms boosted storm).
    assert_eq!(sched.mode(), MdnsDiscoveryMode::Calm);
    assert_eq!(sched.burst_idx(), MDNS_BURST_SCHEDULE_MS.len());
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(150), true, false),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(500), true, false),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(1499), true, false),
        MdnsPeriodicAction::default()
    );

    // Explicit trigger arms bounded [150, 500] ms burst + 400 ms boosted cadence.
    assert!(sched.on_trigger(t0, true));
    assert_eq!(
        sched.mode(),
        MdnsDiscoveryMode::Bursting {
            origin: t0,
            next_idx: 0
        }
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(149), true, true),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(150), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Burst150,
        }
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(499), true, true),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(500), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Burst500,
        }
    );
    assert_eq!(sched.mode(), MdnsDiscoveryMode::Calm);

    // Boosted steady query interval is 400 ms.
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(899), true, true),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(900), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Boosted,
        }
    );
}

#[test]
fn mdns_discovery_neighbor_cooldown_and_peer_discovery_halt() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);
    let mut boost_until = Some(t0 + MDNS_BOOST_WINDOW);

    // Netlink NUD_REACHABLE neighbor bursts enforce 3,000 ms cooldown.
    let t_nl1 = t0 + Duration::from_secs(2);
    assert!(sched.on_neighbor_active(t_nl1, true, &mut boost_until));
    assert_eq!(sched.burst_idx(), 0);
    assert!(!sched.on_neighbor_active(t_nl1 + Duration::from_millis(2999), true, &mut boost_until));
    let t_nl2 = t_nl1 + Duration::from_secs(3);
    assert!(sched.on_neighbor_active(t_nl2, true, &mut boost_until));
    assert_eq!(sched.burst_idx(), 0);
    assert!(boost_until.is_some());

    // Peer discovery transitions to PeerDiscovered, cancels burst, clears boost, throttles >= 1 s.
    let t_disc = t_nl2 + Duration::from_millis(50);
    assert!(sched.on_ctrl_peer_discovered(t_disc, true, &mut boost_until));
    assert_eq!(sched.mode(), MdnsDiscoveryMode::PeerDiscovered);
    assert!(sched.ctrl_peer_discovered());
    assert_eq!(boost_until, None);
    assert!(!sched.on_ctrl_peer_discovered(
        t_disc + Duration::from_millis(999),
        true,
        &mut boost_until
    ));
    assert!(sched.on_ctrl_peer_discovered(t_disc + Duration::from_secs(1), true, &mut boost_until));
    assert!(!sched.on_neighbor_active(t_disc + Duration::from_secs(10), true, &mut boost_until));
    assert_eq!(boost_until, None);
}

#[test]
fn mdns_discovery_clear_cache_goodbye_and_non_idle_guard() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);
    let mut boost_until = Some(t0 + MDNS_BOOST_WINDOW);

    assert!(sched.on_ctrl_peer_discovered(t0, true, &mut boost_until));
    assert_eq!(sched.mode(), MdnsDiscoveryMode::PeerDiscovered);
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(1499), true, false),
        MdnsPeriodicAction::default()
    );
    assert_eq!(
        sched.poll_periodic(t0 + Duration::from_millis(1500), true, false),
        MdnsPeriodicAction {
            send_announce: false,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Steady,
        }
    );

    // clear_cache exits PeerDiscovered -> Calm without disturbing active Bursting.
    sched.on_clear_cache();
    assert_eq!(sched.mode(), MdnsDiscoveryMode::Calm);
    let t1 = t0 + Duration::from_secs(5);
    assert!(sched.on_neighbor_active(t1, true, &mut boost_until));
    assert!(matches!(sched.mode(), MdnsDiscoveryMode::Bursting { .. }));
    sched.on_clear_cache();
    assert!(matches!(sched.mode(), MdnsDiscoveryMode::Bursting { .. }));

    // Goodbye cancels any in-flight burst and returns to Calm.
    sched.on_goodbye();
    assert_eq!(sched.mode(), MdnsDiscoveryMode::Calm);

    // Explicit trigger resets PeerDiscovered and re-arms Bursting; non-idle sighting does not poison.
    assert!(sched.on_ctrl_peer_discovered(t1 + Duration::from_secs(1), true, &mut boost_until));
    assert!(sched.on_trigger(t1 + Duration::from_secs(2), true));
    assert_eq!(sched.burst_idx(), 0);
    boost_until = Some(t1 + Duration::from_secs(14));
    assert!(!sched.on_ctrl_peer_discovered(t1 + Duration::from_secs(3), false, &mut boost_until));
    assert_eq!(sched.burst_idx(), 0);
    assert!(boost_until.is_some());
}

#[test]
fn mdns_discovery_stale_refresh_exits_peer_discovered_and_enforces_cooldown() {
    assert_eq!(MDNS_STALE_REFRESH_COOLDOWN, Duration::from_secs(2));
    let t_ref0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t_ref0);
    let mut boost_until = Some(t_ref0 + MDNS_BOOST_WINDOW);

    assert!(sched.on_ctrl_peer_discovered(t_ref0, true, &mut boost_until));
    assert!(!sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(10), false));
    assert_eq!(sched.mode(), MdnsDiscoveryMode::PeerDiscovered);

    assert!(sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(20), true));
    assert_eq!(sched.mode(), MdnsDiscoveryMode::Calm);
    assert_eq!(boost_until, None);
    assert!(!sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(2019), true));
    assert!(sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(2020), true));
}

#[test]
fn mdns_neighbor_outcomes_report_explicit_reasons() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);
    let mut boost_until = None;

    let busy = sched.on_neighbor_active_outcome(t0, false, &mut boost_until);
    assert_eq!(busy, MdnsNeighborOutcome::Busy);
    assert!(!busy.fired() && busy.reason() == "busy");

    let fired = sched.on_neighbor_active_outcome(t0, true, &mut boost_until);
    assert_eq!(fired, MdnsNeighborOutcome::Fired);
    assert!(fired.fired() && fired.reason() == "ok");

    let cooldown =
        sched.on_neighbor_active_outcome(t0 + Duration::from_millis(500), true, &mut boost_until);
    assert_eq!(cooldown, MdnsNeighborOutcome::Cooldown);
    assert!(!cooldown.fired() && cooldown.reason() == "cooldown");

    assert!(sched.on_ctrl_peer_discovered(t0 + Duration::from_secs(1), true, &mut boost_until));
    let discovered =
        sched.on_neighbor_active_outcome(t0 + Duration::from_secs(5), true, &mut boost_until);
    assert_eq!(discovered, MdnsNeighborOutcome::Discovered);
    assert!(!discovered.fired() && discovered.reason() == "discovered");
}

#[test]
fn mdns_trace_is_strictly_idle_only_capped_at_24_and_resets_per_cycle() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);

    assert!(!sched.allow_trace(false));
    assert_eq!(sched.trace_emitted(), 0);

    for _ in 0..MDNS_TRACE_MAX_PER_CYCLE {
        assert!(sched.allow_trace(true));
    }
    assert_eq!(sched.trace_emitted(), MDNS_TRACE_MAX_PER_CYCLE);
    assert!(!sched.allow_trace(true));

    assert!(sched.on_trigger(t0 + Duration::from_secs(6), true));
    assert_eq!(sched.trace_emitted(), 0);
    assert!(sched.allow_trace(true));

    sched.on_clear_cache();
    assert_eq!(sched.trace_emitted(), 0);
    assert!(sched.allow_trace(true));

    sched.on_goodbye();
    assert_eq!(sched.trace_emitted(), 0);
    assert!(sched.allow_trace(true));

    assert_eq!(
        MdnsPeriodicKind::Burst150.as_trace_kind(),
        Some("burst_150")
    );
    assert_eq!(
        MdnsPeriodicKind::Burst500.as_trace_kind(),
        Some("burst_500")
    );
    assert_eq!(MdnsPeriodicKind::Boosted.as_trace_kind(), Some("boosted"));
    assert_eq!(MdnsPeriodicKind::Steady.as_trace_kind(), None);
    assert_eq!(MdnsPeriodicKind::None.as_trace_kind(), None);
}

#[test]
fn mdns_empty_ap_startup_stays_calm_for_5s_with_steady_browse_only() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);

    let mut steady_count = 0u32;
    for step_ms in (50u64..=5_000).step_by(50) {
        let now = t0 + Duration::from_millis(step_ms);
        let act = sched.poll_periodic(now, true, false);
        assert!(
            !act.send_announce,
            "empty-AP startup must not emit boosted multicast announcements at +{step_ms}ms"
        );
        assert!(
            matches!(act.kind, MdnsPeriodicKind::None | MdnsPeriodicKind::Steady),
            "unexpected fast burst {:?} on empty AP at +{step_ms}ms",
            act.kind
        );
        if act.kind == MdnsPeriodicKind::Steady {
            steady_count += 1;
        }
    }
    assert_eq!(steady_count, 3, "5 s at 1500 ms steady cadence = 3 queries");
}

#[test]
fn mdns_peer_query_and_neighbor_arm_burst_and_enforce_cooldown() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);
    let mut boost_until: Option<Instant> = None;

    let t_q = t0 + Duration::from_secs(6);
    assert!(!sched.on_peer_query(t_q, false, &mut boost_until));
    assert_eq!(boost_until, None);

    assert!(sched.on_peer_query(t_q, true, &mut boost_until));
    assert_eq!(boost_until, Some(t_q + MDNS_NEIGH_BOOST_WINDOW));
    assert_eq!(sched.burst_idx(), 0);
    assert_eq!(
        sched.poll_periodic(t_q + Duration::from_millis(150), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Burst150,
        }
    );
    assert_eq!(
        sched.poll_periodic(t_q + Duration::from_millis(500), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Burst500,
        }
    );
    assert_eq!(
        sched.poll_periodic(t_q + Duration::from_millis(900), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Boosted,
        }
    );
    assert!(!sched.on_peer_query(t_q + Duration::from_secs(1), true, &mut boost_until));

    let t_disc = t_q + Duration::from_millis(950);
    assert!(sched.on_ctrl_peer_discovered(t_disc, true, &mut boost_until));
    assert_eq!(sched.mode(), MdnsDiscoveryMode::PeerDiscovered);
    assert_eq!(boost_until, None);
    assert!(!sched.on_peer_query(t_q + Duration::from_secs(10), true, &mut boost_until));

    sched.on_clear_cache();
    assert!(!sched.on_peer_query(t_q + Duration::from_millis(2_999), true, &mut boost_until));
    assert!(sched.on_peer_query(t_q + Duration::from_secs(3), true, &mut boost_until));
    assert!(boost_until.is_some());
    assert_eq!(sched.burst_idx(), 0);

    let mut sched_nl = MdnsDiscoveryState::new(t0);
    let mut boost_nl: Option<Instant> = None;
    let t_nl = t0 + Duration::from_secs(2);
    assert!(sched_nl.on_neighbor_active(t_nl, true, &mut boost_nl));
    assert_eq!(boost_nl, Some(t_nl + MDNS_NEIGH_BOOST_WINDOW));
    assert_eq!(
        sched_nl.poll_periodic(t_nl + Duration::from_millis(150), true, true),
        MdnsPeriodicAction {
            send_announce: true,
            send_ctrl_query: true,
            kind: MdnsPeriodicKind::Burst150,
        }
    );
}

#[test]
fn mdns_event_driven_poll_timeout_tracks_exact_deadlines_without_idle_spinning() {
    let t0 = Instant::now();
    let mut sched = MdnsDiscoveryState::new(t0);

    // Non-idle with IPv4: sleeps full 1,000 ms addr refresh interval (zero 10–40 Hz spinning).
    assert_eq!(sched.next_periodic_delay(t0, false, false), None);
    assert_eq!(
        mdns_next_poll_timeout_ms(None, mdns_addr_refresh_interval(true), None),
        1000
    );

    // Calm idle with IPv4: periodic steady query at 1,500 ms bounded cleanly by 1,000 ms refresh.
    assert_eq!(
        sched.next_periodic_delay(t0, true, false),
        Some(MDNS_STEADY_QUERY_INTERVAL)
    );
    assert_eq!(
        mdns_next_poll_timeout_ms(
            sched.next_periodic_delay(t0, true, false),
            mdns_addr_refresh_interval(true),
            Some(Duration::from_secs(30)),
        ),
        1000
    );

    // Explicit trigger arms Burst150 at +150 ms -> exact 150 ms wait (no 25 ms polling).
    assert!(sched.on_trigger(t0, true));
    assert_eq!(
        mdns_next_poll_timeout_ms(
            sched.next_periodic_delay(t0, true, true),
            mdns_addr_refresh_interval(true),
            Some(Duration::from_secs(30)),
        ),
        150
    );

    // Missing IPv4 caps refresh at 50 ms until IPv4 appears.
    assert_eq!(mdns_addr_refresh_interval(false), Duration::from_millis(50));
    assert_eq!(
        mdns_next_poll_timeout_ms(
            sched.next_periodic_delay(t0, true, true),
            mdns_addr_refresh_interval(false),
            Some(Duration::from_secs(30)),
        ),
        50
    );

    // Sub-millisecond remainders ceiling-round so poll(2) never wakes 1 ms early.
    assert_eq!(
        mdns_next_poll_timeout_ms(Some(Duration::ZERO), Duration::from_secs(1), None),
        0
    );
    assert_eq!(
        mdns_next_poll_timeout_ms(
            Some(Duration::from_micros(400)),
            Duration::from_secs(1),
            None
        ),
        1
    );
    assert_eq!(
        mdns_next_poll_timeout_ms(
            Some(Duration::from_micros(1_200)),
            Duration::from_secs(1),
            None,
        ),
        2
    );
}

#[test]
fn plan_mdns_iface_refresh_rebinds_ipv4_on_same_ifindex_and_handles_flush_and_retry() {
    use crate::netinfo::IfaceNetInfo;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let ap_ip = Ipv4Addr::new(198, 51, 100, 1);
    let sta_ip = Ipv4Addr::new(203, 0, 113, 42);
    let ll_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455);
    let mk = |if_index, ipv4, ipv6| IfaceNetInfo {
        iface: "wlan0".into(),
        if_index,
        mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        ipv4,
        ipv4_netmask: ipv4.map(|_| Ipv4Addr::new(255, 255, 255, 0)),
        ipv6_link_local: ipv6,
    };

    // 1) Steady state: no socket rebind or drop.
    let steady = plan_mdns_iface_refresh(
        3,
        Some(ap_ip),
        Some(ll_v6),
        true,
        true,
        &mk(3, Some(ap_ip), Some(ll_v6)),
    );
    assert!(!steady.any_action());
    assert_eq!(
        steady,
        MdnsIfaceRefreshPlan {
            addr_or_if_changed: false,
            v4: MdnsSocketAction::Keep,
            v6: MdnsSocketAction::Keep,
        }
    );

    // 2) IPv4 address swap on identical if_index=3: rebinds sock_v4 only, leaves sock_v6 intact.
    let swap = plan_mdns_iface_refresh(
        3,
        Some(ap_ip),
        Some(ll_v6),
        true,
        true,
        &mk(3, Some(sta_ip), Some(ll_v6)),
    );
    assert!(swap.any_action());
    assert_eq!(
        swap,
        MdnsIfaceRefreshPlan {
            addr_or_if_changed: true,
            v4: MdnsSocketAction::Rebind,
            v6: MdnsSocketAction::Keep,
        }
    );

    // 3) IPv4 flush (Some -> None) on same if_index=3: drops stale sock_v4 cleanly.
    let flushed = plan_mdns_iface_refresh(
        3,
        Some(sta_ip),
        Some(ll_v6),
        true,
        true,
        &mk(3, None, Some(ll_v6)),
    );
    assert_eq!(
        flushed,
        MdnsIfaceRefreshPlan {
            addr_or_if_changed: true,
            v4: MdnsSocketAction::Drop,
            v6: MdnsSocketAction::Keep,
        }
    );

    // 4) Restoring IPv4 (None -> Some) on same if_index=3: rebinds sock_v4 cleanly.
    let restored = plan_mdns_iface_refresh(
        3,
        None,
        Some(ll_v6),
        false,
        true,
        &mk(3, Some(ap_ip), Some(ll_v6)),
    );
    assert_eq!(
        restored,
        MdnsIfaceRefreshPlan {
            addr_or_if_changed: true,
            v4: MdnsSocketAction::Rebind,
            v6: MdnsSocketAction::Keep,
        }
    );

    // 5) Missing sock_v4 after transient bind failure retries even without another addr change.
    let retry = plan_mdns_iface_refresh(
        3,
        Some(ap_ip),
        Some(ll_v6),
        false,
        true,
        &mk(3, Some(ap_ip), Some(ll_v6)),
    );
    assert!(retry.any_action());
    assert_eq!(
        retry,
        MdnsIfaceRefreshPlan {
            addr_or_if_changed: false,
            v4: MdnsSocketAction::Rebind,
            v6: MdnsSocketAction::Keep,
        }
    );
}
