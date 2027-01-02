// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `_carplay-ctrl._tcp` framing, address prioritization, `PeerIpHealth`
//! state-machine invariants, and `PeerRecord` sticky tracking.

use super::super::connect::{
    RaceConnectOutcome, connect_parallel_race, connect_parallel_race_with, send_invite_on_stream,
    start_nonblocking_tcp_connect,
};
use super::super::health::{
    AttemptOutcome, MAX_TRACKED_FAILED_IPS, PeerIpHealth, PeerIpHealthMap, PeerRecord,
};
use super::super::{
    CTRL_CONNECT_TIMEOUT, CTRL_HAPPY_EYEBALLS_DELAY, INVITE_OK_COOLDOWN, build_connect_invite_http,
    invite_error_backoff, mac_bytes_to_u48_decimal, ordered_peer_addrs, plan_parallel_race_batches,
    prioritized_peer_addrs,
};
use crate::mdns::CarPlayCtrlPeer;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn mac_to_u48_decimal_matches_exact_wire_vectors() {
    assert_eq!(
        mac_bytes_to_u48_decimal([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
        187_723_572_702_975
    );
    assert_eq!(
        mac_bytes_to_u48_decimal([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        73_588_229_205
    );

    let http = String::from_utf8(build_connect_invite_http(
        50867,
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    ))
    .unwrap();
    assert!(http.starts_with("GET /ctrl-int/1/connect HTTP/1.1\r\n"));
    assert!(http.contains("Host: carplay:50867\r\n"));
    assert!(http.contains("AirPlay-Receiver-Device-ID: 187723572702975\r\n"));
    assert!(http.ends_with("Connection: close\r\n\r\n"));
}

#[test]
fn prioritizes_ipv4_before_fe80_link_local_and_ipv6_loopback() {
    let peer = CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50867,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0xcd7, 0x26a8, 0x647a, 0xec6f,
            )),
            IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
        ],
    };
    let ordered = prioritized_peer_addrs(&peer, 3);
    assert_eq!(ordered.len(), 3);
    assert!(ordered[0].is_ipv4());
    match ordered[1] {
        SocketAddr::V6(v6) => {
            assert_eq!(v6.scope_id(), 3);
            assert_eq!(v6.ip().segments()[0], 0xfe80);
        }
        _ => panic!("expected link-local IPv6 second"),
    }
    match ordered[2] {
        SocketAddr::V6(v6) => {
            assert!(v6.ip().is_loopback());
            assert_eq!(v6.scope_id(), 0);
        }
        _ => panic!("expected IPv6 loopback third"),
    }
}

#[test]
fn prioritized_peer_addrs_drops_global_and_ula_ipv6_keeping_ipv4_before_link_local() {
    let peer = CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 51286,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::new(
                0xfd00, 0x1234, 0x200, 0, 0x0001, 0x0002, 0x0003, 0x0004,
            )),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd,
            )),
            IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
        ],
    };
    let ordered = prioritized_peer_addrs(&peer, 2);
    assert_eq!(ordered.len(), 2);
    assert_eq!(
        ordered[0],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)), 51286)
    );
    assert_eq!(
        ordered[1],
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd),
            51286,
            0,
            2
        ))
    );
}

#[test]
fn invite_error_backoff_steps_and_caps_cleanly() {
    assert_eq!(invite_error_backoff(0), Duration::from_millis(200));
    assert_eq!(invite_error_backoff(1), Duration::from_millis(400));
    assert_eq!(invite_error_backoff(2), Duration::from_millis(800));
    assert_eq!(invite_error_backoff(3), Duration::from_millis(1500));
    assert_eq!(invite_error_backoff(10), Duration::from_millis(1500));
}

#[test]
fn sticky_demotion_preferred_ip_and_cooldown_survive_mdns_refreshes() {
    assert_eq!(CTRL_CONNECT_TIMEOUT, Duration::from_millis(1200));

    let fe80 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x04ee, 0x2e10, 0xf22c, 0xc03e,
    ));
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103));
    let stale_lan = IpAddr::V4(Ipv4Addr::new(10, 94, 20, 103));
    let t0 = Instant::now();

    // 1) Initial announcement with only fe80:: -> fe80:: times out and is demoted.
    let mut rec = PeerRecord::new(
        CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51422,
            addrs: vec![fe80],
        },
        t0,
    );
    assert_eq!(rec.candidates(2).len(), 1);
    assert!(rec.candidates(2)[0].is_ipv6());

    let out1 = rec.record_attempt_outcome(
        51422,
        &AttemptOutcome {
            failed_ips: vec![fe80],
            ..AttemptOutcome::default()
        },
        t0 + CTRL_CONNECT_TIMEOUT,
    );
    assert!(!out1.remove_key && !out1.stale_port_evicted);
    assert_eq!(rec.ip_health.ips_with(PeerIpHealth::Demoted), vec![fe80]);
    assert_eq!(rec.consecutive_errors, 1);

    // 2) Follow-up mDNS packet adds DHCP IPv4 alongside the timed-out fe80:: ->
    //    wakes immediately (next_try == now) AND orders IPv4 strictly ahead of demoted fe80::.
    let t1 = t0 + Duration::from_millis(1250);
    rec.on_refresh(
        CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51422,
            addrs: vec![fe80, v4],
        },
        t1,
    );
    assert_eq!(rec.next_try, t1);
    assert_eq!(rec.consecutive_errors, 0);
    let cands = rec.candidates(2);
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0], SocketAddr::new(v4, 51422));
    assert_eq!(
        cands[1],
        SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0x04ee, 0x2e10, 0xf22c, 0xc03e),
            51422,
            0,
            2
        ))
    );

    // 3) IPv4 succeeds (200 OK) while stale_lan was unreachable -> IPv4 pinned first,
    //    fe80:: remains demoted, and INVITE_OK_COOLDOWN suppresses immediate re-invites.
    let t2 = t1 + Duration::from_millis(15);
    let out2 = rec.record_attempt_outcome(
        51422,
        &AttemptOutcome {
            succeeded_ip: Some(v4),
            connected_any: true,
            got_200: true,
            unreachable_ips: vec![stale_lan],
            ..AttemptOutcome::default()
        },
        t2,
    );
    assert!(!out2.remove_key && !out2.stale_port_evicted);
    assert_eq!(rec.ip_health.preferred_ip(), Some(v4));
    assert_eq!(rec.next_try, t2 + INVITE_OK_COOLDOWN);

    // 4) Follow-up mDNS refresh within INVITE_OK_COOLDOWN re-announcing [fe80, v4, stale_lan]
    //    MUST NOT reset next_try, MUST NOT promote fe80::, and MUST drop stale_lan.
    let t3 = t2 + Duration::from_millis(50);
    rec.on_refresh(
        CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51422,
            addrs: vec![fe80, v4, stale_lan],
        },
        t3,
    );
    assert_eq!(rec.next_try, t2 + INVITE_OK_COOLDOWN);
    let cands_after = rec.candidates(2);
    assert_eq!(cands_after.len(), 2);
    assert_eq!(cands_after[0], SocketAddr::new(v4, 51422));
    assert!(cands_after[1].is_ipv6());

    // 5) Fresh SRV port resets demotion/cooldown/preferred history cleanly, restoring IPv4-first.
    let t4 = t3 + Duration::from_millis(10);
    rec.on_refresh(
        CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51999,
            addrs: vec![fe80, v4],
        },
        t4,
    );
    assert_eq!(rec.next_try, t4);
    assert!(rec.ip_health.is_empty());
    assert!(rec.ip_health.preferred_ip().is_none());
    let reset_cands = rec.candidates(2);
    assert_eq!(reset_cands.len(), 2);
    assert!(reset_cands[0].is_ipv4());
    assert!(reset_cands[1].is_ipv6());
}

#[test]
fn peer_ip_health_enforces_mutual_exclusivity_exclusion_precedence_and_fifo_cap() {
    let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 10));
    let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 11));
    let ip_c = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 12));

    let mut health = PeerIpHealthMap::default();
    assert_eq!(health.get(ip_a), None);

    // At most one IP may be Preferred; promoting ip_b returns ip_a to Fresh.
    health.mark_preferred(ip_a);
    assert_eq!(health.preferred_ip(), Some(ip_a));
    health.mark_preferred(ip_b);
    assert_eq!(health.preferred_ip(), Some(ip_b));
    assert_eq!(health.get(ip_a), None);

    // Demoting the preferred IP transitions it cleanly out of Preferred.
    health.mark_demoted(ip_b);
    assert_eq!(health.preferred_ip(), None);
    assert_eq!(health.get(ip_b), Some(PeerIpHealth::Demoted));

    // Excluded states (Refused / Unreachable) cannot be downgraded back to Demoted.
    health.mark_refused(ip_b);
    assert_eq!(health.get(ip_b), Some(PeerIpHealth::Refused));
    assert!(health.is_excluded(ip_b));
    health.mark_demoted(ip_b);
    assert_eq!(health.get(ip_b), Some(PeerIpHealth::Refused));

    health.mark_unreachable(ip_c);
    assert_eq!(health.get(ip_c), Some(PeerIpHealth::Unreachable));
    health.mark_demoted(ip_c);
    assert_eq!(health.get(ip_c), Some(PeerIpHealth::Unreachable));

    // Explicit promotion clears any prior exclusion.
    health.mark_preferred(ip_b);
    assert_eq!(health.get(ip_b), Some(PeerIpHealth::Preferred));
    assert!(!health.is_excluded(ip_b));

    // Per-category FIFO cap (16) evicts only oldest entries in the overflowing category.
    for i in 0..=(MAX_TRACKED_FAILED_IPS as u8) {
        health.mark_demoted(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1)));
    }
    let demoted = health.ips_with(PeerIpHealth::Demoted);
    assert_eq!(demoted.len(), MAX_TRACKED_FAILED_IPS);
    assert!(!demoted.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(demoted.contains(&IpAddr::V4(Ipv4Addr::new(
        10,
        0,
        0,
        MAX_TRACKED_FAILED_IPS as u8 + 1
    ))));
    // Preferred and Unreachable entries in other categories survive untouched.
    assert_eq!(health.preferred_ip(), Some(ip_b));
    assert_eq!(health.get(ip_c), Some(PeerIpHealth::Unreachable));
}

#[test]
fn ordered_peer_addrs_respects_preferred_demoted_family_and_unreachable_precedence() {
    let ip_pref_ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9));
    let ip_fresh_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 11));
    let ip_fresh_ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
    let ip_fresh_lo = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let ip_demoted_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 10));
    let ip_demoted_ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let ip_unreach = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 12));
    let peer = CarPlayCtrlPeer {
        instance: "Phone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50000,
        addrs: vec![
            ip_demoted_ll,
            ip_demoted_v4,
            ip_unreach,
            ip_fresh_lo,
            ip_fresh_ll,
            ip_fresh_v4,
            ip_pref_ll,
        ],
    };
    let ordered = ordered_peer_addrs(
        &peer,
        4,
        Some(ip_pref_ll),
        &[ip_demoted_ll, ip_demoted_v4],
        &[ip_unreach],
    );
    let ips: Vec<IpAddr> = ordered.iter().map(SocketAddr::ip).collect();
    assert_eq!(
        ips,
        vec![
            ip_pref_ll,
            ip_fresh_v4,
            ip_fresh_ll,
            ip_fresh_lo,
            ip_demoted_v4,
            ip_demoted_ll,
        ]
    );
}

#[test]
fn parallel_happy_eyeballs_pairs_v4_and_v6_and_connects_with_zero_penalty() {
    let v4_1: SocketAddr = "192.168.100.103:50000".parse().unwrap();
    let v4_2: SocketAddr = "192.168.100.104:50000".parse().unwrap();
    let ll1: SocketAddr = "[fe80::1]:50000".parse().unwrap();
    let ll2: SocketAddr = "[fe80::2]:50000".parse().unwrap();
    // Top IPv4 MUST be paired immediately with top fe80:: at t=0 (not v4_1 + v4_2).
    assert_eq!(
        plan_parallel_race_batches(&[v4_1, v4_2, ll1]),
        vec![vec![v4_1, ll1], vec![v4_2]]
    );
    // And when sticky preferred is fe80::, top fe80:: pairs immediately with top IPv4.
    assert_eq!(
        plan_parallel_race_batches(&[ll1, ll2, v4_1]),
        vec![vec![ll1, v4_1], vec![ll2]]
    );

    // Live loopback race: bind one closed port (refused) + one live HTTP 200 OK listener on IPv4;
    // race them simultaneously in `connect_parallel_race` and verify < 150 ms win.
    let dead_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = live_listener.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });

    let t0 = Instant::now();
    match connect_parallel_race(&[dead_addr, live_addr], CTRL_CONNECT_TIMEOUT, &|| false) {
        RaceConnectOutcome::Connected {
            addr,
            stream,
            failures: _,
        } => {
            assert_eq!(addr, live_addr);
            let status = send_invite_on_stream(
                stream,
                addr,
                live_addr.port(),
                [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            )
            .unwrap();
            assert!(status.contains("200"), "status={status}");
            assert!(
                t0.elapsed() < Duration::from_millis(150),
                "parallel race should win immediately without sequential timeout, took {:?}",
                t0.elapsed()
            );
        }
        RaceConnectOutcome::AllFailed { failures } => {
            panic!(
                "expected live_addr to win parallel race, failures: {}",
                failures.len()
            )
        }
        RaceConnectOutcome::Aborted { .. } => panic!("unexpected abort"),
    }
    let _ = srv.join();
}

#[test]
fn happy_eyeballs_fast_primary_completes_without_dialing_fallback() {
    assert_eq!(CTRL_HAPPY_EYEBALLS_DELAY, Duration::from_millis(75));

    let fast_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fast_addr = fast_listener.local_addr().unwrap();
    let unused_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = unused_listener.local_addr().unwrap();
    unused_listener.set_nonblocking(true).unwrap();

    let fast_srv = thread::spawn(move || {
        let _ = fast_listener.accept();
    });
    let mut dialed = Vec::new();
    match connect_parallel_race_with(
        &[fast_addr, unused_addr],
        CTRL_CONNECT_TIMEOUT,
        CTRL_HAPPY_EYEBALLS_DELAY,
        |addr| {
            dialed.push(addr);
            start_nonblocking_tcp_connect(addr)
        },
        &|| false,
    ) {
        RaceConnectOutcome::Connected { addr, failures, .. } => {
            assert_eq!(addr, fast_addr);
            assert!(failures.is_empty());
        }
        other => panic!("expected fast batch[0] to win, got {}", outcome_tag(&other)),
    }
    let _ = fast_srv.join();
    assert_eq!(dialed, vec![fast_addr], "batch[1] must never be dialed");
    assert!(
        matches!(
            unused_listener.accept(),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "unused batch[1] listener must receive zero connections"
    );
}

#[test]
fn happy_eyeballs_immediate_primary_error_bypasses_stagger() {
    let dead_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let _ = live_listener.accept();
    });
    let t0 = Instant::now();
    match connect_parallel_race_with(
        &[dead_addr, live_addr],
        CTRL_CONNECT_TIMEOUT,
        Duration::from_millis(400),
        start_nonblocking_tcp_connect,
        &|| false,
    ) {
        RaceConnectOutcome::Connected { addr, failures, .. } => {
            assert_eq!(addr, live_addr);
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].0, dead_addr);
            assert!(failures[0].1.refused);
            assert!(
                t0.elapsed() < Duration::from_millis(150),
                "early batch[0] error must bypass 400 ms stagger, took {:?}",
                t0.elapsed()
            );
        }
        other => panic!(
            "expected immediate failover to batch[1], got {}",
            outcome_tag(&other)
        ),
    }
    let _ = srv.join();
}

#[test]
fn happy_eyeballs_stalled_primary_dials_fallback_after_stagger_and_lets_fallback_win() {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    // A listening TCP fd never becomes POLLOUT-ready on Linux/macOS, deterministically modeling
    // a silent SYN drop without external network routes.
    let stall_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stalled_addr = stall_listener.local_addr().unwrap();
    let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = live_listener.accept() {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let stagger = Duration::from_millis(80);
    let mut dial_times: Vec<(SocketAddr, Instant)> = Vec::new();
    let t0 = Instant::now();
    match connect_parallel_race_with(
        &[stalled_addr, live_addr],
        Duration::from_secs(1),
        stagger,
        |addr| {
            dial_times.push((addr, Instant::now()));
            if addr == stalled_addr {
                // SAFETY: `stall_listener` stays alive for the duration of this call; `dup`
                // returns a fresh owned fd wrapped immediately in `OwnedFd`.
                let dup_fd = unsafe { libc::dup(stall_listener.as_raw_fd()) };
                assert!(dup_fd >= 0, "dup(stall_listener) failed");
                // SAFETY: `dup_fd >= 0` is uniquely owned here.
                Ok((unsafe { OwnedFd::from_raw_fd(dup_fd) }, false))
            } else {
                start_nonblocking_tcp_connect(addr)
            }
        },
        &|| false,
    ) {
        RaceConnectOutcome::Connected {
            addr,
            stream,
            failures,
        } => {
            assert_eq!(addr, live_addr);
            assert!(failures.is_empty());
            let status = send_invite_on_stream(
                stream,
                addr,
                live_addr.port(),
                [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            )
            .unwrap();
            assert!(status.contains("200"), "status={status}");
        }
        other => panic!(
            "expected batch[1] to win after stagger, got {}",
            outcome_tag(&other)
        ),
    }
    let _ = srv.join();
    assert_eq!(dial_times.len(), 2);
    assert_eq!(dial_times[0].0, stalled_addr);
    assert_eq!(dial_times[1].0, live_addr);
    let head_start = dial_times[1].1.saturating_duration_since(dial_times[0].1);
    assert!(
        head_start >= Duration::from_millis(70),
        "batch[1] dialed too early before 80 ms stagger: {head_start:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(450),
        "batch[1] should win promptly after 80 ms stagger, took {:?}",
        t0.elapsed()
    );
}

fn outcome_tag(outcome: &RaceConnectOutcome) -> &'static str {
    match outcome {
        RaceConnectOutcome::Connected { .. } => "Connected",
        RaceConnectOutcome::AllFailed { .. } => "AllFailed",
        RaceConnectOutcome::Aborted { .. } => "Aborted",
    }
}

#[test]
fn send_invite_on_stream_fails_loud_on_empty_eof_instead_of_returning_ok_empty() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            // Close immediately with zero response bytes.
        }
    });
    let stream = std::net::TcpStream::connect(addr).unwrap();
    let err = send_invite_on_stream(
        stream,
        addr,
        addr.port(),
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
    )
    .expect_err("zero-byte EOF must fail loud, not Ok(\"(empty)\")");
    assert!(
        err.message.contains("empty invite response") || err.message.contains("read invite"),
        "unexpected error message: {}",
        err.message
    );
    let _ = srv.join();

    // Valid UTF-8 HTTP status line followed by non-UTF-8 binary body bytes still succeeds.
    let bin_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bin_addr = bin_listener.local_addr().unwrap();
    let bin_srv = thread::spawn(move || {
        if let Ok((mut s, _)) = bin_listener.accept() {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xFF\xFE");
        }
    });
    let bin_stream = std::net::TcpStream::connect(bin_addr).unwrap();
    let status = send_invite_on_stream(
        bin_stream,
        bin_addr,
        bin_addr.port(),
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
    )
    .expect("non-UTF-8 body after valid UTF-8 status line must still succeed");
    assert_eq!(status, "HTTP/1.1 200 OK");
    let _ = bin_srv.join();

    // Invalid UTF-8 or blank first status line fails loud.
    for (bad_bytes, expected_sub) in [
        (&b"\xFF\xFE\r\n\r\n"[..], "non-utf8 invite response"),
        (&b"\r\n\r\n"[..], "blank invite response"),
    ] {
        let bad_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let payload = bad_bytes.to_vec();
        let bad_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = bad_listener.accept() {
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&payload);
            }
        });
        let bad_stream = std::net::TcpStream::connect(bad_addr).unwrap();
        let err = send_invite_on_stream(
            bad_stream,
            bad_addr,
            bad_addr.port(),
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        )
        .expect_err("malformed status line must fail loud");
        assert!(
            err.message.contains(expected_sub),
            "expected {expected_sub:?}, got {}",
            err.message
        );
        let _ = bad_srv.join();
    }
}
