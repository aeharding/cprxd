// SPDX-License-Identifier: GPL-3.0-or-later
//! Live loopback integration tests for `CarPlayCtrlInviter`.

use super::super::{CTRL_CONNECT_TIMEOUT, CarPlayCtrlInviter, CtrlInviteEvent};
use crate::mdns::CarPlayCtrlPeer;
use crate::server::ActiveSessionControl;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn spawn_http_200_server(
    delay: Duration,
    stop: Arc<AtomicBool>,
) -> (u16, Arc<AtomicU32>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 256];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = s.read(&mut b);
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    (port, hits, handle)
}

#[test]
fn ctrl_inviter_respects_suppression_clear_peers_and_handshake_pause() {
    let stop = Arc::new(AtomicBool::new(false));
    let (port, hits, _srv) = spawn_http_200_server(Duration::ZERO, Arc::clone(&stop));

    let suppressed = Arc::new(AtomicBool::new(true));
    let sup_c = Arc::clone(&suppressed);
    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
        move || sup_c.load(Ordering::SeqCst),
        |_| {},
    );

    let peer = CarPlayCtrlPeer {
        instance: "BenchPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };

    // 1) While suppressed, cached peer MUST NOT be invited.
    inviter.on_peer(peer.clone());
    thread::sleep(Duration::from_millis(180));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2) clear_peers() + un-suppress MUST NOT invite the evicted peer.
    inviter.clear_peers();
    suppressed.store(false, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(180));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3) pause_for() suppresses duplicate invites while handshake is in flight;
    //    clear_pause() immediately allows the invite to succeed.
    inviter.pause_for(Duration::from_secs(5));
    inviter.on_peer(peer);
    thread::sleep(Duration::from_millis(180));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    inviter.clear_pause();
    for _ in 0..40 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        hits.load(Ordering::SeqCst) >= 1,
        "inviter must connect once unpaused & unsuppressed"
    );

    stop.store(true, Ordering::SeqCst);
    inviter.signal_wake();
}

#[test]
fn ctrl_inviter_recovers_immediately_when_peer_updates_port_and_replaces_dead_addrs() {
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap().port()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (live_port, hits, _srv) = spawn_http_200_server(Duration::ZERO, Arc::clone(&stop));

    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
        || false,
        |_| {},
    );

    // Stale discovery with dead port + unroutable home-LAN IPv6.
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: dead_port,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    });
    thread::sleep(Duration::from_millis(80));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Fresh post-roam discovery updates port + live address -> resets backoff and invites immediately.
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: live_port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    });
    for _ in 0..40 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        hits.load(Ordering::SeqCst) >= 1,
        "inviter must immediately invite when fresh SRV port & live addr arrive"
    );

    stop.store(true, Ordering::SeqCst);
    inviter.signal_wake();
}

#[test]
fn ctrl_inviter_fails_over_to_ipv4_and_suppresses_duplicate_invite_after_200_ok() {
    let stop = Arc::new(AtomicBool::new(false));
    // Bind strictly IPv4 loopback so `[::1]:port` fails immediately while `127.0.0.1:port`
    // answers 200 OK — proving fast failover + sticky demotion + zero duplicate invites.
    let (port, hits, _srv) = spawn_http_200_server(Duration::ZERO, Arc::clone(&stop));

    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
        || false,
        |_| {},
    );

    let t_start = Instant::now();
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "FailoverPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    });
    for _ in 0..80 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(
        t_start.elapsed() < Duration::from_millis(500),
        "IPv6 -> IPv4 failover must succeed quickly, took {:?}",
        t_start.elapsed()
    );

    // Follow-up mDNS refreshes adding/reordering addrs on the same port right after 200 OK
    // MUST NOT trigger a duplicate /ctrl-int/1/connect invite.
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "FailoverPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ],
    });
    thread::sleep(Duration::from_millis(220));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "mDNS refresh after 200 OK must not fire duplicate invite within cooldown"
    );

    stop.store(true, Ordering::SeqCst);
    inviter.signal_wake();
}

#[test]
fn ctrl_inviter_completes_slow_power_save_peer_without_premature_abort() {
    assert_eq!(CTRL_CONNECT_TIMEOUT, Duration::from_millis(1200));

    // Simulate a client waking slowly from 802.11 Power Save (~450 ms, well above the old
    // 350 ms ceiling yet comfortably inside CTRL_CONNECT_TIMEOUT = 1,200 ms).
    let stop = Arc::new(AtomicBool::new(false));
    let (port, hits, srv) = spawn_http_200_server(Duration::from_millis(450), Arc::clone(&stop));

    let events: Arc<Mutex<Vec<CtrlInviteEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
        || false,
        move |ev| {
            if let Ok(mut g) = events_cb.lock() {
                g.push(ev);
            }
        },
    );

    inviter.on_peer(CarPlayCtrlPeer {
        instance: "PowerSavePhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    });

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let done = events.lock().ok().is_some_and(|g| {
            g.iter()
                .any(|ev| matches!(ev, CtrlInviteEvent::Invited { .. }))
        });
        if done {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    stop.store(true, Ordering::SeqCst);
    inviter.signal_wake();
    let _ = srv.join();

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let captured = events.lock().unwrap();
    assert!(
        captured.iter().any(|ev| {
            matches!(ev, CtrlInviteEvent::Invited { accepted: true, status, .. } if status.contains("200 OK"))
        }),
        "expected HTTP 200 OK invite completion, got: {captured:?}"
    );
    assert!(
        !captured
            .iter()
            .any(|ev| matches!(ev, CtrlInviteEvent::Error { .. })),
        "slow power-save peer must complete cleanly with zero errors, got: {captured:?}"
    );
}

#[test]
fn stale_port_econnrefused_evicts_immediately_triggers_single_browse_and_recovers_on_new_port() {
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap().port()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let (live_port, live_hits, srv) = spawn_http_200_server(Duration::ZERO, Arc::clone(&stop));

    let events: Arc<Mutex<Vec<CtrlInviteEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let stale_refreshes = Arc::new(AtomicU32::new(0));
    let stale_refreshes_cb = Arc::clone(&stale_refreshes);

    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        ActiveSessionControl::new(),
        Arc::clone(&stop),
        || false,
        move |ev| {
            if let Ok(mut g) = events_cb.lock() {
                g.push(ev);
            }
        },
    );
    inviter.set_on_stale_port(move |_peer, port| {
        assert_eq!(port, dead_port);
        stale_refreshes_cb.fetch_add(1, Ordering::SeqCst);
    });

    // Feed stale cached port (including a filtered non-usable global IPv6 alongside the live
    // loopback IP) -> MUST attempt ONCE, evict immediately, trigger exactly 1 mDNS browse.
    let stale_peer = CarPlayCtrlPeer {
        instance: "DrivePhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: dead_port,
        addrs: vec![
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    };
    inviter.on_peer(stale_peer.clone());

    for _ in 0..60 {
        if stale_refreshes.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        stale_refreshes.load(Ordering::SeqCst),
        1,
        "ECONNREFUSED on all candidates must trigger exactly 1 mDNS refresh"
    );

    // Even if a stale mDNS cache echoes the exact same dead_port, MUST NOT retry it.
    inviter.on_peer(stale_peer);
    thread::sleep(Duration::from_millis(650));

    let err_count_before_new_port = events
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| matches!(ev, CtrlInviteEvent::Error { .. }))
        .count();
    assert_eq!(
        err_count_before_new_port, 1,
        "dead port must be probed exactly once with zero retry storm"
    );
    assert_eq!(stale_refreshes.load(Ordering::SeqCst), 1);

    // Fresh mDNS SRV arrives with new ephemeral live_port -> clears tombstone & gets 200 OK.
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "DrivePhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: live_port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    });
    for _ in 0..60 {
        if live_hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(live_hits.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::SeqCst);
    inviter.signal_wake();
    let _ = srv.join();

    let captured = events.lock().unwrap();
    assert!(
        captured.iter().any(
            |ev| matches!(ev, CtrlInviteEvent::StalePortEvicted { port, .. } if *port == dead_port)
        ),
        "expected StalePortEvicted diagnostic, got: {captured:?}"
    );
    assert!(
        captured.iter().any(|ev| {
            matches!(ev, CtrlInviteEvent::Invited { accepted: true, status, .. } if status.contains("200 OK"))
        }),
        "expected immediate 200 OK on fresh ephemeral port, got: {captured:?}"
    );
}
