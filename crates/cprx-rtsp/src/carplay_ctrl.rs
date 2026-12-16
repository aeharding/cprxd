// SPDX-License-Identifier: GPL-3.0-or-later
//! Active `_carplay-ctrl._tcp` HTTP/1.1 invite client (`GET /ctrl-int/1/connect`)
//! (`docs/WIRE_SPEC.md` §6.2).
//!
//! When an iPhone joins `wlan0` and advertises `_carplay-ctrl._tcp.local.`, sending
//! `GET /ctrl-int/1/connect` with `AirPlay-Receiver-Device-ID: <mac_u48_decimal>` causes iOS
//! to match our `_airplay._tcp` advertisement and immediately connect to RTSP port `7000`.

use crate::mdns::CarPlayCtrlPeer;
use crate::server::ActiveSessionControl;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Converts a 6-byte big-endian MAC address into its 48-bit unsigned decimal integer
/// required by Apple's `AirPlay-Receiver-Device-ID` header.
pub const fn mac_bytes_to_u48_decimal(mac: [u8; 6]) -> u64 {
    ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64)
}

/// Builds the exact HTTP/1.1 CarPlay Control invite request.
pub fn build_connect_invite_http(port: u16, receiver_mac: [u8; 6]) -> Vec<u8> {
    let dev_id = mac_bytes_to_u48_decimal(receiver_mac);
    format!(
        "GET /ctrl-int/1/connect HTTP/1.1\r\n\
         Host: carplay:{port}\r\n\
         AirPlay-Receiver-Device-ID: {dev_id}\r\n\
         User-Agent: cprxd/0.1\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Orders resolved peer IP addresses by connect speed: IPv6 `fe80::` link-local first,
/// then IPv6 loopback (tests), then IPv4. Drops non-link-local global/ULA IPv6 addresses
/// (which can leak from a phone's home-LAN cache and always fail with `ENETUNREACH`).
pub fn prioritized_peer_addrs(peer: &CarPlayCtrlPeer, if_index: u32) -> Vec<SocketAddr> {
    let mut link_local = Vec::new();
    let mut loopback_v6 = Vec::new();
    let mut v4_list = Vec::new();

    for &ip in &peer.addrs {
        match ip {
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                    link_local.push(SocketAddr::V6(SocketAddrV6::new(
                        v6, peer.port, 0, if_index,
                    )));
                } else if v6.is_loopback() {
                    loopback_v6.push(SocketAddr::V6(SocketAddrV6::new(v6, peer.port, 0, 0)));
                }
            }
            IpAddr::V4(v4) => {
                v4_list.push(SocketAddr::new(IpAddr::V4(v4), peer.port));
            }
        }
    }

    link_local.extend(loopback_v6);
    link_local.extend(v4_list);
    link_local
}

struct InviteErr {
    message: String,
    unreachable: bool,
    timed_out: bool,
}

fn send_connect_invite_classified(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_millis(1000)).map_err(|e| {
            let unreachable = matches!(
                e.kind(),
                std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
            ) || matches!(
                e.raw_os_error(),
                Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
            );
            let timed_out = e.kind() == std::io::ErrorKind::TimedOut;
            InviteErr {
                message: format!("connect {addr}: {e}"),
                unreachable,
                timed_out,
            }
        })?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let req = build_connect_invite_http(port, receiver_mac);
    stream.write_all(&req).map_err(|e| InviteErr {
        message: format!("write invite {addr}: {e}"),
        unreachable: false,
        timed_out: e.kind() == std::io::ErrorKind::TimedOut,
    })?;
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    while resp.len() < 2048 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                // Return immediately once HTTP response headers finish (never stall waiting for EOF!)
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let first_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("(empty)")
        .trim()
        .to_string();
    Ok(first_line)
}

/// Performs one synchronous `GET /ctrl-int/1/connect` HTTP invite to `addr` (1 s connect,
/// 1.5 s read timeout, returning immediately once `\r\n\r\n` arrives without waiting for EOF).
/// Returns the first HTTP status line on success.
pub fn send_connect_invite(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, String> {
    send_connect_invite_classified(addr, port, receiver_mac).map_err(|e| e.message)
}

/// Stepped retry backoff after a failed or non-200 `/ctrl-int/1/connect` invite:
/// starts at `200 ms` so initial bring-up recovers fast, then backs off to `1500 ms` to prevent
/// 2.4 GHz TCP SYN churn when a peer stops listening.
pub fn invite_error_backoff(consecutive_errors: u8) -> Duration {
    match consecutive_errors {
        0 => Duration::from_millis(200),
        1 => Duration::from_millis(400),
        2 => Duration::from_millis(800),
        _ => Duration::from_millis(1500),
    }
}

struct PeerRecord {
    peer: CarPlayCtrlPeer,
    last_seen: Instant,
    next_try: Instant,
    consecutive_errors: u8,
}

/// Thread-safe handle feeding discovered `_carplay-ctrl._tcp` peers into the background inviter.
#[derive(Clone)]
pub struct CarPlayCtrlInviter {
    peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)>,
    iface_state: Arc<Mutex<([u8; 6], u32)>>,
    pause_until: Arc<Mutex<Option<Instant>>>,
}

impl CarPlayCtrlInviter {
    pub fn spawn<FSup, FLog>(
        receiver_mac: [u8; 6],
        if_index: u32,
        session_ctl: ActiveSessionControl,
        stop: Arc<AtomicBool>,
        should_suppress: FSup,
        on_log: FLog,
    ) -> Self
    where
        FSup: Fn() -> bool + Send + 'static,
        FLog: Fn(&str) + Send + 'static,
    {
        let peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)> =
            Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
        let iface_state = Arc::new(Mutex::new((receiver_mac, if_index)));
        let pause_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let peers_t = Arc::clone(&peers);
        let iface_t = Arc::clone(&iface_state);
        let pause_t = Arc::clone(&pause_until);

        let _ = thread::Builder::new()
            .name("cprx-cp-ctrl".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let paused = pause_t
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .is_some_and(|until| Instant::now() < until);
                    if session_ctl.is_active() || should_suppress() || paused {
                        let (lock, cv) = &*peers_t;
                        if let Ok(g) = lock.lock() {
                            let _ = cv.wait_timeout(g, Duration::from_millis(100));
                        }
                        continue;
                    }

                    // Select any peer due for an invite attempt (prune peers unseen > 60 s)
                    let due_peer: Option<(String, CarPlayCtrlPeer)> = {
                        let (lock, cv) = &*peers_t;
                        let Ok(mut map) = lock.lock() else {
                            break;
                        };
                        let now = Instant::now();
                        map.retain(|_, rec| now.duration_since(rec.last_seen) < Duration::from_secs(60));
                        let found_key = map
                            .iter()
                            .find(|(_, rec)| !rec.peer.addrs.is_empty() && now >= rec.next_try)
                            .map(|(k, _)| k.clone());
                        if let Some(k) = found_key {
                            let rec = map.get_mut(&k).unwrap();
                            rec.next_try = now + Duration::from_millis(1200);
                            Some((k, rec.peer.clone()))
                        } else {
                            let _ = cv.wait_timeout(map, Duration::from_millis(50));
                            None
                        }
                    };

                    if let Some((key, peer)) = due_peer {
                        let paused_now = pause_t
                            .lock()
                            .ok()
                            .and_then(|g| *g)
                            .is_some_and(|until| Instant::now() < until);
                        if session_ctl.is_active() || should_suppress() || paused_now {
                            continue;
                        }
                        let (cur_mac, cur_if_index) = iface_t
                            .lock()
                            .map(|g| *g)
                            .unwrap_or((receiver_mac, if_index));
                        let candidates = prioritized_peer_addrs(&peer, cur_if_index);
                        let mut got_200 = false;
                        let mut succeeded_ip: Option<IpAddr> = None;
                        let mut unreachable_ips: Vec<IpAddr> = Vec::new();
                        let mut timed_out_ips: Vec<IpAddr> = Vec::new();
                        for addr in candidates {
                            if stop.load(Ordering::Relaxed)
                                || session_ctl.is_active()
                                || should_suppress()
                            {
                                break;
                            }
                            match send_connect_invite_classified(addr, peer.port, cur_mac) {
                                Ok(status) => {
                                    if status.contains("200") {
                                        got_200 = true;
                                        succeeded_ip = Some(addr.ip());
                                    }
                                    on_log(&format!(
                                        "CARPLAY_CTRL_INVITE: peer={} addr={} dev_id={} status=\"{}\"",
                                        peer.instance,
                                        addr,
                                        mac_bytes_to_u48_decimal(cur_mac),
                                        status
                                    ));
                                    break;
                                }
                                Err(err) => {
                                    if err.unreachable {
                                        unreachable_ips.push(addr.ip());
                                    } else if err.timed_out {
                                        timed_out_ips.push(addr.ip());
                                    }
                                    on_log(&format!(
                                        "CARPLAY_CTRL_INVITE_ERR: peer={} addr={} err={}",
                                        peer.instance, addr, err.message
                                    ));
                                }
                            }
                        }
                        let (lock, _) = &*peers_t;
                        if let Ok(mut map) = lock.lock() {
                            let mut remove_key = false;
                            if let Some(rec) = map.get_mut(&key) {
                                // Only prune failed candidates if this peer record wasn't already
                                // replaced by a fresher SRV port announcement mid-connect.
                                if rec.peer.port == peer.port {
                                    if !unreachable_ips.is_empty() {
                                        rec.peer.addrs.retain(|ip| !unreachable_ips.contains(ip));
                                    }
                                    if let Some(ok_ip) = succeeded_ip {
                                        if !timed_out_ips.is_empty() {
                                            rec.peer.addrs.retain(|ip| {
                                                *ip == ok_ip || !timed_out_ips.contains(ip)
                                            });
                                        }
                                        if let Some(pos) =
                                            rec.peer.addrs.iter().position(|&ip| ip == ok_ip)
                                        {
                                            let ip = rec.peer.addrs.remove(pos);
                                            rec.peer.addrs.insert(0, ip);
                                        }
                                    } else if !timed_out_ips.is_empty() && rec.peer.addrs.len() > 1
                                    {
                                        let mut kept = Vec::with_capacity(rec.peer.addrs.len());
                                        let mut demoted = Vec::new();
                                        for &ip in &rec.peer.addrs {
                                            if timed_out_ips.contains(&ip) {
                                                demoted.push(ip);
                                            } else {
                                                kept.push(ip);
                                            }
                                        }
                                        kept.extend(demoted);
                                        rec.peer.addrs = kept;
                                    }
                                }
                                if rec.peer.addrs.is_empty() {
                                    remove_key = true;
                                } else if got_200 {
                                    rec.consecutive_errors = 0;
                                } else {
                                    let delay = invite_error_backoff(rec.consecutive_errors);
                                    rec.consecutive_errors =
                                        rec.consecutive_errors.saturating_add(1);
                                    rec.next_try = Instant::now() + delay;
                                }
                            }
                            if remove_key {
                                map.remove(&key);
                            }
                        }
                    }
                }
            });

        Self {
            peers,
            iface_state,
            pause_until,
        }
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        if let Ok(mut g) = self.iface_state.lock() {
            *g = (receiver_mac, if_index);
        }
    }

    /// Clears all cached `_carplay-ctrl._tcp` peers immediately (called on explicit
    /// `DisconnectSession`, `SetPairingMode(true)`, `ForgetDevice`, and `ClearPairings`)
    /// so a disconnected phone is never re-invited from stale cache entries.
    pub fn clear_peers(&self) {
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            map.clear();
            cv.notify_one();
        }
    }

    /// Temporarily pauses outbound invites (e.g. while an RTSP handshake is already in flight
    /// prior to Pair-Verify M4 so duplicate `/ctrl-int/1/connect` requests never disrupt setup).
    pub fn pause_for(&self, dur: Duration) {
        let next = Instant::now() + dur;
        if let Ok(mut g) = self.pause_until.lock() {
            *g = Some(match *g {
                Some(prev) if prev > next => prev,
                _ => next,
            });
        }
    }

    /// Clears any temporary handshake pause and wakes the inviter immediately.
    pub fn clear_pause(&self) {
        if let Ok(mut g) = self.pause_until.lock() {
            *g = None;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(_g) = lock.lock() {
            cv.notify_one();
        }
    }

    /// Registers or refreshes a resolved `_carplay-ctrl._tcp` peer and wakes the inviter immediately.
    pub fn on_peer(&self, peer: CarPlayCtrlPeer) {
        if peer.port == 0 || peer.addrs.is_empty() {
            return;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            let now = Instant::now();
            match map.get_mut(&peer.instance) {
                Some(rec) => {
                    let changed = rec.peer.port != peer.port || rec.peer.addrs != peer.addrs;
                    rec.peer = peer;
                    rec.last_seen = now;
                    if changed {
                        rec.next_try = now;
                        rec.consecutive_errors = 0;
                    }
                }
                None => {
                    map.insert(
                        peer.instance.clone(),
                        PeerRecord {
                            peer,
                            last_seen: now,
                            next_try: now,
                            consecutive_errors: 0,
                        },
                    );
                }
            }
            cv.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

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
    fn prioritizes_fe80_link_local_before_ipv4() {
        let peer = CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 50867,
            addrs: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
                IpAddr::V6(Ipv6Addr::new(
                    0xfe80, 0, 0, 0, 0xcd7, 0x26a8, 0x647a, 0xec6f,
                )),
            ],
        };
        let ordered = prioritized_peer_addrs(&peer, 3);
        assert_eq!(ordered.len(), 2);
        match ordered[0] {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 3),
            _ => panic!("expected link-local IPv6 first"),
        }
        assert!(ordered[1].is_ipv4());
    }

    #[test]
    fn prioritized_peer_addrs_drops_global_and_ula_ipv6_keeping_link_local_and_ipv4() {
        let peer = CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51286,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::new(
                    0xfd00, 0x1234, 0x200, 0, 0x0001, 0x0002, 0x0003, 0x0004,
                )),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
                IpAddr::V6(Ipv6Addr::new(
                    0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd,
                )),
            ],
        };
        let ordered = prioritized_peer_addrs(&peer, 2);
        assert_eq!(ordered.len(), 2);
        assert_eq!(
            ordered[0],
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd),
                51286,
                0,
                2
            ))
        );
        assert_eq!(
            ordered[1],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)), 51286)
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
    fn ctrl_inviter_respects_suppression_clear_peers_and_handshake_pause() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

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

        // 1) While suppressed, cached peer MUST NOT be invited!
        inviter.on_peer(peer.clone());
        thread::sleep(Duration::from_millis(180));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2) clear_peers() + un-suppress MUST NOT invite the evicted peer!
        inviter.clear_peers();
        suppressed.store(false, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(180));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 3) pause_for() suppresses duplicate invites while handshake is in flight;
        //    clear_pause() immediately allows the invite to succeed!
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
    }

    #[test]
    fn ctrl_inviter_recovers_immediately_when_peer_updates_port_and_replaces_dead_addrs() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        // Grab an unused port for the stale announcement, then a live listener on a new port
        let dead_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_listener.local_addr().unwrap().port();
        live_listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match live_listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            || false,
            |_| {},
        );

        // Stale discovery with dead port + unroutable home-LAN IPv6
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

        // Fresh post-roam discovery updates port + live address -> resets backoff and invites immediately!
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
    }
}
