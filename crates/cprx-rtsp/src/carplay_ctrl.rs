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
/// then other IPv6, then IPv4.
pub fn prioritized_peer_addrs(peer: &CarPlayCtrlPeer, if_index: u32) -> Vec<SocketAddr> {
    let mut link_local = Vec::new();
    let mut other_v6 = Vec::new();
    let mut v4_list = Vec::new();

    for &ip in &peer.addrs {
        match ip {
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                    link_local.push(SocketAddr::V6(SocketAddrV6::new(
                        v6, peer.port, 0, if_index,
                    )));
                } else {
                    other_v6.push(SocketAddr::V6(SocketAddrV6::new(v6, peer.port, 0, 0)));
                }
            }
            IpAddr::V4(v4) => {
                v4_list.push(SocketAddr::new(IpAddr::V4(v4), peer.port));
            }
        }
    }

    link_local.extend(other_v6);
    link_local.extend(v4_list);
    link_local
}

/// Performs one synchronous `GET /ctrl-int/1/connect` HTTP invite to `addr` (1 s connect,
/// 1.5 s read timeout, returning immediately once `\r\n\r\n` arrives without waiting for EOF).
/// Returns the first HTTP status line on success.
pub fn send_connect_invite(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1000))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let req = build_connect_invite_http(port, receiver_mac);
    stream
        .write_all(&req)
        .map_err(|e| format!("write invite {addr}: {e}"))?;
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

struct PeerRecord {
    peer: CarPlayCtrlPeer,
    last_seen: Instant,
    next_try: Instant,
}

/// Thread-safe handle feeding discovered `_carplay-ctrl._tcp` peers into the background inviter.
#[derive(Clone)]
pub struct CarPlayCtrlInviter {
    peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)>,
    iface_state: Arc<Mutex<([u8; 6], u32)>>,
}

impl CarPlayCtrlInviter {
    pub fn spawn<FLog>(
        receiver_mac: [u8; 6],
        if_index: u32,
        session_ctl: ActiveSessionControl,
        stop: Arc<AtomicBool>,
        on_log: FLog,
    ) -> Self
    where
        FLog: Fn(&str) + Send + 'static,
    {
        let peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)> =
            Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
        let iface_state = Arc::new(Mutex::new((receiver_mac, if_index)));
        let peers_t = Arc::clone(&peers);
        let iface_t = Arc::clone(&iface_state);

        let _ = thread::Builder::new()
            .name("cprx-cp-ctrl".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if session_ctl.is_active() {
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
                        if session_ctl.is_active() {
                            continue;
                        }
                        let (cur_mac, cur_if_index) = iface_t
                            .lock()
                            .map(|g| *g)
                            .unwrap_or((receiver_mac, if_index));
                        let candidates = prioritized_peer_addrs(&peer, cur_if_index);
                        let mut got_200 = false;
                        for addr in candidates {
                            if stop.load(Ordering::Relaxed) || session_ctl.is_active() {
                                break;
                            }
                            match send_connect_invite(addr, peer.port, cur_mac) {
                                Ok(status) => {
                                    if status.contains("200") {
                                        got_200 = true;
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
                                    on_log(&format!(
                                        "CARPLAY_CTRL_INVITE_ERR: peer={} addr={} err={}",
                                        peer.instance, addr, err
                                    ));
                                }
                            }
                        }
                        // Retry fast (200 ms) if invite errored or returned non-200
                        if !got_200 {
                            let (lock, _) = &*peers_t;
                            if let Ok(mut map) = lock.lock()
                                && let Some(rec) = map.get_mut(&key)
                            {
                                rec.next_try = Instant::now() + Duration::from_millis(200);
                            }
                        }
                    }
                }
            });

        Self { peers, iface_state }
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        if let Ok(mut g) = self.iface_state.lock() {
            *g = (receiver_mac, if_index);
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
                    }
                }
                None => {
                    map.insert(
                        peer.instance.clone(),
                        PeerRecord {
                            peer,
                            last_seen: now,
                            next_try: now,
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
}
