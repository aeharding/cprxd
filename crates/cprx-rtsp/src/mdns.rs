// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RFC 6762 / RFC 6763 mDNS responder (`_airplay._tcp.local.`) and
//! `_carplay-ctrl._tcp.local.` browser (`docs/WIRE_SPEC.md` §6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use crate::netinfo::{IfaceNetInfo, query_iface};
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

pub const MDNS_PORT: u16 = 5353;
pub const MDNS_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;
pub const CLASS_IN_FLUSH: u16 = 0x8001;

pub const AIRPLAY_SERVICE: &str = "_airplay._tcp.local";
pub const CARPLAY_CTRL_SERVICE: &str = "_carplay-ctrl._tcp.local";
pub const DNSSD_SERVICES_ENUM: &str = "_services._dns-sd._udp.local";

#[derive(Debug, Clone)]
pub struct MdnsServiceConfig {
    pub iface: String,
    pub instance_name: String,
    pub host_label: String,
    pub port: u16,
    pub device_id_mac: String,
    pub features: u64,
    pub flags: u32,
    pub model: String,
    pub srcvers: String,
    pub protovers: String,
    pub pi_uuid: String,
    pub pk_hex: String,
}

impl MdnsServiceConfig {
    pub fn features_txt_value(&self) -> String {
        let low = (self.features & 0xFFFF_FFFF) as u32;
        let high = (self.features >> 32) as u32;
        format!("0x{low:X},0x{high:X}")
    }

    pub fn txt_entries(&self) -> Vec<String> {
        // Exact Wireless CarPlay `_airplay._tcp` TXT set (no AppleTV `vv`/`pw` keys)
        vec![
            format!("deviceid={}", self.device_id_mac),
            format!("features={}", self.features_txt_value()),
            format!("flags=0x{:02x}", self.flags),
            format!("model={}", self.model),
            format!("pi={}", self.pi_uuid),
            format!("pk={}", self.pk_hex),
            format!("protovers={}", self.protovers),
            format!("srcvers={}", self.srcvers),
        ]
    }

    pub fn instance_fqdn(&self) -> String {
        format!("{}.{AIRPLAY_SERVICE}", self.instance_name)
    }

    pub fn host_fqdn(&self) -> String {
        format!("{}.local", self.host_label)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarPlayCtrlPeer {
    pub instance: String,
    pub bt_id: Option<String>,
    pub port: u16,
    pub addrs: Vec<IpAddr>,
}

// ── DNS Wire Encoder / Decoder ────────────────────────────────────────────────

fn push_dns_name(out: &mut Vec<u8>, fqdn: &str) {
    for label in fqdn.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
}

fn push_rr(out: &mut Vec<u8>, name: &str, rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) {
    push_dns_name(out, name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&rclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

/// Builds a complete RFC 6762 mDNS response packet advertising `_airplay._tcp.local.`.
/// Pass `goodbye = true` for `TTL = 0` teardown announcement.
pub fn build_airplay_response(
    cfg: &MdnsServiceConfig,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    goodbye: bool,
) -> Vec<u8> {
    let ttl_long = if goodbye { 0 } else { 4500 };
    let ttl_short = if goodbye { 0 } else { 120 };

    let mut answers = Vec::with_capacity(512);
    let mut ancount: u16 = 0;

    let inst_fqdn = cfg.instance_fqdn();
    let host_fqdn = cfg.host_fqdn();

    // 1. PTR _services._dns-sd._udp.local -> _airplay._tcp.local
    if !goodbye {
        let mut rdata = Vec::new();
        push_dns_name(&mut rdata, AIRPLAY_SERVICE);
        push_rr(&mut answers, DNSSD_SERVICES_ENUM, TYPE_PTR, CLASS_IN, ttl_long, &rdata);
        ancount += 1;
    }

    // 2. PTR _airplay._tcp.local -> <instance>._airplay._tcp.local
    {
        let mut rdata = Vec::new();
        push_dns_name(&mut rdata, &inst_fqdn);
        push_rr(&mut answers, AIRPLAY_SERVICE, TYPE_PTR, CLASS_IN, ttl_long, &rdata);
        ancount += 1;
    }

    // 3. SRV <instance>._airplay._tcp.local -> <host>.local : port
    {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&cfg.port.to_be_bytes());
        push_dns_name(&mut rdata, &host_fqdn);
        push_rr(&mut answers, &inst_fqdn, TYPE_SRV, CLASS_IN_FLUSH, ttl_short, &rdata);
        ancount += 1;
    }

    // 4. TXT <instance>._airplay._tcp.local
    {
        let mut rdata = Vec::new();
        for entry in cfg.txt_entries() {
            let b = entry.as_bytes();
            let len = b.len().min(255);
            rdata.push(len as u8);
            rdata.extend_from_slice(&b[..len]);
        }
        push_rr(&mut answers, &inst_fqdn, TYPE_TXT, CLASS_IN_FLUSH, ttl_long, &rdata);
        ancount += 1;
    }

    // 5. A <host>.local
    if let Some(v4) = ipv4 {
        push_rr(&mut answers, &host_fqdn, TYPE_A, CLASS_IN_FLUSH, ttl_short, &v4.octets());
        ancount += 1;
    }

    // 6. AAAA <host>.local
    if let Some(v6) = ipv6 {
        push_rr(&mut answers, &host_fqdn, TYPE_AAAA, CLASS_IN_FLUSH, ttl_short, &v6.octets());
        ancount += 1;
    }

    let mut pkt = Vec::with_capacity(12 + answers.len());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID = 0 for mDNS
    pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    pkt.extend_from_slice(&answers);
    pkt
}

/// Builds an mDNS PTR query browsing for `_carplay-ctrl._tcp.local.`.
pub fn build_carplay_ctrl_query() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&0x0000u16.to_be_bytes()); // Standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    push_dns_name(&mut pkt, CARPLAY_CTRL_SERVICE);
    pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
    pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
    pkt
}

fn read_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_off = off;
    let mut hops = 0usize;

    loop {
        if off >= pkt.len() || hops > 16 {
            return None;
        }
        let len = pkt[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, pkt[off + 1]]));
            if !jumped {
                end_off = off + 2;
                jumped = true;
            }
            off = ptr;
            hops += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = usize::from(len);
        if off + 1 + l > pkt.len() {
            return None;
        }
        let s = std::str::from_utf8(&pkt[off + 1..off + 1 + l]).ok()?;
        labels.push(s.to_string());
        off += 1 + l;
    }

    Some((labels.join("."), end_off))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedQuestion {
    pub name: String,
    pub qtype: u16,
    pub unicast_response: bool,
}

/// Inspects an incoming mDNS query packet and returns whether it asks for our AirPlay service
/// or host, and whether the querier requested a unicast (`QU`) reply.
pub fn parse_relevant_query(pkt: &[u8], cfg: &MdnsServiceConfig) -> Option<bool> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Response, not query
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let mut off = 12usize;
    let inst = cfg.instance_fqdn();
    let host = cfg.host_fqdn();

    let mut matched = false;
    let mut want_unicast = false;
    for _ in 0..qdcount {
        let (name, next) = read_dns_name(pkt, off)?;
        if next + 4 > pkt.len() {
            return None;
        }
        let _qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        off = next + 4;

        if name.eq_ignore_ascii_case(AIRPLAY_SERVICE)
            || name.eq_ignore_ascii_case(&inst)
            || name.eq_ignore_ascii_case(&host)
            || name.eq_ignore_ascii_case(DNSSD_SERVICES_ENUM)
        {
            matched = true;
            if (qclass & 0x8000) != 0 {
                want_unicast = true;
            }
        }
    }
    if matched { Some(want_unicast) } else { None }
}

/// Parses an incoming mDNS response for `_carplay-ctrl._tcp.local.` announcements.
pub fn parse_carplay_ctrl_response(pkt: &[u8]) -> Option<CarPlayCtrlPeer> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]);
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]);

    let mut off = 12usize;
    for _ in 0..qd {
        let (_, next) = read_dns_name(pkt, off)?;
        if next + 4 > pkt.len() {
            return None;
        }
        off = next + 4;
    }

    let mut instance: Option<String> = None;
    let mut target_host: Option<String> = None;
    let mut port: u16 = 0;
    let mut bt_id: Option<String> = None;
    let mut addrs: Vec<(String, IpAddr)> = Vec::new();

    let total_rrs = usize::from(an) + usize::from(ns) + usize::from(ar);
    for _ in 0..total_rrs {
        let (name, next) = read_dns_name(pkt, off)?;
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        match rtype {
            TYPE_PTR if name.eq_ignore_ascii_case(CARPLAY_CTRL_SERVICE) => {
                if let Some((ptr_target, _)) = read_dns_name(pkt, rdata_start) {
                    instance = Some(ptr_target);
                }
            }
            TYPE_SRV if rdlen >= 6 => {
                if name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) {
                    instance.get_or_insert_with(|| name.clone());
                    port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                    if let Some((tgt, _)) = read_dns_name(pkt, rdata_start + 6) {
                        target_host = Some(tgt);
                    }
                }
            }
            TYPE_TXT if name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) => {
                let mut pos = rdata_start;
                while pos < rdata_end {
                    let l = usize::from(pkt[pos]);
                    pos += 1;
                    if pos + l > rdata_end {
                        break;
                    }
                    if let Ok(entry) = std::str::from_utf8(&pkt[pos..pos + l])
                        && let Some(val) = entry.strip_prefix("id=")
                    {
                        bt_id = Some(val.to_string());
                    }
                    pos += l;
                }
            }
            TYPE_A if rdlen == 4 => {
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                addrs.push((name, IpAddr::V4(ip)));
            }
            TYPE_AAAA if rdlen == 16 => {
                let octets: [u8; 16] = pkt[rdata_start..rdata_end].try_into().ok()?;
                addrs.push((name, IpAddr::V6(Ipv6Addr::from(octets))));
            }
            _ => {}
        }
        off = rdata_end;
    }

    let inst = instance?;
    if port == 0 {
        return None;
    }
    let matched_addrs: Vec<IpAddr> = addrs
        .into_iter()
        .filter(|(h, _)| {
            target_host
                .as_deref()
                .map(|t| t.eq_ignore_ascii_case(h))
                .unwrap_or(true)
        })
        .map(|(_, ip)| ip)
        .collect();
    if matched_addrs.is_empty() {
        return None;
    }
    Some(CarPlayCtrlPeer {
        instance: inst,
        bt_id,
        port,
        addrs: matched_addrs,
    })
}

// ── Live Multicast UDP Responder Thread ───────────────────────────────────────

#[cfg(target_os = "linux")]
fn bind_mdns_v4(if_index: u32, ipv4: Ipv4Addr) -> io::Result<UdpSocket> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: MDNS_PORT.to_be(),
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(MDNS_MCAST_V4).to_be(),
        },
        imr_address: libc::in_addr {
            s_addr: u32::from(ipv4).to_be(),
        },
        imr_ifindex: if_index as libc::c_int,
    };
    let ttl: libc::c_int = 255;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_TTL,
            &ttl as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

#[cfg(target_os = "linux")]
fn bind_mdns_v6(if_index: u32) -> io::Result<UdpSocket> {
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = MDNS_PORT.to_be();
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ipv6_mreq {
        ipv6mr_multiaddr: libc::in6_addr {
            s6_addr: MDNS_MCAST_V6.octets(),
        },
        ipv6mr_interface: if_index,
    };
    let hops: libc::c_int = 255;
    let idx: libc::c_uint = if_index;
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            &idx as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

#[cfg(target_os = "linux")]
pub fn spawn_mdns_responder<FAnn, FPeer, FIdle>(
    mut cfg: MdnsServiceConfig,
    stop: Arc<AtomicBool>,
    is_idle: FIdle,
    on_announced: FAnn,
    on_ctrl_peer: FPeer,
) where
    FAnn: Fn(&IfaceNetInfo) + Send + 'static,
    FPeer: Fn(CarPlayCtrlPeer) + Send + 'static,
    FIdle: Fn() -> bool + Send + 'static,
{
    thread::Builder::new()
        .name("cprx-mdns".into())
        .spawn(move || {
            // Wait for wlan0 to have a non-tentative fe80:: OR IPv4 address (zero DHCP stall!).
            let info = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let q = query_iface(&cfg.iface);
                if q.if_index > 0 && (q.ipv6_link_local.is_some() || q.ipv4.is_some()) {
                    break q;
                }
                thread::sleep(Duration::from_millis(50));
            };

            if cfg.device_id_mac.is_empty() {
                cfg.device_id_mac = info.mac_upper_colon();
            }

            let sock_v6 = bind_mdns_v6(info.if_index).ok();
            let mut sock_v4 = info.ipv4.and_then(|v4| bind_mdns_v4(info.if_index, v4).ok());
            let mut cur_ipv4 = info.ipv4;
            let mut cur_ipv6 = info.ipv6_link_local;

            let mcast_v4 = SocketAddr::V4(SocketAddrV4::new(MDNS_MCAST_V4, MDNS_PORT));
            let mcast_v6 = SocketAddr::V6(SocketAddrV6::new(
                MDNS_MCAST_V6,
                MDNS_PORT,
                0,
                info.if_index,
            ));

            let send_announce = |v4_sock: &Option<UdpSocket>,
                                 v6_sock: &Option<UdpSocket>,
                                 v4: Option<Ipv4Addr>,
                                 v6: Option<Ipv6Addr>,
                                 goodbye: bool| {
                let pkt = build_airplay_response(&cfg, v4, v6, goodbye);
                if let Some(s) = v6_sock {
                    let _ = s.send_to(&pkt, mcast_v6);
                }
                if let Some(s) = v4_sock {
                    let _ = s.send_to(&pkt, mcast_v4);
                }
            };

            // Immediate announcement bursts (0 ms, 250 ms, 1000 ms)
            send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, false);
            on_announced(&info);

            let query_pkt = build_carplay_ctrl_query();
            if let Some(ref s) = sock_v6 {
                let _ = s.send_to(&query_pkt, mcast_v6);
            }
            if let Some(ref s) = sock_v4 {
                let _ = s.send_to(&query_pkt, mcast_v4);
            }

            let start = Instant::now();
            let mut burst_stage = 1u8;
            let mut last_reannounce = Instant::now();
            let mut last_addr_refresh = Instant::now();
            let mut last_ctrl_query = Instant::now();
            let mut buf = [0u8; 2048];

            while !stop.load(Ordering::Relaxed) {
                // Poll sockets cleanly (zero busy-spin)
                let mut pfds = [
                    libc::pollfd {
                        fd: sock_v6.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: sock_v4.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };

                // Drain IPv6 socket
                if let Some(ref s) = sock_v6 {
                    while let Ok((n, peer)) = s.recv_from(&mut buf) {
                        let pkt = &buf[..n];
                        if let Some(want_uc) = parse_relevant_query(pkt, &cfg) {
                            let resp = build_airplay_response(&cfg, cur_ipv4, cur_ipv6, false);
                            let dst = if want_uc { peer } else { mcast_v6 };
                            let _ = s.send_to(&resp, dst);
                        } else if let Some(ctrl) = parse_carplay_ctrl_response(pkt) {
                            on_ctrl_peer(ctrl);
                        }
                    }
                }
                // Drain IPv4 socket
                if let Some(ref s) = sock_v4 {
                    while let Ok((n, peer)) = s.recv_from(&mut buf) {
                        let pkt = &buf[..n];
                        if let Some(want_uc) = parse_relevant_query(pkt, &cfg) {
                            let resp = build_airplay_response(&cfg, cur_ipv4, cur_ipv6, false);
                            let dst = if want_uc { peer } else { mcast_v4 };
                            let _ = s.send_to(&resp, dst);
                        } else if let Some(ctrl) = parse_carplay_ctrl_response(pkt) {
                            on_ctrl_peer(ctrl);
                        }
                    }
                }

                // Refresh wlan0 IPv4/IPv6 in case IPv4 came up after fe80::
                if last_addr_refresh.elapsed() >= Duration::from_millis(500) {
                    last_addr_refresh = Instant::now();
                    let fresh = query_iface(&cfg.iface);
                    if fresh.ipv4 != cur_ipv4 || fresh.ipv6_link_local != cur_ipv6 {
                        cur_ipv4 = fresh.ipv4;
                        cur_ipv6 = fresh.ipv6_link_local;
                        if sock_v4.is_none()
                            && let Some(v4) = cur_ipv4
                        {
                            sock_v4 = bind_mdns_v4(info.if_index, v4).ok();
                        }
                        send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, false);
                    }
                }

                // Periodically browse for `_carplay-ctrl._tcp.local.` every 1.5 s while idle
                if last_ctrl_query.elapsed() >= Duration::from_millis(1500) {
                    last_ctrl_query = Instant::now();
                    if is_idle() {
                        if let Some(ref s) = sock_v6 {
                            let _ = s.send_to(&query_pkt, mcast_v6);
                        }
                        if let Some(ref s) = sock_v4 {
                            let _ = s.send_to(&query_pkt, mcast_v4);
                        }
                    }
                }

                // Startup bursts + periodic keep-fresh re-announcement
                let elapsed = start.elapsed();
                if burst_stage == 1 && elapsed >= Duration::from_millis(250) {
                    burst_stage = 2;
                    send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, false);
                } else if burst_stage == 2 && elapsed >= Duration::from_millis(1000) {
                    burst_stage = 3;
                    send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, false);
                } else if last_reannounce.elapsed() >= Duration::from_secs(30) {
                    last_reannounce = Instant::now();
                    send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, false);
                }
            }

            // Send TTL=0 goodbye packet on clean shutdown
            send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, true);
        })
        .expect("spawn cprx-mdns thread");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> MdnsServiceConfig {
        MdnsServiceConfig {
            iface: "wlan0".into(),
            instance_name: "Greenlight".into(),
            host_label: "Greenlight".into(),
            port: 7000,
            device_id_mac: "02:11:22:33:44:56".into(),
            features: 0x0000_C061_6817_8280,
            flags: 0x04,
            model: "Greenlight,1".into(),
            srcvers: "366.0".into(),
            protovers: "1.1".into(),
            pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
            pk_hex: "aa".repeat(32),
        }
    }

    #[test]
    fn encodes_airplay_mdns_response_and_matches_queries() {
        let cfg = sample_cfg();
        assert_eq!(cfg.features_txt_value(), "0x68178280,0xC061");

        let v4 = Some(Ipv4Addr::new(192, 168, 50, 1));
        let v6 = Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4456));
        let pkt = build_airplay_response(&cfg, v4, v6, false);
        assert!(pkt.len() > 120);
        // Header flags = 0x8400, ANCOUNT = 6 (services PTR, airplay PTR, SRV, TXT, A, AAAA)
        assert_eq!(&pkt[2..4], &[0x84, 0x00]);
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 6);

        // Build an mDNS query for _airplay._tcp.local with QU bit set
        let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        push_dns_name(&mut q, AIRPLAY_SERVICE);
        q.extend_from_slice(&TYPE_PTR.to_be_bytes());
        q.extend_from_slice(&CLASS_IN_FLUSH.to_be_bytes()); // QU=1
        assert_eq!(parse_relevant_query(&q, &cfg), Some(true));
    }

    #[test]
    fn parses_carplay_ctrl_announcement_with_ipv6_and_bt_id() {
        let mut answers = Vec::new();
        let inst = "iPhone._carplay-ctrl._tcp.local";
        let host = "iPhone.local";

        let mut ptr_rd = Vec::new();
        push_dns_name(&mut ptr_rd, inst);
        push_rr(&mut answers, CARPLAY_CTRL_SERVICE, TYPE_PTR, CLASS_IN, 120, &ptr_rd);

        let mut srv_rd = Vec::new();
        srv_rd.extend_from_slice(&[0, 0, 0, 0]);
        srv_rd.extend_from_slice(&50000u16.to_be_bytes());
        push_dns_name(&mut srv_rd, host);
        push_rr(&mut answers, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv_rd);

        let txt_entry = b"id=AA:BB:CC:DD:EE:FF";
        let mut txt_rd = vec![txt_entry.len() as u8];
        txt_rd.extend_from_slice(txt_entry);
        push_rr(&mut answers, inst, TYPE_TXT, CLASS_IN_FLUSH, 120, &txt_rd);

        let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4);
        push_rr(&mut answers, host, TYPE_AAAA, CLASS_IN_FLUSH, 120, &ip6.octets());

        let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 4, 0, 0, 0, 0];
        pkt.extend_from_slice(&answers);

        let peer = parse_carplay_ctrl_response(&pkt).expect("parse carplay-ctrl peer");
        assert_eq!(peer.bt_id.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(peer.port, 50000);
        assert_eq!(peer.addrs, vec![IpAddr::V6(ip6)]);
    }
}
