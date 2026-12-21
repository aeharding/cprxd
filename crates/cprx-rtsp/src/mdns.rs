// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RFC 6762 / RFC 6763 mDNS responder (`_airplay._tcp.local.`) and
//! `_carplay-ctrl._tcp.local.` browser (`docs/WIRE_SPEC.md` §6).

#[cfg(target_os = "linux")]
use crate::netinfo::{IfaceNetInfo, query_iface};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::thread;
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
        push_rr(
            &mut answers,
            DNSSD_SERVICES_ENUM,
            TYPE_PTR,
            CLASS_IN,
            ttl_long,
            &rdata,
        );
        ancount += 1;
    }

    // 2. PTR _airplay._tcp.local -> <instance>._airplay._tcp.local
    {
        let mut rdata = Vec::new();
        push_dns_name(&mut rdata, &inst_fqdn);
        push_rr(
            &mut answers,
            AIRPLAY_SERVICE,
            TYPE_PTR,
            CLASS_IN,
            ttl_long,
            &rdata,
        );
        ancount += 1;
    }

    // 3. SRV <instance>._airplay._tcp.local -> <host>.local : port
    {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&cfg.port.to_be_bytes());
        push_dns_name(&mut rdata, &host_fqdn);
        push_rr(
            &mut answers,
            &inst_fqdn,
            TYPE_SRV,
            CLASS_IN_FLUSH,
            ttl_short,
            &rdata,
        );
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
        push_rr(
            &mut answers,
            &inst_fqdn,
            TYPE_TXT,
            CLASS_IN_FLUSH,
            ttl_long,
            &rdata,
        );
        ancount += 1;
    }

    // 5. A <host>.local
    if let Some(v4) = ipv4 {
        push_rr(
            &mut answers,
            &host_fqdn,
            TYPE_A,
            CLASS_IN_FLUSH,
            ttl_short,
            &v4.octets(),
        );
        ancount += 1;
    }

    // 6. AAAA <host>.local
    if let Some(v6) = ipv6 {
        push_rr(
            &mut answers,
            &host_fqdn,
            TYPE_AAAA,
            CLASS_IN_FLUSH,
            ttl_short,
            &v6.octets(),
        );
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
    let mut cache = MdnsPeerCache::default();
    cache.ingest(pkt, None)
}

/// Returns `true` if `ip` is reachable on the local CarPlay Wi-Fi AP link.
///
/// Always accepts RFC 4291 link-local IPv6 (`fe80::/10`) and rejects global unicast (`2000::/3`),
/// ULA (`fc00::/7`), multicast, and unspecified IPv6 (which can leak from a phone's home-LAN
/// `mDNSResponder` cache right after roaming onto the CarPlay AP and fail with `ENETUNREACH`).
/// When `local_ipv4` `(ap_ip, netmask)` is known, only same-subnet IPv4 or RFC 3927 link-local
/// (`169.254.0.0/16`) is accepted; off-subnet RFC 1918 home-LAN addresses are dropped.
pub fn is_usable_ap_peer_ip(ip: IpAddr, local_ipv4: Option<(Ipv4Addr, Ipv4Addr)>) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                true
            } else {
                v6.is_loopback() && local_ipv4.is_none()
            }
        }
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return false;
            }
            if let Some((local, mask)) = local_ipv4 {
                let mask_u = u32::from(mask);
                v4.is_link_local() || (u32::from(v4) & mask_u) == (u32::from(local) & mask_u)
            } else {
                true
            }
        }
    }
}

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        other => other,
    }
}

struct CachedSrv {
    instance: String,
    port: u16,
    target_host: Option<String>,
    bt_id: Option<String>,
}

/// Stateful multi-packet mDNS cache resolving split PTR/SRV/TXT/A/AAAA packets, honoring RFC 6762
/// Cache-Flush (`0x8000`) and `TTL == 0` goodbyes, filtering out off-subnet / global home-LAN IPs,
/// and always prioritizing the live `recvfrom` `sender_ip` first.
#[derive(Default)]
pub struct MdnsPeerCache {
    host_addrs: Vec<(String, Vec<IpAddr>)>,
    srv_records: Vec<CachedSrv>,
    local_ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
}

impl MdnsPeerCache {
    /// Configures the local AP IPv4 `(addr, netmask)` used to reject off-subnet home-LAN A records.
    pub fn set_local_ipv4(&mut self, subnet: Option<(Ipv4Addr, Ipv4Addr)>) {
        self.local_ipv4 = subnet;
        if let Some(sub) = subnet {
            for (_, list) in &mut self.host_addrs {
                list.retain(|&ip| is_usable_ap_peer_ip(ip, Some(sub)));
            }
            self.host_addrs.retain(|(_, list)| !list.is_empty());
        }
    }

    /// Wipes all cached SRV and A/AAAA peer records (e.g. on disconnect, forget, or phone switch).
    pub fn clear(&mut self) {
        self.host_addrs.clear();
        self.srv_records.clear();
    }

    fn get_host_addrs(&self, host_lc: &str) -> Option<&[IpAddr]> {
        self.host_addrs
            .iter()
            .find(|(h, _)| h == host_lc)
            .map(|(_, addrs)| addrs.as_slice())
    }

    fn remove_host_addr(&mut self, host_lc: &str, ip: IpAddr) {
        if let Some(pos) = self.host_addrs.iter().position(|(h, _)| h == host_lc) {
            self.host_addrs[pos].1.retain(|&a| a != ip);
            if self.host_addrs[pos].1.is_empty() {
                self.host_addrs.remove(pos);
            }
        }
    }

    fn flush_host_family(&mut self, host_lc: &str, is_v6: bool) {
        if let Some((_, list)) = self.host_addrs.iter_mut().find(|(h, _)| h == host_lc) {
            list.retain(|a| a.is_ipv6() != is_v6);
        }
    }

    fn insert_host_addr(&mut self, host_lc: &str, ip: IpAddr) {
        if let Some((_, list)) = self.host_addrs.iter_mut().find(|(h, _)| h == host_lc) {
            if let Some(pos) = list.iter().position(|&a| a == ip) {
                // Refresh recency (move to back).
                let existing = list.remove(pos);
                list.push(existing);
                return;
            }
            // FIFO evict oldest instead of silently dropping fresh post-roam addresses!
            while list.len() >= 8 {
                list.remove(0);
            }
            list.push(ip);
            return;
        }
        if self.host_addrs.len() >= 16 {
            self.host_addrs.remove(0);
        }
        self.host_addrs.push((host_lc.to_string(), vec![ip]));
    }

    fn build_peer_addrs(&self, cached: &[IpAddr], sender_ip: Option<IpAddr>) -> Vec<IpAddr> {
        let mut out = Vec::with_capacity(cached.len() + 1);
        if let Some(sip) = sender_ip.map(normalize_peer_ip)
            && is_usable_ap_peer_ip(sip, self.local_ipv4)
        {
            out.push(sip);
        }
        // Most-recently-learned usable cached addresses next (deduplicated against sender_ip).
        for &ip in cached.iter().rev() {
            if is_usable_ap_peer_ip(ip, self.local_ipv4) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    pub fn ingest(&mut self, pkt: &[u8], sender_ip: Option<IpAddr>) -> Option<CarPlayCtrlPeer> {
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
            if next.checked_add(4)? > pkt.len() {
                return None;
            }
            off = next + 4;
        }

        let mut touched_instance: Option<String> = None;
        let mut goodbye_instances: Vec<String> = Vec::new();
        let mut pkt_target_host: Option<String> = None;
        let mut pkt_port: u16 = 0;
        let mut pkt_bt_id: Option<String> = None;
        // (host_lc, ip, cache_flush, is_goodbye)
        let mut pkt_addrs: Vec<(String, IpAddr, bool, bool)> = Vec::new();

        let total_rrs = usize::from(an) + usize::from(ns) + usize::from(ar);
        for _ in 0..total_rrs {
            let (name, next) = read_dns_name(pkt, off)?;
            if next.checked_add(10).is_none_or(|e| e > pkt.len()) {
                break;
            }
            let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            let cache_flush = (rclass & 0x8000) != 0;
            let ttl =
                u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
            let is_goodbye = ttl == 0;
            let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
            let rdata_start = next + 10;
            let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
                break;
            };
            if rdata_end > pkt.len() {
                break;
            }
            match rtype {
                TYPE_PTR if name.eq_ignore_ascii_case(CARPLAY_CTRL_SERVICE) => {
                    if let Some((ptr_target, _)) = read_dns_name(pkt, rdata_start) {
                        if is_goodbye {
                            goodbye_instances.push(ptr_target);
                        } else {
                            touched_instance = Some(ptr_target);
                        }
                    }
                }
                TYPE_SRV if rdlen >= 6 => {
                    if name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) {
                        if is_goodbye {
                            goodbye_instances.push(name);
                        } else {
                            touched_instance.get_or_insert_with(|| name.clone());
                            pkt_port =
                                u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                            if let Some((tgt, _)) = read_dns_name(pkt, rdata_start + 6) {
                                pkt_target_host = Some(tgt);
                            }
                        }
                    }
                }
                TYPE_TXT if name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) => {
                    if !is_goodbye {
                        touched_instance.get_or_insert_with(|| name.clone());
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
                                pkt_bt_id = Some(val.to_string());
                            }
                            pos += l;
                        }
                    }
                }
                TYPE_A if rdlen == 4 => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        pkt[rdata_start],
                        pkt[rdata_start + 1],
                        pkt[rdata_start + 2],
                        pkt[rdata_start + 3],
                    ));
                    pkt_addrs.push((name.to_ascii_lowercase(), ip, cache_flush, is_goodbye));
                }
                TYPE_AAAA if rdlen == 16 => {
                    let octets: [u8; 16] = pkt[rdata_start..rdata_end].try_into().ok()?;
                    let ip = IpAddr::V6(Ipv6Addr::from(octets));
                    pkt_addrs.push((name.to_ascii_lowercase(), ip, cache_flush, is_goodbye));
                }
                _ => {}
            }
            off = rdata_end;
        }

        // Remove any service explicitly withdrawn by TTL=0 (unless re-announced live in this packet).
        for gb in &goodbye_instances {
            if touched_instance
                .as_deref()
                .is_none_or(|t| !t.eq_ignore_ascii_case(gb))
            {
                self.srv_records
                    .retain(|e| !e.instance.eq_ignore_ascii_case(gb));
            }
        }

        // Apply A/AAAA updates with RFC 6762 Cache-Flush (once per (host, family) per packet)
        // and TTL=0 removals, rejecting off-subnet/global home-LAN addresses.
        let mut flushed_families: Vec<(String, bool)> = Vec::new();
        let mut live_addr_hosts: Vec<String> = Vec::new();
        for (host_lc, ip, cache_flush, is_goodbye) in &pkt_addrs {
            if *is_goodbye {
                self.remove_host_addr(host_lc, *ip);
                continue;
            }
            if !is_usable_ap_peer_ip(*ip, self.local_ipv4) {
                continue;
            }
            if *cache_flush {
                let key = (host_lc.clone(), ip.is_ipv6());
                if !flushed_families.contains(&key) {
                    self.flush_host_family(host_lc, ip.is_ipv6());
                    flushed_families.push(key);
                }
            }
            self.insert_host_addr(host_lc, *ip);
            if !live_addr_hosts.contains(host_lc) {
                live_addr_hosts.push(host_lc.clone());
            }
        }

        if let Some(inst) = touched_instance {
            let idx = if let Some(pos) = self
                .srv_records
                .iter()
                .position(|e| e.instance.eq_ignore_ascii_case(&inst))
            {
                pos
            } else {
                if self.srv_records.len() >= 8 {
                    self.srv_records.remove(0);
                }
                self.srv_records.push(CachedSrv {
                    instance: inst.clone(),
                    port: 0,
                    target_host: None,
                    bt_id: None,
                });
                self.srv_records.len() - 1
            };
            if pkt_port > 0 {
                self.srv_records[idx].port = pkt_port;
            }
            if pkt_target_host.is_some() {
                self.srv_records[idx].target_host = pkt_target_host;
            }
            if pkt_bt_id.is_some() {
                self.srv_records[idx].bt_id = pkt_bt_id;
            }

            let port = self.srv_records[idx].port;
            let target_host = self.srv_records[idx].target_host.clone();
            let bt_id = self.srv_records[idx].bt_id.clone();
            if port == 0 {
                return None;
            }

            let raw_addrs: Vec<IpAddr> = if let Some(ref th) = target_host {
                let th_lc = th.to_ascii_lowercase();
                self.get_host_addrs(&th_lc)
                    .map(|s| s.to_vec())
                    .unwrap_or_default()
            } else {
                pkt_addrs
                    .iter()
                    .filter(|(_, _, _, gb)| !gb)
                    .map(|(_, ip, _, _)| *ip)
                    .collect()
            };
            let resolved = self.build_peer_addrs(&raw_addrs, sender_ip);
            if resolved.is_empty() {
                return None;
            }
            return Some(CarPlayCtrlPeer {
                instance: inst,
                bt_id,
                port,
                addrs: resolved,
            });
        }

        // If this packet only brought fresh A/AAAA records for an already-cached SRV target,
        // resolve it now with sender_ip prioritized first!
        if !live_addr_hosts.is_empty() {
            for srv in &self.srv_records {
                if srv.port == 0 {
                    continue;
                }
                if let Some(ref th) = srv.target_host {
                    let th_lc = th.to_ascii_lowercase();
                    if live_addr_hosts.iter().any(|h| h == &th_lc)
                        && let Some(cached) = self.get_host_addrs(&th_lc)
                    {
                        let resolved = self.build_peer_addrs(cached, sender_ip);
                        if !resolved.is_empty() {
                            return Some(CarPlayCtrlPeer {
                                instance: srv.instance.clone(),
                                bt_id: srv.bt_id.clone(),
                                port: srv.port,
                                addrs: resolved,
                            });
                        }
                    }
                }
            }
        }

        None
    }
}

// ── Live Multicast UDP Responder Thread ───────────────────────────────────────

#[cfg(target_os = "linux")]
fn bind_socket_to_device(fd: RawFd, iface: &str) {
    if let Ok(c_iface) = CString::new(iface) {
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_iface.as_ptr().cast(),
                c_iface.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
    }
}

#[cfg(target_os = "linux")]
fn bind_mdns_v4(iface: &str, if_index: u32, ipv4: Ipv4Addr) -> io::Result<UdpSocket> {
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
    bind_socket_to_device(sock.as_raw_fd(), iface);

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
fn bind_mdns_v6(iface: &str, if_index: u32) -> io::Result<UdpSocket> {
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
    bind_socket_to_device(sock.as_raw_fd(), iface);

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

/// Control handle to trigger an aggressive `_airplay._tcp` announce + `_carplay-ctrl._tcp`
/// query burst (e.g. immediately after BT iAP2 `WifiCredentialsSent` or unintentional disconnect)
/// or an immediate RFC 6762 `TTL=0` goodbye announcement (e.g. on explicit `DisconnectSession`
/// or `SetPairingMode(true)`).
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct MdnsControl {
    boost_until: Arc<Mutex<Option<Instant>>>,
    trigger_now: Arc<AtomicBool>,
    goodbye_now: Arc<AtomicBool>,
    clear_cache: Arc<AtomicBool>,
    refresh_query_now: Arc<AtomicBool>,
}

#[cfg(target_os = "linux")]
impl MdnsControl {
    pub fn boost_discovery(&self) {
        self.goodbye_now.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.boost_until.lock() {
            *g = Some(Instant::now() + MDNS_BOOST_WINDOW);
        }
        self.trigger_now.store(true, Ordering::SeqCst);
    }

    /// Requests ONE rate-limited `_carplay-ctrl._tcp` browse query after a cached peer port fails
    /// with `ECONNREFUSED`, without arming a multi-packet burst or extending `boost_until`.
    pub fn refresh_ctrl_peer(&self) {
        self.refresh_query_now.store(true, Ordering::SeqCst);
    }

    /// Schedules an immediate wipe of `MdnsPeerCache` inside `cprx-mdns` so stale addresses
    /// or prior phones can never linger across disconnect/forget/phone-switch transitions.
    pub fn clear_peer_cache(&self) {
        self.clear_cache.store(true, Ordering::SeqCst);
    }

    /// Cancels any active discovery boost, schedules a peer-cache wipe, and sends an immediate
    /// RFC 6762 `TTL=0` goodbye packet so iOS `mDNSResponder` evicts our cached `_airplay._tcp`.
    pub fn send_goodbye(&self) {
        if let Ok(mut g) = self.boost_until.lock() {
            *g = None;
        }
        self.trigger_now.store(false, Ordering::SeqCst);
        self.refresh_query_now.store(false, Ordering::SeqCst);
        self.clear_cache.store(true, Ordering::SeqCst);
        self.goodbye_now.store(true, Ordering::SeqCst);
    }
}

/// Parsed Linux `NETLINK_ROUTE` events relevant to fast mDNS bring-up.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetlinkRouteWake {
    /// `RTM_NEWADDR` or `RTM_DELADDR` on `target_if_index` (e.g. `fe80::` or IPv4 just came up).
    pub iface_addr_changed: bool,
    /// `RTM_NEWNEIGH` with `NUD_REACHABLE` (`0x02`) ONLY on `target_if_index` (e.g. peer STA
    /// joined AP and completed ARP/NDP; excludes `STALE`/`DELAY`/`PROBE`/`PERMANENT` so ARP/ND
    /// aging during TCP retries never re-triggers multicast bursts).
    pub neighbor_active: bool,
}

impl NetlinkRouteWake {
    pub fn merge(&mut self, other: Self) {
        self.iface_addr_changed |= other.iface_addr_changed;
        self.neighbor_active |= other.neighbor_active;
    }
}

/// Bounded cold-boot / post-handoff mDNS announce+query burst offsets after `t = 0` (`[150, 500]` ms).
/// Combined with `t = 0`, emits at most 3 bursts (`<= 12` dual-stack packets) in the first 500 ms.
pub const MDNS_BURST_SCHEDULE_MS: [u64; 2] = [150, 500];
/// Discovery boost window armed at startup and on explicit `boost_discovery()` calls.
pub const MDNS_BOOST_WINDOW: Duration = Duration::from_secs(12);
/// Shorter boost window armed by an idle `NUD_REACHABLE` Netlink neighbor event prior to discovery.
pub const MDNS_NEIGH_BOOST_WINDOW: Duration = Duration::from_secs(4);
/// Query/announce cadence while boosted (before `_carplay-ctrl._tcp` has been discovered).
pub const MDNS_BOOSTED_QUERY_INTERVAL: Duration = Duration::from_millis(400);
/// Low-rate steady idle `_carplay-ctrl._tcp` PTR browse cadence when not boosted.
pub const MDNS_STEADY_QUERY_INTERVAL: Duration = Duration::from_millis(1500);
/// Minimum cooldown between Netlink `NUD_REACHABLE` neighbor-triggered discovery bursts.
pub const MDNS_NEIGH_BURST_COOLDOWN: Duration = Duration::from_secs(3);
/// Minimum interval between immediate `_airplay._tcp` announcements triggered by peer discovery.
pub const MDNS_CTRL_ANNOUNCE_THROTTLE: Duration = Duration::from_secs(1);
/// Minimum cooldown between stale-port (`ECONNREFUSED`) single `_carplay-ctrl._tcp` browse queries.
pub const MDNS_STALE_REFRESH_COOLDOWN: Duration = Duration::from_secs(2);
/// Hard cap on idle `MDNS_TRACE` lines emitted per discovery cycle (reset on trigger/clear/goodbye).
pub const MDNS_TRACE_MAX_PER_CYCLE: u8 = 24;

/// Classification of a periodic timer action emitted by [`MdnsDiscoveryState::poll_periodic`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MdnsPeriodicKind {
    #[default]
    None,
    Burst150,
    Burst500,
    Boosted,
    Steady,
}

impl MdnsPeriodicKind {
    /// Returns the `MDNS_TRACE` `kind=` label for active discovery transmissions (omitting steady
    /// background idle queries so parked units never spam trace logs).
    pub const fn as_trace_kind(self) -> Option<&'static str> {
        match self {
            Self::Burst150 => Some("burst_150"),
            Self::Burst500 => Some("burst_500"),
            Self::Boosted => Some("boosted"),
            Self::None | Self::Steady => None,
        }
    }
}

/// Result of polling periodic discovery timers in [`MdnsDiscoveryState::poll_periodic`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MdnsPeriodicAction {
    pub send_announce: bool,
    pub send_ctrl_query: bool,
    pub kind: MdnsPeriodicKind,
}

/// Classified decision for a Netlink `RTM_NEWNEIGH` (`NUD_REACHABLE`) event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsNeighborOutcome {
    Fired,
    Cooldown,
    Discovered,
    Busy,
}

impl MdnsNeighborOutcome {
    pub const fn fired(self) -> bool {
        matches!(self, Self::Fired)
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::Fired => "ok",
            Self::Cooldown => "cooldown",
            Self::Discovered => "discovered",
            Self::Busy => "busy",
        }
    }
}

pub fn format_mdns_trace_trigger(v4: bool, v6: bool) -> String {
    format!("ev=trigger v4={v4} v6={v6}")
}

pub fn format_mdns_trace_neigh_active(outcome: MdnsNeighborOutcome) -> String {
    format!(
        "ev=neigh_active fired={} reason={}",
        outcome.fired(),
        outcome.reason()
    )
}

pub fn format_mdns_trace_tx(kind: &str, announce: bool, query: bool, v4: bool, v6: bool) -> String {
    format!("ev=tx kind={kind} announce={announce} query={query} v4={v4} v6={v6}")
}

pub fn format_mdns_trace_rx_query(ver: &str, uc: bool) -> String {
    format!("ev=rx_query ver={ver} uc={uc}")
}

pub fn format_mdns_trace_rx_ctrl_peer(
    ver: &str,
    port: u16,
    addrs: usize,
    announced: bool,
) -> String {
    format!("ev=rx_ctrl_peer ver={ver} port={port} addrs={addrs} announced={announced}")
}

/// Deterministic mDNS discovery burst/throttle state machine for `cprx-mdns`.
///
/// Prevents multicast TX-queue saturation on constrained embedded SoftAPs while preserving
/// immediate cold-boot discovery:
/// - limits initial/handoff bursts to `[150, 500]` ms and boosted queries to `400 ms`,
/// - throttles Netlink `NUD_REACHABLE` bursts to `>= 3 s`,
/// - immediately cancels active bursts and clears `boost_until` once a `_carplay-ctrl._tcp`
///   peer is discovered (`ctrl_peer_discovered = true`), suppressing further Netlink re-bursts
///   until reset by cache clear, explicit trigger, or goodbye, and
/// - throttles peer-triggered `_airplay._tcp` announcements to `>= 1 s`.
#[derive(Debug)]
pub struct MdnsDiscoveryState {
    pub burst_origin: Instant,
    pub burst_idx: usize,
    pub ctrl_peer_discovered: bool,
    pub last_neigh_burst: Option<Instant>,
    pub last_ctrl_announce: Option<Instant>,
    pub last_stale_refresh: Option<Instant>,
    pub last_ctrl_query: Instant,
    trace_emitted: u8,
}

impl MdnsDiscoveryState {
    pub fn new(now: Instant) -> Self {
        Self {
            burst_origin: now,
            burst_idx: 0,
            ctrl_peer_discovered: false,
            last_neigh_burst: None,
            last_ctrl_announce: None,
            last_stale_refresh: None,
            last_ctrl_query: now,
            trace_emitted: 0,
        }
    }

    /// Returns `true` iff `idle == true` AND fewer than [`MDNS_TRACE_MAX_PER_CYCLE`] (`24`)
    /// `MDNS_TRACE` lines have been emitted in the current discovery cycle.
    pub fn allow_trace(&mut self, idle: bool) -> bool {
        if !idle || self.trace_emitted >= MDNS_TRACE_MAX_PER_CYCLE {
            return false;
        }
        self.trace_emitted = self.trace_emitted.saturating_add(1);
        true
    }

    pub fn trace_emitted(&self) -> u8 {
        self.trace_emitted
    }

    pub fn on_clear_cache(&mut self) {
        self.ctrl_peer_discovered = false;
        self.trace_emitted = 0;
    }

    pub fn on_goodbye(&mut self) {
        self.ctrl_peer_discovered = false;
        self.burst_idx = MDNS_BURST_SCHEDULE_MS.len();
        self.trace_emitted = 0;
    }

    /// Resets discovery state for a fresh boost burst. Returns `true` if caller should emit an
    /// immediate `t = 0` announce + `_carplay-ctrl` query (`idle == true`).
    pub fn on_trigger(&mut self, now: Instant, idle: bool) -> bool {
        self.ctrl_peer_discovered = false;
        self.burst_origin = now;
        self.burst_idx = 0;
        self.trace_emitted = 0;
        if idle {
            self.last_ctrl_query = now;
            true
        } else {
            false
        }
    }

    /// Handles a stale-port (`ECONNREFUSED`) browse request from `CarPlayCtrlInviter`.
    ///
    /// Clears `ctrl_peer_discovered` so the peer's fresh ephemeral port is accepted cleanly,
    /// and returns `true` iff caller should emit ONE rate-limited `_carplay-ctrl._tcp` PTR browse
    /// query (strictly throttled to `>= MDNS_STALE_REFRESH_COOLDOWN` = `2 s`, never arming a
    /// multi-packet burst or extending `boost_until`).
    pub fn on_stale_peer_refresh(&mut self, now: Instant, idle: bool) -> bool {
        if !idle {
            return false;
        }
        self.ctrl_peer_discovered = false;
        if self
            .last_stale_refresh
            .is_some_and(|t| now.saturating_duration_since(t) < MDNS_STALE_REFRESH_COOLDOWN)
        {
            return false;
        }
        self.last_stale_refresh = Some(now);
        self.last_ctrl_query = now;
        true
    }

    /// Handles a Netlink `RTM_NEWNEIGH` (`NUD_REACHABLE`) event with an explicit outcome reason
    /// (`ok`, `cooldown`, `discovered`, or `busy`).
    pub fn on_neighbor_active_outcome(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> MdnsNeighborOutcome {
        if !idle {
            return MdnsNeighborOutcome::Busy;
        }
        if self.ctrl_peer_discovered {
            return MdnsNeighborOutcome::Discovered;
        }
        if self
            .last_neigh_burst
            .is_some_and(|t| now.saturating_duration_since(t) < MDNS_NEIGH_BURST_COOLDOWN)
        {
            return MdnsNeighborOutcome::Cooldown;
        }
        self.last_neigh_burst = Some(now);
        self.burst_origin = now;
        self.burst_idx = 0;
        let min_until = now + MDNS_NEIGH_BOOST_WINDOW;
        if boost_until.is_none_or(|u| u < min_until) {
            *boost_until = Some(min_until);
        }
        self.last_ctrl_query = now;
        MdnsNeighborOutcome::Fired
    }

    /// Handles a Netlink `RTM_NEWNEIGH` (`NUD_REACHABLE`) event. Returns `true` if caller should
    /// emit an immediate announce + `_carplay-ctrl` query and run the bounded burst schedule.
    ///
    /// Suppressed whenever `!idle`, a `_carplay-ctrl._tcp` peer has already been discovered, or
    /// the `3 s` neighbor cooldown has not yet elapsed.
    pub fn on_neighbor_active(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> bool {
        self.on_neighbor_active_outcome(now, idle, boost_until)
            .fired()
    }

    /// Records that `peer_cache.ingest()` resolved a `_carplay-ctrl._tcp` peer.
    ///
    /// When `idle == false` (active CarPlay session or pairing/disconnect suppression), this is a
    /// no-op so stray packets from an active or suppressed peer never poison discovery state.
    ///
    /// When `idle == true`, immediately halts any active multicast burst, clears `boost_until`,
    /// resets the steady query interval so multicast stays quiet during the TCP
    /// `/ctrl-int/1/connect` handshake, and returns `true` iff caller should send an immediate
    /// `_airplay._tcp` announce (throttled to at most once per `MDNS_CTRL_ANNOUNCE_THROTTLE`).
    pub fn on_ctrl_peer_discovered(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> bool {
        if !idle {
            return false;
        }
        self.ctrl_peer_discovered = true;
        self.burst_idx = MDNS_BURST_SCHEDULE_MS.len();
        *boost_until = None;
        self.last_ctrl_query = now;
        if self
            .last_ctrl_announce
            .is_none_or(|t| now.saturating_duration_since(t) >= MDNS_CTRL_ANNOUNCE_THROTTLE)
        {
            self.last_ctrl_announce = Some(now);
            true
        } else {
            false
        }
    }

    /// Evaluates periodic burst and steady query timers.
    pub fn poll_periodic(&mut self, now: Instant, idle: bool, boosted: bool) -> MdnsPeriodicAction {
        if !idle {
            return MdnsPeriodicAction::default();
        }
        if self.burst_idx < MDNS_BURST_SCHEDULE_MS.len()
            && now.saturating_duration_since(self.burst_origin)
                >= Duration::from_millis(MDNS_BURST_SCHEDULE_MS[self.burst_idx])
        {
            let kind = match self.burst_idx {
                0 => MdnsPeriodicKind::Burst150,
                _ => MdnsPeriodicKind::Burst500,
            };
            self.burst_idx += 1;
            self.last_ctrl_query = now;
            return MdnsPeriodicAction {
                send_announce: true,
                send_ctrl_query: true,
                kind,
            };
        }
        let query_iv = if boosted {
            MDNS_BOOSTED_QUERY_INTERVAL
        } else {
            MDNS_STEADY_QUERY_INTERVAL
        };
        if now.saturating_duration_since(self.last_ctrl_query) >= query_iv {
            self.last_ctrl_query = now;
            return MdnsPeriodicAction {
                send_announce: boosted,
                send_ctrl_query: true,
                kind: if boosted {
                    MdnsPeriodicKind::Boosted
                } else {
                    MdnsPeriodicKind::Steady
                },
            };
        }
        MdnsPeriodicAction::default()
    }
}

const NLMSG_HDRLEN: usize = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWNEIGH: u16 = 28;
// Strictly NUD_REACHABLE (0x02) ONLY: excludes STALE (0x04), DELAY (0x08), PROBE (0x10),
// and PERMANENT (0x80) so ARP/ND aging during TCP retries never causes multicast feedback loops.
const NUD_ACTIVE_MASK: u16 = 0x02;

/// Bounds-checked parser for raw Linux `NETLINK_ROUTE` datagrams (`RTM_NEWADDR`, `RTM_DELADDR`,
/// `RTM_NEWNEIGH`) filtered strictly to `target_if_index`.
pub fn parse_netlink_route_events(buf: &[u8], target_if_index: u32) -> NetlinkRouteWake {
    let mut out = NetlinkRouteWake::default();
    if target_if_index == 0 {
        return out;
    }
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if nlmsg_len < NLMSG_HDRLEN || off.saturating_add(nlmsg_len) > buf.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
        match nlmsg_type {
            RTM_NEWADDR | RTM_DELADDR if payload.len() >= 8 => {
                let ifa_index =
                    u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                if ifa_index == target_if_index {
                    out.iface_addr_changed = true;
                }
            }
            RTM_NEWNEIGH if payload.len() >= 12 => {
                let ndm_ifindex =
                    i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                let ndm_state = u16::from_ne_bytes([payload[8], payload[9]]);
                if ndm_ifindex > 0
                    && (ndm_ifindex as u32) == target_if_index
                    && (ndm_state & NUD_ACTIVE_MASK) != 0
                {
                    out.neighbor_active = true;
                }
            }
            _ => {}
        }
        let aligned = (nlmsg_len + 3) & !3;
        if aligned == 0 {
            break;
        }
        match off.checked_add(aligned) {
            Some(next) if next <= buf.len() => off = next,
            _ => break,
        }
    }
    out
}

#[cfg(target_os = "linux")]
struct OwnedNlFd(std::os::unix::io::RawFd);

#[cfg(target_os = "linux")]
impl Drop for OwnedNlFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn open_netlink_route_monitor() -> Option<OwnedNlFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return None;
    }
    let guard = OwnedNlFd(fd);
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups =
        (libc::RTMGRP_NEIGH | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32;
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return None;
    }
    Some(guard)
}

#[cfg(target_os = "linux")]
pub fn spawn_mdns_responder<FAnn, FPeer, FIdle, FTrace>(
    mut cfg: MdnsServiceConfig,
    stop: Arc<AtomicBool>,
    is_idle: FIdle,
    on_announced: FAnn,
    on_ctrl_peer: FPeer,
    on_trace: FTrace,
) -> MdnsControl
where
    FAnn: Fn(&IfaceNetInfo) + Send + 'static,
    FPeer: Fn(CarPlayCtrlPeer) + Send + 'static,
    FIdle: Fn() -> bool + Send + 'static,
    FTrace: Fn(&str) + Send + 'static,
{
    let boost_until = Arc::new(Mutex::new(Some(Instant::now() + MDNS_BOOST_WINDOW)));
    let trigger_now = Arc::new(AtomicBool::new(false));
    let goodbye_now = Arc::new(AtomicBool::new(false));
    let clear_cache = Arc::new(AtomicBool::new(false));
    let refresh_query_now = Arc::new(AtomicBool::new(false));
    let ctl = MdnsControl {
        boost_until: Arc::clone(&boost_until),
        trigger_now: Arc::clone(&trigger_now),
        goodbye_now: Arc::clone(&goodbye_now),
        clear_cache: Arc::clone(&clear_cache),
        refresh_query_now: Arc::clone(&refresh_query_now),
    };

    thread::Builder::new()
        .name("cprx-mdns".into())
        .spawn(move || {
            // Wait for wlan0 to have a non-tentative fe80:: OR IPv4 address (20 ms fast poll, zero DHCP stall!).
            let info = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let q = query_iface(&cfg.iface);
                if q.if_index > 0 && (q.ipv6_link_local.is_some() || q.ipv4.is_some()) {
                    break q;
                }
                thread::sleep(Duration::from_millis(20));
            };

            if cfg.device_id_mac.is_empty() || cfg.device_id_mac == "02:00:00:00:00:01" {
                cfg.device_id_mac = info.mac_upper_colon();
            }

            let mut cur_if_index = info.if_index;
            let mut cur_ipv4 = info.ipv4;
            let mut cur_ipv4_subnet = info.ipv4_subnet();
            let mut cur_ipv6 = info.ipv6_link_local;
            // Only bind sock_v6 once a non-tentative fe80:: address actually exists; re-bind below
            // the instant fe80:: transitions from None -> Some (fixes cold-boot IPv6 deaf bug!).
            let mut sock_v6 = cur_ipv6.and_then(|_| bind_mdns_v6(&cfg.iface, cur_if_index).ok());
            let mut sock_v4 =
                cur_ipv4.and_then(|v4| bind_mdns_v4(&cfg.iface, cur_if_index, v4).ok());

            let mcast_v4 = SocketAddr::V4(SocketAddrV4::new(MDNS_MCAST_V4, MDNS_PORT));
            let mut mcast_v6 =
                SocketAddr::V6(SocketAddrV6::new(MDNS_MCAST_V6, MDNS_PORT, 0, cur_if_index));

            let send_announce = |v4_sock: &Option<UdpSocket>,
                                 v6_sock: &Option<UdpSocket>,
                                 v4: Option<Ipv4Addr>,
                                 v6: Option<Ipv6Addr>,
                                 v6_dst: SocketAddr,
                                 goodbye: bool| {
                let pkt = build_airplay_response(&cfg, v4, v6, goodbye);
                if let Some(s) = v6_sock {
                    let _ = s.send_to(&pkt, v6_dst);
                }
                if let Some(s) = v4_sock {
                    let _ = s.send_to(&pkt, mcast_v4);
                }
            };

            let query_pkt = build_carplay_ctrl_query();
            let send_ctrl_query =
                |v4_sock: &Option<UdpSocket>, v6_sock: &Option<UdpSocket>, v6_dst: SocketAddr| {
                    if let Some(s) = v6_sock {
                        let _ = s.send_to(&query_pkt, v6_dst);
                    }
                    if let Some(s) = v4_sock {
                        let _ = s.send_to(&query_pkt, mcast_v4);
                    }
                };

            let mut sched = MdnsDiscoveryState::new(Instant::now());

            // Immediate announcement + `_carplay-ctrl` query at t=0 (only when idle/allowed)
            let init_idle = is_idle();
            if init_idle {
                send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                if sched.allow_trace(true) {
                    on_trace(&format_mdns_trace_tx(
                        "init",
                        true,
                        true,
                        sock_v4.is_some(),
                        sock_v6.is_some(),
                    ));
                }
            }
            on_announced(&info);

            let nl_sock = open_netlink_route_monitor();
            let mut nl_buf = [0u8; 4096];

            let mut last_reannounce = Instant::now();
            let mut last_addr_refresh = Instant::now();
            let mut peer_cache = MdnsPeerCache::default();
            peer_cache.set_local_ipv4(cur_ipv4_subnet);
            let mut buf = [0u8; 2048];

            while !stop.load(Ordering::Relaxed) {
                let now = Instant::now();

                if clear_cache.swap(false, Ordering::SeqCst) {
                    peer_cache.clear();
                    sched.on_clear_cache();
                }
                if goodbye_now.swap(false, Ordering::SeqCst) {
                    sched.on_goodbye();
                    send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, true);
                }
                if trigger_now.swap(false, Ordering::SeqCst) {
                    refresh_query_now.store(false, Ordering::SeqCst);
                    {
                        let mut g = boost_until.lock().unwrap_or_else(|e| e.into_inner());
                        let min_until = now + MDNS_BOOST_WINDOW;
                        if g.is_none_or(|u| u < min_until) {
                            *g = Some(min_until);
                        }
                    }
                    let idle = is_idle();
                    let fire = sched.on_trigger(now, idle);
                    if sched.allow_trace(idle) {
                        on_trace(&format_mdns_trace_trigger(
                            sock_v4.is_some(),
                            sock_v6.is_some(),
                        ));
                    }
                    if fire {
                        send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                        send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                        if sched.allow_trace(idle) {
                            on_trace(&format_mdns_trace_tx(
                                "trigger",
                                true,
                                true,
                                sock_v4.is_some(),
                                sock_v6.is_some(),
                            ));
                        }
                    }
                } else if refresh_query_now.swap(false, Ordering::SeqCst) {
                    let idle = is_idle();
                    if sched.on_stale_peer_refresh(now, idle) {
                        send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                        if sched.allow_trace(idle) {
                            on_trace(&format_mdns_trace_tx(
                                "stale_refresh",
                                false,
                                true,
                                sock_v4.is_some(),
                                sock_v6.is_some(),
                            ));
                        }
                    }
                }

                let boosted = boost_until
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|until| now < until);

                // Poll sockets cleanly (25 ms while waiting for fe80:: or boosting cold-boot/Wi-Fi join)
                let poll_ms = if (boosted && is_idle()) || cur_ipv6.is_none() {
                    25
                } else {
                    100
                };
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
                    libc::pollfd {
                        fd: nl_sock.as_ref().map(|s| s.0).unwrap_or(-1),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 3, poll_ms) };

                // Drain NETLINK_ROUTE socket (zero extra threads): instant wakeup on wlan0
                // IPv4/IPv6 address ready OR STA neighbor arrival (`RTM_NEWNEIGH` `NUD_REACHABLE`).
                // Also handle `POLLERR` (e.g., kernel `ENOBUFS` overflow) by draining `recv()`
                // so `poll()` never busy-spins on an uncleared socket error!
                let mut nl_wake = NetlinkRouteWake::default();
                if let Some(ref nl) = nl_sock
                    && (pfds[2].revents & (libc::POLLIN | libc::POLLERR)) != 0
                {
                    loop {
                        let n = unsafe {
                            libc::recv(
                                nl.0,
                                nl_buf.as_mut_ptr() as *mut libc::c_void,
                                nl_buf.len(),
                                libc::MSG_DONTWAIT,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::ENOBUFS) {
                                // Kernel dropped Netlink events -> refresh iface addresses calmly
                                // and keep draining until EAGAIN clears the socket error queue.
                                nl_wake.iface_addr_changed = true;
                                continue;
                            }
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        nl_wake.merge(parse_netlink_route_events(
                            &nl_buf[..n as usize],
                            cur_if_index,
                        ));
                    }
                }
                if nl_wake.neighbor_active {
                    let now_nl = Instant::now();
                    let idle = is_idle();
                    let outcome = {
                        let mut g = boost_until.lock().unwrap_or_else(|e| e.into_inner());
                        sched.on_neighbor_active_outcome(now_nl, idle, &mut g)
                    };
                    if sched.allow_trace(idle) {
                        on_trace(&format_mdns_trace_neigh_active(outcome));
                    }
                    if outcome.fired() {
                        send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                        send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                        if sched.allow_trace(idle) {
                            on_trace(&format_mdns_trace_tx(
                                "neigh",
                                true,
                                true,
                                sock_v4.is_some(),
                                sock_v6.is_some(),
                            ));
                        }
                    }
                }

                // Drain IPv6 socket
                if let Some(ref s) = sock_v6 {
                    while let Ok((n, peer)) = s.recv_from(&mut buf) {
                        let pkt = &buf[..n];
                        if let Some(want_uc) = parse_relevant_query(pkt, &cfg) {
                            let idle = is_idle();
                            if idle {
                                let resp = build_airplay_response(&cfg, cur_ipv4, cur_ipv6, false);
                                let dst = if want_uc { peer } else { mcast_v6 };
                                let _ = s.send_to(&resp, dst);
                                if sched.allow_trace(true) {
                                    on_trace(&format_mdns_trace_rx_query("v6", want_uc));
                                }
                            }
                        } else if let Some(ctrl) = peer_cache.ingest(pkt, Some(peer.ip())) {
                            // Peer discovered: immediately stop multicast bursting & boost so TCP
                            // `/ctrl-int/1/connect` never contends with multicast TX queues, while
                            // sending 1 immediate `_airplay._tcp` announce (throttled >= 1 s).
                            let idle = is_idle();
                            let do_announce = {
                                let mut g = boost_until.lock().unwrap_or_else(|e| e.into_inner());
                                sched.on_ctrl_peer_discovered(Instant::now(), idle, &mut g)
                            };
                            if do_announce {
                                send_announce(
                                    &sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false,
                                );
                            }
                            if sched.allow_trace(idle) {
                                on_trace(&format_mdns_trace_rx_ctrl_peer(
                                    "v6",
                                    ctrl.port,
                                    ctrl.addrs.len(),
                                    do_announce,
                                ));
                            }
                            on_ctrl_peer(ctrl);
                        }
                    }
                }
                // Drain IPv4 socket
                if let Some(ref s) = sock_v4 {
                    while let Ok((n, peer)) = s.recv_from(&mut buf) {
                        let pkt = &buf[..n];
                        if let Some(want_uc) = parse_relevant_query(pkt, &cfg) {
                            let idle = is_idle();
                            if idle {
                                let resp = build_airplay_response(&cfg, cur_ipv4, cur_ipv6, false);
                                let dst = if want_uc { peer } else { mcast_v4 };
                                let _ = s.send_to(&resp, dst);
                                if sched.allow_trace(true) {
                                    on_trace(&format_mdns_trace_rx_query("v4", want_uc));
                                }
                            }
                        } else if let Some(ctrl) = peer_cache.ingest(pkt, Some(peer.ip())) {
                            let idle = is_idle();
                            let do_announce = {
                                let mut g = boost_until.lock().unwrap_or_else(|e| e.into_inner());
                                sched.on_ctrl_peer_discovered(Instant::now(), idle, &mut g)
                            };
                            if do_announce {
                                send_announce(
                                    &sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false,
                                );
                            }
                            if sched.allow_trace(idle) {
                                on_trace(&format_mdns_trace_rx_ctrl_peer(
                                    "v4",
                                    ctrl.port,
                                    ctrl.addrs.len(),
                                    do_announce,
                                ));
                            }
                            on_ctrl_peer(ctrl);
                        }
                    }
                }

                // Refresh wlan0 IPv4/IPv6 immediately on Netlink IFADDR wakeup (fallback 50 ms
                // until both fe80:: and IPv4 are live, then 1 s).
                let refresh_iv = if cur_ipv4.is_none() || cur_ipv6.is_none() {
                    Duration::from_millis(50)
                } else {
                    Duration::from_secs(1)
                };
                if nl_wake.iface_addr_changed || last_addr_refresh.elapsed() >= refresh_iv {
                    last_addr_refresh = Instant::now();
                    let fresh = query_iface(&cfg.iface);
                    let if_changed = fresh.if_index > 0 && fresh.if_index != cur_if_index;
                    let v6_changed = fresh.ipv6_link_local != cur_ipv6;
                    let v4_changed = fresh.ipv4 != cur_ipv4;
                    if if_changed || v4_changed || v6_changed {
                        if fresh.if_index > 0 {
                            cur_if_index = fresh.if_index;
                            mcast_v6 = SocketAddr::V6(SocketAddrV6::new(
                                MDNS_MCAST_V6,
                                MDNS_PORT,
                                0,
                                cur_if_index,
                            ));
                        }
                        cur_ipv4 = fresh.ipv4;
                        cur_ipv4_subnet = fresh.ipv4_subnet();
                        peer_cache.set_local_ipv4(cur_ipv4_subnet);
                        cur_ipv6 = fresh.ipv6_link_local;
                        if (sock_v4.is_none() || if_changed)
                            && let Some(v4) = cur_ipv4
                        {
                            sock_v4 = bind_mdns_v4(&cfg.iface, cur_if_index, v4).ok();
                        }
                        if (sock_v6.is_none() || v6_changed || if_changed) && cur_ipv6.is_some() {
                            sock_v6 = bind_mdns_v6(&cfg.iface, cur_if_index).ok();
                        }
                        if is_idle() {
                            send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                            send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                            if sched.allow_trace(true) {
                                on_trace(&format_mdns_trace_tx(
                                    "init",
                                    true,
                                    true,
                                    sock_v4.is_some(),
                                    sock_v6.is_some(),
                                ));
                            }
                        }
                        on_announced(&fresh);
                    }
                }

                // Bounded initial/post-WiFi-handoff announce + `_carplay-ctrl` burst
                // (`[150, 500]` ms), then `400 ms` while boosted, `1500 ms` steady idle.
                let now_tick = Instant::now();
                let boosted_now = boost_until
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|until| now_tick < until);
                let idle_tick = is_idle();
                let action = sched.poll_periodic(now_tick, idle_tick, boosted_now);
                if action.send_announce {
                    send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                }
                if action.send_ctrl_query {
                    send_ctrl_query(&sock_v4, &sock_v6, mcast_v6);
                }
                if let Some(kind) = action.kind.as_trace_kind()
                    && sched.allow_trace(idle_tick)
                {
                    on_trace(&format_mdns_trace_tx(
                        kind,
                        action.send_announce,
                        action.send_ctrl_query,
                        sock_v4.is_some(),
                        sock_v6.is_some(),
                    ));
                }

                if last_reannounce.elapsed() >= Duration::from_secs(30) {
                    last_reannounce = Instant::now();
                    if is_idle() {
                        send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, false);
                    }
                }
            }

            // Send TTL=0 goodbye packet on clean shutdown
            send_announce(&sock_v4, &sock_v6, cur_ipv4, cur_ipv6, mcast_v6, true);
        })
        .expect("spawn cprx-mdns thread");

    ctl
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> MdnsServiceConfig {
        MdnsServiceConfig {
            iface: "wlan0".into(),
            instance_name: "CarPlay".into(),
            host_label: "cprxd".into(),
            port: 7000,
            device_id_mac: "02:11:22:33:44:56".into(),
            features: 0x0000_C061_6817_8280,
            flags: 0x04,
            model: "CarPlay".into(),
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
        let v6 = Some(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4456,
        ));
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
        push_rr(
            &mut answers,
            CARPLAY_CTRL_SERVICE,
            TYPE_PTR,
            CLASS_IN,
            120,
            &ptr_rd,
        );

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
        push_rr(
            &mut answers,
            host,
            TYPE_AAAA,
            CLASS_IN_FLUSH,
            120,
            &ip6.octets(),
        );

        let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 4, 0, 0, 0, 0];
        pkt.extend_from_slice(&answers);

        let peer = parse_carplay_ctrl_response(&pkt).expect("parse carplay-ctrl peer");
        assert_eq!(peer.bt_id.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(peer.port, 50000);
        assert_eq!(peer.addrs, vec![IpAddr::V6(ip6)]);
    }

    #[test]
    fn mdns_peer_cache_resolves_split_srv_with_sender_ip_fallback() {
        let mut cache = MdnsPeerCache::default();
        let inst = "iPhone._carplay-ctrl._tcp.local";
        let host = "iPhone.local";

        // Packet 1: SRV only (no inline A/AAAA) -> falls back immediately to sender fe80:: IP!
        let mut srv_rd = Vec::new();
        srv_rd.extend_from_slice(&[0, 0, 0, 0]);
        srv_rd.extend_from_slice(&50867u16.to_be_bytes());
        push_dns_name(&mut srv_rd, host);
        let mut ans1 = Vec::new();
        push_rr(&mut ans1, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv_rd);
        let mut pkt1 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt1.extend_from_slice(&ans1);

        let sender = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0x11, 0x22, 0x33, 0x44));
        let peer1 = cache
            .ingest(&pkt1, Some(sender))
            .expect("resolve via sender_ip");
        assert_eq!(peer1.port, 50867);
        assert_eq!(peer1.addrs, vec![sender]);

        // Packet 2: AAAA arrives separately -> keeps live sender_ip first AND includes advertised IPv6!
        let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd);
        let mut ans2 = Vec::new();
        push_rr(
            &mut ans2,
            host,
            TYPE_AAAA,
            CLASS_IN_FLUSH,
            120,
            &ip6.octets(),
        );
        let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt2.extend_from_slice(&ans2);

        let peer2 = cache
            .ingest(&pkt2, Some(sender))
            .expect("resolve via cached SRV + AAAA");
        assert_eq!(peer2.port, 50867);
        assert_eq!(peer2.addrs, vec![sender, IpAddr::V6(ip6)]);
    }

    #[test]
    fn mdns_peer_cache_rejects_stale_home_lan_addrs_honors_cache_flush_and_srv_port_update() {
        let mut cache = MdnsPeerCache::default();
        cache.set_local_ipv4(Some((
            Ipv4Addr::new(192, 168, 100, 1),
            Ipv4Addr::new(255, 255, 255, 0),
        )));

        let inst = "iPhone._carplay-ctrl._tcp.local";
        let host = "iPhone.local";
        let stale_fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0044);
        let stale_ula = Ipv6Addr::new(0xfd00, 0x1234, 0x0200, 0, 0x0001, 0x0002, 0x0003, 0x0004);
        let stale_globals = [
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 2),
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 3),
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 4),
            Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 5),
        ];
        let stale_v4 = Ipv4Addr::new(10, 20, 30, 40);
        let live_fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd);
        let live_v4 = Ipv4Addr::new(192, 168, 100, 103);

        // Packet 1: reproduces an 8-stale-home-LAN-IP announcement received from live AP fe80::
        let mut ans1 = Vec::new();
        let mut srv1 = vec![0, 0, 0, 0];
        srv1.extend_from_slice(&51284u16.to_be_bytes());
        push_dns_name(&mut srv1, host);
        push_rr(&mut ans1, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv1);
        push_rr(
            &mut ans1,
            host,
            TYPE_AAAA,
            CLASS_IN,
            120,
            &stale_fe80.octets(),
        );
        push_rr(
            &mut ans1,
            host,
            TYPE_AAAA,
            CLASS_IN,
            120,
            &stale_ula.octets(),
        );
        for g in &stale_globals {
            push_rr(&mut ans1, host, TYPE_AAAA, CLASS_IN, 120, &g.octets());
        }
        push_rr(&mut ans1, host, TYPE_A, CLASS_IN, 120, &stale_v4.octets());

        let mut pkt1 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 9, 0, 0, 0, 0];
        pkt1.extend_from_slice(&ans1);
        let peer1 = cache
            .ingest(&pkt1, Some(IpAddr::V6(live_fe80)))
            .expect("peer1 must resolve");
        assert_eq!(peer1.port, 51284);
        // Live AP sender_ip MUST be attempt #1; ULA, 5x global IPv6, and off-subnet IPv4 MUST be dropped!
        assert_eq!(
            peer1.addrs,
            vec![IpAddr::V6(live_fe80), IpAddr::V6(stale_fe80)]
        );

        // Packet 2: RFC 6762 CACHE_FLUSH AAAA + A + SRV port update (51284 -> 51286)
        let mut ans2 = Vec::new();
        let mut srv2 = vec![0, 0, 0, 0];
        srv2.extend_from_slice(&51286u16.to_be_bytes());
        push_dns_name(&mut srv2, host);
        push_rr(&mut ans2, inst, TYPE_SRV, CLASS_IN_FLUSH, 120, &srv2);
        push_rr(
            &mut ans2,
            host,
            TYPE_AAAA,
            CLASS_IN_FLUSH,
            120,
            &live_fe80.octets(),
        );
        push_rr(
            &mut ans2,
            host,
            TYPE_A,
            CLASS_IN_FLUSH,
            120,
            &live_v4.octets(),
        );
        let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0];
        pkt2.extend_from_slice(&ans2);
        let peer2 = cache
            .ingest(&pkt2, Some(IpAddr::V6(live_fe80)))
            .expect("peer2 must resolve");
        assert_eq!(peer2.port, 51286);
        // Stale fe80::14ac MUST be evicted by CACHE_FLUSH, leaving ONLY live wlan0 addresses!
        assert_eq!(
            peer2.addrs,
            vec![IpAddr::V6(live_fe80), IpAddr::V4(live_v4)]
        );

        // Packet 3: TTL=0 goodbye for SRV withdraws peer cleanly!
        let mut ans3 = Vec::new();
        push_rr(&mut ans3, inst, TYPE_SRV, CLASS_IN_FLUSH, 0, &srv2);
        let mut pkt3 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt3.extend_from_slice(&ans3);
        assert!(cache.ingest(&pkt3, Some(IpAddr::V6(live_fe80))).is_none());
    }

    #[test]
    fn mdns_peer_cache_evicts_oldest_at_cap_and_removes_ttl_zero_addrs() {
        let mut cache = MdnsPeerCache::default();
        let inst = "Phone._carplay-ctrl._tcp.local";
        let host = "Phone.local";

        // Insert SRV + 8 distinct link-local addresses without CACHE_FLUSH
        let mut ans = Vec::new();
        let mut srv = vec![0, 0, 0, 0];
        srv.extend_from_slice(&50001u16.to_be_bytes());
        push_dns_name(&mut srv, host);
        push_rr(&mut ans, inst, TYPE_SRV, CLASS_IN, 120, &srv);
        for i in 1u16..=8 {
            let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i);
            push_rr(&mut ans, host, TYPE_AAAA, CLASS_IN, 120, &ip.octets());
        }
        let mut pkt = vec![0, 0, 0x84, 0x00, 0, 0, 0, 9, 0, 0, 0, 0];
        pkt.extend_from_slice(&ans);
        let p1 = cache.ingest(&pkt, None).unwrap();
        assert_eq!(p1.addrs.len(), 8);

        // 9th usable address MUST evict oldest (::1) instead of being dropped!
        let ip9 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
        let mut ans2 = Vec::new();
        push_rr(&mut ans2, host, TYPE_AAAA, CLASS_IN, 120, &ip9.octets());
        let mut pkt2 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt2.extend_from_slice(&ans2);
        let p2 = cache.ingest(&pkt2, None).unwrap();
        assert_eq!(p2.addrs.len(), 8);
        assert_eq!(p2.addrs[0], IpAddr::V6(ip9));
        assert!(
            !p2.addrs
                .contains(&IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
        );

        // TTL=0 on ip9 removes it cleanly
        let mut ans3 = Vec::new();
        push_rr(&mut ans3, host, TYPE_AAAA, CLASS_IN, 0, &ip9.octets());
        let mut pkt3 = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt3.extend_from_slice(&ans3);
        let _ = cache.ingest(&pkt3, None);
        assert!(
            !cache
                .get_host_addrs("phone.local")
                .unwrap()
                .contains(&IpAddr::V6(ip9))
        );
    }

    fn build_nlmsg(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        let total = NLMSG_HDRLEN + payload.len();
        let aligned = (total + 3) & !3;
        let mut out = vec![0u8; aligned];
        out[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        out[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        out[NLMSG_HDRLEN..total].copy_from_slice(payload);
        out
    }

    #[test]
    fn netlink_route_parser_handles_ifaddr_active_neigh_and_malformed_frames() {
        // 1) RTM_NEWADDR on target if_index=2 -> iface_addr_changed=true
        let mut ifa = [0u8; 8];
        ifa[4..8].copy_from_slice(&2u32.to_ne_bytes());
        let w1 = parse_netlink_route_events(&build_nlmsg(RTM_NEWADDR, &ifa), 2);
        assert!(w1.iface_addr_changed);
        assert!(!w1.neighbor_active);

        // Wrong interface (if_index=3) ignored
        let mut ifa_other = [0u8; 8];
        ifa_other[4..8].copy_from_slice(&3u32.to_ne_bytes());
        let w_other = parse_netlink_route_events(&build_nlmsg(RTM_NEWADDR, &ifa_other), 2);
        assert_eq!(w_other, NetlinkRouteWake::default());

        // 2) RTM_NEWNEIGH NUD_REACHABLE(0x02) on if_index=2 -> neighbor_active=true
        let mut ndm_ok = [0u8; 12];
        ndm_ok[4..8].copy_from_slice(&2i32.to_ne_bytes());
        ndm_ok[8..10].copy_from_slice(&0x02u16.to_ne_bytes());
        let w2 = parse_netlink_route_events(&build_nlmsg(RTM_NEWNEIGH, &ndm_ok), 2);
        assert!(!w2.iface_addr_changed);
        assert!(w2.neighbor_active);

        // NUD_STALE(0x04), NUD_DELAY(0x08), NUD_PROBE(0x10), NUD_PERMANENT(0x80),
        // NUD_FAILED(0x20), and NUD_INCOMPLETE(0x01) MUST NOT trigger multicast bursts!
        for non_reachable in [
            0x01u16,
            0x04,
            0x08,
            0x10,
            0x20,
            0x80,
            0x04 | 0x08 | 0x10 | 0x80,
        ] {
            let mut ndm_non_reach = [0u8; 12];
            ndm_non_reach[4..8].copy_from_slice(&2i32.to_ne_bytes());
            ndm_non_reach[8..10].copy_from_slice(&non_reachable.to_ne_bytes());
            assert_eq!(
                parse_netlink_route_events(&build_nlmsg(RTM_NEWNEIGH, &ndm_non_reach), 2),
                NetlinkRouteWake::default(),
                "ndm_state=0x{non_reachable:02x} must not set neighbor_active"
            );
        }

        // 3) Multi-message buffer merges both flags cleanly
        let mut multi = build_nlmsg(RTM_DELADDR, &ifa);
        multi.extend_from_slice(&build_nlmsg(RTM_NEWNEIGH, &ndm_ok));
        let wm = parse_netlink_route_events(&multi, 2);
        assert!(wm.iface_addr_changed);
        assert!(wm.neighbor_active);

        // 4) Zero-length / truncated / target_if_index=0 never panic or loop
        assert_eq!(
            parse_netlink_route_events(&[0u8; 32], 2),
            NetlinkRouteWake::default()
        );
        assert_eq!(
            parse_netlink_route_events(&[0xFF; 16], 2),
            NetlinkRouteWake::default()
        );
        assert_eq!(
            parse_netlink_route_events(&multi, 0),
            NetlinkRouteWake::default()
        );
    }

    #[test]
    fn mdns_discovery_state_bounds_bursts_throttles_neighbor_and_stops_on_peer_discovery() {
        assert_eq!(MDNS_BURST_SCHEDULE_MS, [150, 500]);
        assert_eq!(MDNS_BOOSTED_QUERY_INTERVAL, Duration::from_millis(400));
        assert_eq!(MDNS_STEADY_QUERY_INTERVAL, Duration::from_millis(1500));
        assert_eq!(MDNS_NEIGH_BURST_COOLDOWN, Duration::from_secs(3));
        assert_eq!(MDNS_CTRL_ANNOUNCE_THROTTLE, Duration::from_secs(1));

        let t0 = Instant::now();
        let mut boost_until = Some(t0 + MDNS_BOOST_WINDOW);
        let mut sched = MdnsDiscoveryState::new(t0);

        // 1) Bounded cold-boot burst fires strictly at +150 ms and +500 ms (NOT 50/120/250 ms)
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
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());

        // 2) Boosted steady query interval is 400 ms (low multicast volume + fast join discovery)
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

        // 3) Netlink NUD_REACHABLE neighbor bursts enforce 3,000 ms cooldown
        let t_nl1 = t0 + Duration::from_secs(2);
        assert!(sched.on_neighbor_active(t_nl1, true, &mut boost_until));
        assert_eq!(sched.burst_idx, 0);
        assert!(
            !sched.on_neighbor_active(t_nl1 + Duration::from_millis(2999), true, &mut boost_until),
            "neighbor burst must be throttled for full 3 s cooldown"
        );
        let t_nl2 = t_nl1 + Duration::from_secs(3);
        assert!(sched.on_neighbor_active(t_nl2, true, &mut boost_until));
        assert_eq!(sched.burst_idx, 0);
        assert!(boost_until.is_some());

        // 4) Peer discovery immediately cancels active burst, clears boost_until, throttles
        //    `_airplay._tcp` announce to >= 1,000 ms, and suppresses further Netlink bursts!
        let t_disc = t_nl2 + Duration::from_millis(50);
        assert!(sched.on_ctrl_peer_discovered(t_disc, true, &mut boost_until));
        assert!(sched.ctrl_peer_discovered);
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());
        assert_eq!(boost_until, None);

        // Second sighting 999 ms later MUST NOT re-announce; 1,000 ms later MAY announce once
        assert!(!sched.on_ctrl_peer_discovered(
            t_disc + Duration::from_millis(999),
            true,
            &mut boost_until
        ));
        assert!(sched.on_ctrl_peer_discovered(
            t_disc + Duration::from_secs(1),
            true,
            &mut boost_until
        ));

        // Even well past the 3 s cooldown, Netlink neighbor events MUST NOT re-burst or boost
        // while a `_carplay-ctrl._tcp` peer is already discovered!
        let t_late = t_disc + Duration::from_secs(10);
        assert!(!sched.on_neighbor_active(t_late, true, &mut boost_until));
        assert_eq!(boost_until, None);
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());

        // Steady idle after peer discovery stays quiet for 1,500 ms and never sends boosted announces
        let t_disc2 = t_disc + Duration::from_secs(1);
        assert_eq!(
            sched.poll_periodic(t_disc2 + Duration::from_millis(1499), true, false),
            MdnsPeriodicAction::default()
        );
        assert_eq!(
            sched.poll_periodic(t_disc2 + Duration::from_millis(1500), true, false),
            MdnsPeriodicAction {
                send_announce: false,
                send_ctrl_query: true,
                kind: MdnsPeriodicKind::Steady,
            }
        );

        // 5) clear_cache / trigger / goodbye each reset ctrl_peer_discovered cleanly
        sched.on_clear_cache();
        assert!(!sched.ctrl_peer_discovered);
        assert!(sched.on_neighbor_active(t_late, true, &mut boost_until));
        assert!(boost_until.is_some());

        // Goodbye cancels any in-flight burst and resets ctrl_peer_discovered
        assert!(sched.on_ctrl_peer_discovered(
            t_late + Duration::from_secs(2),
            true,
            &mut boost_until
        ));
        sched.on_goodbye();
        assert!(!sched.ctrl_peer_discovered);
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());

        // Explicit trigger resets ctrl_peer_discovered and re-arms [150, 500] ms burst
        assert!(sched.on_ctrl_peer_discovered(
            t_late + Duration::from_secs(4),
            true,
            &mut boost_until
        ));
        assert!(sched.on_trigger(t_late + Duration::from_secs(5), true));
        assert!(!sched.ctrl_peer_discovered);
        assert_eq!(sched.burst_idx, 0);

        // Non-idle peer sighting (active session or suppression) does not poison discovery state
        boost_until = Some(t_late + Duration::from_secs(17));
        assert!(!sched.on_ctrl_peer_discovered(
            t_late + Duration::from_secs(6),
            false,
            &mut boost_until
        ));
        assert!(!sched.ctrl_peer_discovered);
        assert_eq!(sched.burst_idx, 0);
        assert!(boost_until.is_some());

        // 6) Stale-port (`ECONNREFUSED`) refresh clears ctrl_peer_discovered and emits ONE
        //    rate-limited `_carplay-ctrl._tcp` PTR query (2 s cooldown) without arming a burst
        //    or extending `boost_until`!
        assert_eq!(MDNS_STALE_REFRESH_COOLDOWN, Duration::from_secs(2));
        let t_ref0 = t_late + Duration::from_secs(7);
        assert!(sched.on_ctrl_peer_discovered(t_ref0, true, &mut boost_until));
        assert!(sched.ctrl_peer_discovered);
        assert_eq!(boost_until, None);
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());

        // Non-idle stale refresh is a no-op
        assert!(!sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(10), false));
        assert!(sched.ctrl_peer_discovered);

        // First idle stale refresh fires ONE query, clears ctrl_peer_discovered, keeps burst halted
        assert!(sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(20), true));
        assert!(!sched.ctrl_peer_discovered);
        assert_eq!(sched.burst_idx, MDNS_BURST_SCHEDULE_MS.len());
        assert_eq!(boost_until, None);

        // Second stale refresh inside 2 s cooldown is suppressed (zero multicast flood!)
        assert!(!sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(2019), true));
        // Once 2 s cooldown elapses, a follow-up stale refresh is permitted
        assert!(sched.on_stale_peer_refresh(t_ref0 + Duration::from_millis(2020), true));
    }

    #[test]
    fn mdns_trace_is_strictly_idle_only_capped_at_24_and_resets_per_cycle() {
        let t0 = Instant::now();
        let mut sched = MdnsDiscoveryState::new(t0);
        let mut boost_until = None;

        // 1) Non-idle (!idle) MUST NEVER emit any trace lines and MUST NOT consume budget
        assert!(!sched.allow_trace(false));
        assert_eq!(sched.trace_emitted(), 0);
        assert_eq!(
            sched.on_neighbor_active_outcome(t0, false, &mut boost_until),
            MdnsNeighborOutcome::Busy
        );
        assert_eq!(
            format_mdns_trace_neigh_active(MdnsNeighborOutcome::Busy),
            "ev=neigh_active fired=false reason=busy"
        );

        // 2) Idle neighbor decisions cover ok, cooldown, and discovered cleanly
        assert_eq!(
            sched.on_neighbor_active_outcome(t0, true, &mut boost_until),
            MdnsNeighborOutcome::Fired
        );
        assert_eq!(
            format_mdns_trace_neigh_active(MdnsNeighborOutcome::Fired),
            "ev=neigh_active fired=true reason=ok"
        );
        assert_eq!(
            sched.on_neighbor_active_outcome(
                t0 + Duration::from_millis(500),
                true,
                &mut boost_until
            ),
            MdnsNeighborOutcome::Cooldown
        );
        assert_eq!(
            format_mdns_trace_neigh_active(MdnsNeighborOutcome::Cooldown),
            "ev=neigh_active fired=false reason=cooldown"
        );
        assert!(sched.on_ctrl_peer_discovered(t0 + Duration::from_secs(1), true, &mut boost_until));
        assert_eq!(
            sched.on_neighbor_active_outcome(t0 + Duration::from_secs(5), true, &mut boost_until),
            MdnsNeighborOutcome::Discovered
        );
        assert_eq!(
            format_mdns_trace_neigh_active(MdnsNeighborOutcome::Discovered),
            "ev=neigh_active fired=false reason=discovered"
        );

        // 3) Per-cycle 24-line hard cap enforced; resets cleanly on trigger, clear_cache, goodbye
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

        // 4) Exact wire trace formatters & periodic trace kind filter (Steady omitted!)
        assert_eq!(
            format_mdns_trace_trigger(true, false),
            "ev=trigger v4=true v6=false"
        );
        assert_eq!(
            format_mdns_trace_tx("burst_150", true, true, true, true),
            "ev=tx kind=burst_150 announce=true query=true v4=true v6=true"
        );
        assert_eq!(
            format_mdns_trace_rx_query("v6", true),
            "ev=rx_query ver=v6 uc=true"
        );
        assert_eq!(
            format_mdns_trace_rx_ctrl_peer("v4", 51234, 2, true),
            "ev=rx_ctrl_peer ver=v4 port=51234 addrs=2 announced=true"
        );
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
}
