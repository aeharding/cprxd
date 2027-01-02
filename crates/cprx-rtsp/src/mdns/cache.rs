// SPDX-License-Identifier: GPL-3.0-or-later
//! Stateful multi-packet mDNS peer cache resolving split PTR/SRV/TXT/A/AAAA announcements.

use super::wire::read_dns_name;
use super::{
    CARPLAY_CTRL_SERVICE, CarPlayCtrlPeer, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use cprx_os::socket::normalize_ip;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

struct CachedSrv {
    instance: String,
    port: u16,
    target_host: Option<String>,
    bt_id: Option<String>,
}

struct AddrRecord {
    host_lc: String,
    ip: IpAddr,
    cache_flush: bool,
    is_goodbye: bool,
}

#[derive(Default)]
struct ParsedResponse {
    touched_instance: Option<String>,
    goodbye_instances: Vec<String>,
    target_host: Option<String>,
    port: u16,
    bt_id: Option<String>,
    addrs: Vec<AddrRecord>,
}

fn parse_txt_bt_id(pkt: &[u8], start: usize, end: usize) -> Option<String> {
    let mut pos = start;
    let mut bt_id = None;
    while pos < end {
        let l = usize::from(pkt[pos]);
        pos += 1;
        if pos + l > end {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&pkt[pos..pos + l])
            && let Some(val) = entry.strip_prefix("id=")
        {
            bt_id = Some(val.to_string());
        }
        pos += l;
    }
    bt_id
}

fn parse_response_records(pkt: &[u8], mut off: usize, total_rrs: usize) -> Option<ParsedResponse> {
    let mut parsed = ParsedResponse::default();
    for _ in 0..total_rrs {
        let (name, next) = read_dns_name(pkt, off)?;
        if next.checked_add(10).is_none_or(|e| e > pkt.len()) {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let cache_flush = (rclass & 0x8000) != 0;
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let is_goodbye = ttl == 0;
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > pkt.len() {
            break;
        }
        let rr = RrSlice {
            rtype,
            cache_flush,
            is_goodbye,
            start: rdata_start,
            end: rdata_end,
        };
        ingest_single_rr(&mut parsed, pkt, name, rr)?;
        off = rdata_end;
    }
    Some(parsed)
}

struct RrSlice {
    rtype: u16,
    cache_flush: bool,
    is_goodbye: bool,
    start: usize,
    end: usize,
}

fn ingest_single_rr(
    parsed: &mut ParsedResponse,
    pkt: &[u8],
    name: String,
    rr: RrSlice,
) -> Option<()> {
    let rdlen = rr.end - rr.start;
    match rr.rtype {
        TYPE_PTR if name.eq_ignore_ascii_case(CARPLAY_CTRL_SERVICE) => {
            if let Some((ptr_target, _)) = read_dns_name(pkt, rr.start) {
                if rr.is_goodbye {
                    parsed.goodbye_instances.push(ptr_target);
                } else {
                    parsed.touched_instance = Some(ptr_target);
                }
            }
        }
        TYPE_SRV if rdlen >= 6 && name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) => {
            if rr.is_goodbye {
                parsed.goodbye_instances.push(name);
            } else {
                parsed.touched_instance.get_or_insert_with(|| name.clone());
                parsed.port = u16::from_be_bytes([pkt[rr.start + 4], pkt[rr.start + 5]]);
                if let Some((tgt, _)) = read_dns_name(pkt, rr.start + 6) {
                    parsed.target_host = Some(tgt);
                }
            }
        }
        TYPE_TXT if !rr.is_goodbye && name.to_ascii_lowercase().ends_with(CARPLAY_CTRL_SERVICE) => {
            parsed.touched_instance.get_or_insert_with(|| name.clone());
            if let Some(id) = parse_txt_bt_id(pkt, rr.start, rr.end) {
                parsed.bt_id = Some(id);
            }
        }
        TYPE_A if rdlen == 4 => {
            let ip = IpAddr::V4(Ipv4Addr::new(
                pkt[rr.start],
                pkt[rr.start + 1],
                pkt[rr.start + 2],
                pkt[rr.start + 3],
            ));
            parsed.addrs.push(AddrRecord {
                host_lc: name.to_ascii_lowercase(),
                ip,
                cache_flush: rr.cache_flush,
                is_goodbye: rr.is_goodbye,
            });
        }
        TYPE_AAAA if rdlen == 16 => {
            let octets: [u8; 16] = pkt[rr.start..rr.end].try_into().ok()?;
            parsed.addrs.push(AddrRecord {
                host_lc: name.to_ascii_lowercase(),
                ip: IpAddr::V6(Ipv6Addr::from(octets)),
                cache_flush: rr.cache_flush,
                is_goodbye: rr.is_goodbye,
            });
        }
        _ => {}
    }
    Some(())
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
    #[cfg(target_os = "linux")]
    pub fn clear(&mut self) {
        self.host_addrs.clear();
        self.srv_records.clear();
    }

    pub(super) fn get_host_addrs(&self, host_lc: &str) -> Option<&[IpAddr]> {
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
                let existing = list.remove(pos);
                list.push(existing);
                return;
            }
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
        if let Some(sip) = sender_ip.map(normalize_ip)
            && is_usable_ap_peer_ip(sip, self.local_ipv4)
        {
            out.push(sip);
        }
        for &ip in cached.iter().rev() {
            if is_usable_ap_peer_ip(ip, self.local_ipv4) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    fn apply_addr_records(&mut self, addrs: &[AddrRecord]) -> Vec<String> {
        let mut flushed_families: Vec<(String, bool)> = Vec::new();
        let mut live_addr_hosts: Vec<String> = Vec::new();
        for rec in addrs {
            if rec.is_goodbye {
                self.remove_host_addr(&rec.host_lc, rec.ip);
                continue;
            }
            if !is_usable_ap_peer_ip(rec.ip, self.local_ipv4) {
                continue;
            }
            if rec.cache_flush {
                let key = (rec.host_lc.clone(), rec.ip.is_ipv6());
                if !flushed_families.contains(&key) {
                    self.flush_host_family(&rec.host_lc, rec.ip.is_ipv6());
                    flushed_families.push(key);
                }
            }
            self.insert_host_addr(&rec.host_lc, rec.ip);
            if !live_addr_hosts.contains(&rec.host_lc) {
                live_addr_hosts.push(rec.host_lc.clone());
            }
        }
        live_addr_hosts
    }

    fn upsert_and_resolve_touched(
        &mut self,
        inst: String,
        parsed: &mut ParsedResponse,
        sender_ip: Option<IpAddr>,
    ) -> Option<CarPlayCtrlPeer> {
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
        if parsed.port > 0 {
            self.srv_records[idx].port = parsed.port;
        }
        if parsed.target_host.is_some() {
            self.srv_records[idx].target_host = parsed.target_host.take();
        }
        if parsed.bt_id.is_some() {
            self.srv_records[idx].bt_id = parsed.bt_id.take();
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
            parsed
                .addrs
                .iter()
                .filter(|r| !r.is_goodbye)
                .map(|r| r.ip)
                .collect()
        };
        let resolved = self.build_peer_addrs(&raw_addrs, sender_ip);
        if resolved.is_empty() {
            return None;
        }
        Some(CarPlayCtrlPeer {
            instance: inst,
            bt_id,
            port,
            addrs: resolved,
        })
    }

    fn resolve_cached_srv_for_hosts(
        &self,
        live_addr_hosts: &[String],
        sender_ip: Option<IpAddr>,
    ) -> Option<CarPlayCtrlPeer> {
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
        None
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

        let total_rrs = usize::from(an) + usize::from(ns) + usize::from(ar);
        let mut parsed = parse_response_records(pkt, off, total_rrs)?;

        // Remove any service explicitly withdrawn by TTL=0 (unless re-announced live in this packet).
        for gb in &parsed.goodbye_instances {
            if parsed
                .touched_instance
                .as_deref()
                .is_none_or(|t| !t.eq_ignore_ascii_case(gb))
            {
                self.srv_records
                    .retain(|e| !e.instance.eq_ignore_ascii_case(gb));
            }
        }

        let live_addr_hosts = self.apply_addr_records(&parsed.addrs);
        if let Some(inst) = parsed.touched_instance.take() {
            return self.upsert_and_resolve_touched(inst, &mut parsed, sender_ip);
        }
        if !live_addr_hosts.is_empty() {
            return self.resolve_cached_srv_for_hosts(&live_addr_hosts, sender_ip);
        }
        None
    }
}
