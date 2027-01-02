// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 6762 / RFC 6763 DNS wire packet encoding and query/name decoding helpers.

#[cfg(target_os = "linux")]
use super::CARPLAY_CTRL_SERVICE;
#[cfg(test)]
use super::CarPlayCtrlPeer;
#[cfg(test)]
use super::cache::MdnsPeerCache;
use super::{
    AIRPLAY_SERVICE, CLASS_IN, CLASS_IN_FLUSH, DNSSD_SERVICES_ENUM, MdnsServiceConfig, TYPE_A,
    TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn push_dns_name(out: &mut Vec<u8>, fqdn: &str) {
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

pub(super) fn push_rr(
    out: &mut Vec<u8>,
    name: &str,
    rtype: u16,
    rclass: u16,
    ttl: u32,
    rdata: &[u8],
) {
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
        let rdata = cfg.txt_fields().encode_wire();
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
#[cfg(target_os = "linux")]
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

pub(super) fn read_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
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
#[cfg(test)]
pub fn parse_carplay_ctrl_response(pkt: &[u8]) -> Option<CarPlayCtrlPeer> {
    let mut cache = MdnsPeerCache::default();
    cache.ingest(pkt, None)
}
