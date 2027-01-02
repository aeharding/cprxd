// SPDX-License-Identifier: GPL-3.0-or-later
//! Network interface inspection (`CPRX_IFACE` MAC, IPv4, non-tentative IPv6 `fe80::`, ifindex).

use std::ffi::CString;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Fallback locally-administered MAC used only if sysfs `/sys/class/net/<iface>/address` is unavailable.
pub const DEFAULT_FALLBACK_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Formats a 6-byte MAC address as uppercase colon-separated hex (`AA:BB:CC:DD:EE:FF`).
pub fn format_mac_upper_colon(mac: [u8; 6]) -> String {
    cprx_iap2::bt_cache::format_mac(&mac)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceNetInfo {
    pub iface: String,
    pub if_index: u32,
    pub mac: [u8; 6],
    pub ipv4: Option<Ipv4Addr>,
    pub ipv4_netmask: Option<Ipv4Addr>,
    pub ipv6_link_local: Option<Ipv6Addr>,
}

impl IfaceNetInfo {
    pub fn mac_upper_colon(&self) -> String {
        format_mac_upper_colon(self.mac)
    }

    pub fn ipv4_subnet(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        self.ipv4.map(|ip| {
            (
                ip,
                self.ipv4_netmask.unwrap_or(Ipv4Addr::new(255, 255, 255, 0)),
            )
        })
    }
}

/// Parses `/proc/net/if_inet6` content for a non-tentative (`!(flags & 0x40)`) `fe80::`
/// (`scope == 0x20`) link-local address belonging to `iface`.
pub fn parse_proc_if_inet6(content: &str, iface: &str) -> Option<(Ipv6Addr, u32)> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let hex_ip = parts.next()?;
        let if_idx_hex = parts.next()?;
        let _prefix = parts.next()?;
        let scope_hex = parts.next()?;
        let flags_hex = parts.next()?;
        let name = parts.next()?;
        if name != iface || hex_ip.len() != 32 {
            continue;
        }
        let scope = u8::from_str_radix(scope_hex, 16).ok()?;
        let flags = u8::from_str_radix(flags_hex, 16).ok()?;
        // scope 0x20 = link-local, flag 0x40 = IFA_F_TENTATIVE
        if scope != 0x20 || (flags & 0x40) != 0 {
            continue;
        }
        let if_index = u32::from_str_radix(if_idx_hex, 16).ok()?;
        let mut octets = [0u8; 16];
        for i in 0..16 {
            octets[i] = u8::from_str_radix(&hex_ip[2 * i..2 * i + 2], 16).ok()?;
        }
        return Some((Ipv6Addr::from(octets), if_index));
    }
    None
}

pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    cprx_iap2::bt_cache::parse_mac(s)
}

fn is_safe_iface_name(iface: &str) -> bool {
    !iface.is_empty()
        && !iface.contains('/')
        && !iface.contains('\0')
        && iface != "."
        && iface != ".."
}

/// Parses a non-zero interface index from Linux `/sys/class/net/<iface>/ifindex` content.
pub fn parse_sysfs_ifindex(content: &str) -> Option<u32> {
    content.trim().parse::<u32>().ok().filter(|&idx| idx > 0)
}

/// Lock-free read of an interface's 6-byte hardware MAC from `/sys/class/net/<iface>/address`.
/// Never calls `ioctl(SIOCGIFADDR)` and therefore never blocks on Linux `rtnl_lock()` during
/// concurrent wireless driver `IFF_UP` firmware bring-up.
pub fn read_iface_mac_sysfs(iface: &str) -> Option<[u8; 6]> {
    if !is_safe_iface_name(iface) {
        return None;
    }
    fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .ok()
        .and_then(|s| parse_mac_str(&s))
}

/// Lock-free read of an interface's numeric index from `/sys/class/net/<iface>/ifindex`,
/// falling back to POSIX `if_nametoindex()` only when sysfs is unavailable.
pub fn read_iface_index_sysfs(iface: &str) -> u32 {
    if !is_safe_iface_name(iface) {
        return 0;
    }
    if let Some(idx) = fs::read_to_string(format!("/sys/class/net/{iface}/ifindex"))
        .ok()
        .and_then(|s| parse_sysfs_ifindex(&s))
    {
        return idx;
    }
    CString::new(iface)
        .ok()
        .map(|c| {
            // SAFETY: `c.as_ptr()` is a valid NUL-terminated C string for `if_nametoindex(3)`.
            unsafe { libc::if_nametoindex(c.as_ptr()) }
        })
        .unwrap_or(0)
}

pub fn query_iface(iface: &str) -> IfaceNetInfo {
    let if_index = read_iface_index_sysfs(iface);
    let mac = read_iface_mac_sysfs(iface).unwrap_or(DEFAULT_FALLBACK_MAC);

    let ipv6_link_local = fs::read_to_string("/proc/net/if_inet6")
        .ok()
        .and_then(|s| parse_proc_if_inet6(&s, iface))
        .map(|(ip, _)| ip);

    let (ipv4, ipv4_netmask) = query_iface_ipv4(iface);

    IfaceNetInfo {
        iface: iface.to_string(),
        if_index,
        mac,
        ipv4,
        ipv4_netmask,
        ipv6_link_local,
    }
}

#[cfg(target_os = "linux")]
fn query_iface_ipv4(iface: &str) -> (Option<Ipv4Addr>, Option<Ipv4Addr>) {
    if iface.len() >= libc::IFNAMSIZ {
        return (None, None);
    }
    // SAFETY: `libc::socket` takes integer constants and returns a fresh fd or `-1`.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return (None, None);
    }
    // SAFETY: `libc::ifreq` is a C POD union struct where all-zeros is a valid initial state.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (i, &b) in iface.as_bytes().iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    // SAFETY: `fd` is an open `AF_INET` socket and `&mut ifr` is a valid initialized `ifreq`.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFADDR as _, &mut ifr) };
    let ip = if rc >= 0 {
        // SAFETY: `SIOCGIFADDR` succeeded on an `AF_INET` socket, populating `ifru_addr` with a `sockaddr_in`.
        let sa = unsafe { &*(&raw const ifr.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>() };
        Some(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
    } else {
        None
    };

    let mask = if ip.is_some() {
        // SAFETY: `libc::ifreq` is a C POD union struct where all-zeros is a valid initial state.
        let mut ifr_mask: libc::ifreq = unsafe { std::mem::zeroed() };
        for (i, &b) in iface.as_bytes().iter().enumerate() {
            ifr_mask.ifr_name[i] = b as libc::c_char;
        }
        // SAFETY: `fd` is an open `AF_INET` socket and `&mut ifr_mask` is a valid initialized `ifreq`.
        let rc_m = unsafe { libc::ioctl(fd, libc::SIOCGIFNETMASK as _, &mut ifr_mask) };
        if rc_m >= 0 {
            // SAFETY: `SIOCGIFNETMASK` succeeded on an `AF_INET` socket, populating `ifru_addr` with a `sockaddr_in`.
            let sa =
                unsafe { &*(&raw const ifr_mask.ifr_ifru.ifru_addr).cast::<libc::sockaddr_in>() };
            Some(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
        } else {
            None
        }
    } else {
        None
    };

    // SAFETY: `fd` was opened in this function and is closed once before returning.
    unsafe {
        libc::close(fd);
    }
    (ip, mask)
}

#[cfg(not(target_os = "linux"))]
fn query_iface_ipv4(_iface: &str) -> (Option<Ipv4Addr>, Option<Ipv4Addr>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_non_tentative_link_local_from_proc_if_inet6() {
        let sample = "\
00000000000000000000000000000001 01 80 10 80 lo
fe80000000000000021122fffe334456 03 40 20 c0 wlan0
fe80000000000000021122fffe334457 04 40 20 80 wlan1
";
        // wlan0 has IFA_F_TENTATIVE (0x40) set -> rejected!
        assert!(parse_proc_if_inet6(sample, "wlan0").is_none());
        // wlan1 has 0x80 (permanent, non-tentative) -> accepted!
        let (ip, idx) = parse_proc_if_inet6(sample, "wlan1").unwrap();
        assert_eq!(idx, 4);
        assert_eq!(ip.segments()[0], 0xfe80);
        assert_eq!(ip.segments()[7], 0x4457);
    }

    #[test]
    fn parses_sysfs_mac_and_ifindex_and_rejects_invalid_inputs() {
        assert_eq!(
            parse_mac_str("02:11:22:aa:bb:cc\n"),
            Some([0x02, 0x11, 0x22, 0xAA, 0xBB, 0xCC])
        );
        assert_eq!(
            format_mac_upper_colon([0x02, 0x11, 0x22, 0xAA, 0xBB, 0xCC]),
            "02:11:22:AA:BB:CC"
        );
        assert_eq!(parse_mac_str("02:11:22:aa:bb"), None);
        assert_eq!(parse_mac_str("zz:11:22:aa:bb:cc"), None);

        assert_eq!(parse_sysfs_ifindex("3\n"), Some(3));
        assert_eq!(parse_sysfs_ifindex(" 12 \r\n"), Some(12));
        assert_eq!(parse_sysfs_ifindex("0\n"), None);
        assert_eq!(parse_sysfs_ifindex("-1\n"), None);
        assert_eq!(parse_sysfs_ifindex(""), None);
        assert_eq!(parse_sysfs_ifindex("abc"), None);

        assert_eq!(read_iface_mac_sysfs(""), None);
        assert_eq!(read_iface_mac_sysfs("../etc"), None);
        assert_eq!(read_iface_index_sysfs(""), 0);
        assert_eq!(read_iface_index_sysfs("../etc"), 0);
    }
}
