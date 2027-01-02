// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounds-checked Linux `NETLINK_ROUTE` parser for fast interface-address and neighbor wakeups.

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
    #[cfg(target_os = "linux")]
    pub fn merge(&mut self, other: Self) {
        self.iface_addr_changed |= other.iface_addr_changed;
        self.neighbor_active |= other.neighbor_active;
    }
}

pub(super) const NLMSG_HDRLEN: usize = 16;
pub(super) const RTM_NEWADDR: u16 = 20;
pub(super) const RTM_DELADDR: u16 = 21;
pub(super) const RTM_NEWNEIGH: u16 = 28;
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
