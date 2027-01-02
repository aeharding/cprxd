// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RFC 6762 / RFC 6763 mDNS responder (`_airplay._tcp.local.`) and
//! `_carplay-ctrl._tcp.local.` browser (`docs/WIRE_SPEC.md` §6).

#[cfg(any(target_os = "linux", test))]
mod cache;
#[cfg(target_os = "linux")]
mod control;
#[cfg(any(target_os = "linux", test))]
mod discovery;
#[cfg(any(target_os = "linux", test))]
mod netlink;
#[cfg(target_os = "linux")]
mod responder;
#[cfg(target_os = "linux")]
mod sockets;
#[cfg(test)]
mod tests;
#[cfg(any(target_os = "linux", test))]
mod wire;

use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(test)]
pub(crate) use cache::MdnsPeerCache;
#[cfg(target_os = "linux")]
pub use control::MdnsControl;
#[cfg(test)]
pub(crate) use discovery::{
    MDNS_BOOST_WINDOW, MDNS_BOOSTED_QUERY_INTERVAL, MDNS_BURST_SCHEDULE_MS,
    MDNS_CTRL_ANNOUNCE_THROTTLE, MDNS_NEIGH_BOOST_WINDOW, MDNS_NEIGH_BURST_COOLDOWN,
    MDNS_STALE_REFRESH_COOLDOWN, MDNS_STEADY_QUERY_INTERVAL, MDNS_TRACE_MAX_PER_CYCLE,
    MdnsDiscoveryMode, MdnsDiscoveryState, MdnsIfaceRefreshPlan, MdnsNeighborOutcome,
    MdnsPeriodicAction, MdnsPeriodicKind, MdnsSocketAction, mdns_addr_refresh_interval,
    mdns_next_poll_timeout_ms, plan_mdns_iface_refresh,
};
#[cfg(test)]
pub(crate) use netlink::{NetlinkRouteWake, parse_netlink_route_events};
#[cfg(target_os = "linux")]
pub use responder::spawn_mdns_responder;
#[cfg(test)]
pub(crate) use wire::{build_airplay_response, parse_carplay_ctrl_response, parse_relevant_query};

#[cfg(target_os = "linux")]
pub(crate) const MDNS_PORT: u16 = 5353;
#[cfg(target_os = "linux")]
pub(crate) const MDNS_MCAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
#[cfg(target_os = "linux")]
pub(crate) const MDNS_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

#[cfg(any(target_os = "linux", test))]
pub(crate) const TYPE_A: u16 = 1;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TYPE_PTR: u16 = 12;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TYPE_TXT: u16 = 16;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TYPE_AAAA: u16 = 28;
#[cfg(any(target_os = "linux", test))]
pub(crate) const TYPE_SRV: u16 = 33;

#[cfg(any(target_os = "linux", test))]
pub(crate) const CLASS_IN: u16 = 1;
#[cfg(any(target_os = "linux", test))]
pub(crate) const CLASS_IN_FLUSH: u16 = 0x8001;

pub(crate) const AIRPLAY_SERVICE: &str = "_airplay._tcp.local";
#[cfg(any(target_os = "linux", test))]
pub(crate) const CARPLAY_CTRL_SERVICE: &str = "_carplay-ctrl._tcp.local";
#[cfg(any(target_os = "linux", test))]
pub(crate) const DNSSD_SERVICES_ENUM: &str = "_services._dns-sd._udp.local";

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
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn txt_fields(&self) -> crate::info::AirPlayTxtFields<'_> {
        crate::info::AirPlayTxtFields {
            device_id_mac: &self.device_id_mac,
            features: self.features,
            status_flags: self.flags,
            model: &self.model,
            pi_uuid: &self.pi_uuid,
            pk_hex: &self.pk_hex,
            protocol_version: &self.protovers,
            source_version: &self.srcvers,
        }
    }

    #[cfg(test)]
    pub(crate) fn features_txt_value(&self) -> String {
        crate::info::format_airplay_features(self.features)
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
