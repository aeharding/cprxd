// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-IP health state machine (`PeerIpHealth`), address ordering, and `PeerRecord` lifecycle
//! for `_carplay-ctrl._tcp` invites.

use super::{INVITE_OK_COOLDOWN, invite_error_backoff};
use crate::mdns::CarPlayCtrlPeer;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

pub(super) const MAX_TRACKED_FAILED_IPS: usize = 16;

/// Mutually exclusive per-port health classification for a candidate peer IP address.
///
/// An IP that is absent from `PeerIpHealthMap` is implicitly fresh (untried on the current port).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIpHealth {
    /// Most recent `HTTP 200 OK` winner on this port (at most one per peer record).
    Preferred,
    /// Timed out or failed mid-request; kept behind fresh candidates on retries.
    Demoted,
    /// Failed with `ENETUNREACH` / `EHOSTUNREACH`; excluded on this port.
    Unreachable,
    /// Failed with `ECONNREFUSED`; excluded on this port (and arms stale-port eviction if all fail).
    Refused,
}

impl PeerIpHealth {
    /// Returns `true` when this IP must not be dialed again on the current SRV port.
    pub const fn is_excluded(self) -> bool {
        matches!(self, Self::Unreachable | Self::Refused)
    }
}

/// Single source of truth for per-port IP health classifications.
///
/// Guarantees at most one `PeerIpHealth` variant per IP address, at most one `Preferred` IP across
/// the entire map, and a bounded FIFO cap (`MAX_TRACKED_FAILED_IPS`) per failure category.
#[derive(Debug, Default, Clone)]
pub(super) struct PeerIpHealthMap {
    entries: Vec<(IpAddr, PeerIpHealth)>,
}

impl PeerIpHealthMap {
    pub(super) fn get(&self, ip: IpAddr) -> Option<PeerIpHealth> {
        self.entries
            .iter()
            .find_map(|&(entry_ip, health)| (entry_ip == ip).then_some(health))
    }

    pub(super) fn is_excluded(&self, ip: IpAddr) -> bool {
        self.get(ip).is_some_and(PeerIpHealth::is_excluded)
    }

    pub(super) fn is_fresh_or_preferred(&self, ip: IpAddr) -> bool {
        matches!(self.get(ip), None | Some(PeerIpHealth::Preferred))
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(super) fn mark_preferred(&mut self, ip: IpAddr) {
        self.entries
            .retain(|&(entry_ip, health)| entry_ip != ip && health != PeerIpHealth::Preferred);
        self.entries.push((ip, PeerIpHealth::Preferred));
    }

    pub(super) fn mark_demoted(&mut self, ip: IpAddr) {
        if self.is_excluded(ip) {
            return;
        }
        self.set_bounded(ip, PeerIpHealth::Demoted);
    }

    pub(super) fn mark_unreachable(&mut self, ip: IpAddr) {
        self.set_bounded(ip, PeerIpHealth::Unreachable);
    }

    pub(super) fn mark_refused(&mut self, ip: IpAddr) {
        self.set_bounded(ip, PeerIpHealth::Refused);
    }

    fn set_bounded(&mut self, ip: IpAddr, health: PeerIpHealth) {
        if self.get(ip) == Some(health) {
            return;
        }
        self.entries.retain(|&(entry_ip, _)| entry_ip != ip);
        while self.entries.iter().filter(|&&(_, h)| h == health).count() >= MAX_TRACKED_FAILED_IPS {
            if let Some(pos) = self.entries.iter().position(|&(_, h)| h == health) {
                self.entries.remove(pos);
            }
        }
        self.entries.push((ip, health));
    }

    #[cfg(test)]
    pub(super) fn preferred_ip(&self) -> Option<IpAddr> {
        self.entries
            .iter()
            .find_map(|&(ip, health)| (health == PeerIpHealth::Preferred).then_some(ip))
    }

    #[cfg(test)]
    pub(super) fn ips_with(&self, target: PeerIpHealth) -> Vec<IpAddr> {
        self.entries
            .iter()
            .filter_map(|&(ip, health)| (health == target).then_some(ip))
            .collect()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum AddrFamilyRank {
    Ipv4 = 0,
    Ipv6LinkLocal = 1,
    Ipv6Loopback = 2,
}

pub(super) fn classify_usable_addr(
    ip: IpAddr,
    port: u16,
    if_index: u32,
) -> Option<(AddrFamilyRank, SocketAddr)> {
    match ip {
        IpAddr::V4(v4) => Some((AddrFamilyRank::Ipv4, SocketAddr::new(IpAddr::V4(v4), port))),
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                Some((
                    AddrFamilyRank::Ipv6LinkLocal,
                    SocketAddr::V6(SocketAddrV6::new(v6, port, 0, if_index)),
                ))
            } else if v6.is_loopback() {
                Some((
                    AddrFamilyRank::Ipv6Loopback,
                    SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)),
                ))
            } else {
                None
            }
        }
    }
}

fn order_addrs_by_health(
    peer: &CarPlayCtrlPeer,
    if_index: u32,
    mut health_of: impl FnMut(IpAddr) -> Option<PeerIpHealth>,
) -> Vec<SocketAddr> {
    let mut seen: Vec<IpAddr> = Vec::with_capacity(peer.addrs.len());
    let mut ranked: Vec<((u8, u8, usize), SocketAddr)> = Vec::with_capacity(peer.addrs.len());

    for (orig_idx, &ip) in peer.addrs.iter().enumerate() {
        if seen.contains(&ip) {
            continue;
        }
        let health = health_of(ip);
        if health.is_some_and(PeerIpHealth::is_excluded) {
            continue;
        }
        seen.push(ip);
        let Some((family_rank, sa)) = classify_usable_addr(ip, peer.port, if_index) else {
            continue;
        };
        let (tier, fam) = match health {
            Some(PeerIpHealth::Preferred) => (0u8, 0u8),
            None => (1u8, family_rank as u8),
            Some(PeerIpHealth::Demoted) => (2u8, family_rank as u8),
            Some(PeerIpHealth::Unreachable | PeerIpHealth::Refused) => continue,
        };
        ranked.push(((tier, fam, orig_idx), sa));
    }

    ranked.sort_by_key(|(key, _)| *key);
    ranked.into_iter().map(|(_, sa)| sa).collect()
}

/// Orders resolved peer IP addresses while preserving sticky `preferred_ip` (last `200 OK`),
/// sticky `demoted_ips` (previously timed-out/failed candidates pushed strictly behind fresh
/// candidates), and omitting `unreachable_ips` (`ENETUNREACH`/`EHOSTUNREACH` on this port).
#[cfg(test)]
pub(crate) fn ordered_peer_addrs(
    peer: &CarPlayCtrlPeer,
    if_index: u32,
    preferred_ip: Option<IpAddr>,
    demoted_ips: &[IpAddr],
    unreachable_ips: &[IpAddr],
) -> Vec<SocketAddr> {
    order_addrs_by_health(peer, if_index, |ip| {
        if unreachable_ips.contains(&ip) {
            Some(PeerIpHealth::Unreachable)
        } else if demoted_ips.contains(&ip) {
            Some(PeerIpHealth::Demoted)
        } else if preferred_ip == Some(ip) {
            Some(PeerIpHealth::Preferred)
        } else {
            None
        }
    })
}

/// Orders resolved peer IP addresses: IPv4 first, then IPv6 `fe80::` link-local, then IPv6
/// loopback (tests), dropping non-link-local global/ULA IPv6 addresses.
#[cfg(test)]
pub(crate) fn prioritized_peer_addrs(peer: &CarPlayCtrlPeer, if_index: u32) -> Vec<SocketAddr> {
    ordered_peer_addrs(peer, if_index, None, &[], &[])
}

#[derive(Default)]
pub(super) struct AttemptOutcome {
    pub(super) succeeded_ip: Option<IpAddr>,
    pub(super) connected_any: bool,
    pub(super) got_200: bool,
    pub(super) unreachable_ips: Vec<IpAddr>,
    pub(super) refused_ips: Vec<IpAddr>,
    pub(super) failed_ips: Vec<IpAddr>,
    pub(super) aborted_by_state: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct RecordOutcome {
    pub(super) remove_key: bool,
    pub(super) stale_port_evicted: bool,
}

pub(super) struct PeerRecord {
    pub(super) peer: CarPlayCtrlPeer,
    pub(super) last_seen: Instant,
    pub(super) next_try: Instant,
    pub(super) consecutive_errors: u8,
    pub(super) ip_health: PeerIpHealthMap,
    pub(super) stale_since: Option<Instant>,
    pub(super) last_invite_ok_at: Option<Instant>,
}

impl PeerRecord {
    pub(super) fn new(peer: CarPlayCtrlPeer, now: Instant) -> Self {
        Self {
            peer,
            last_seen: now,
            next_try: now,
            consecutive_errors: 0,
            ip_health: PeerIpHealthMap::default(),
            stale_since: None,
            last_invite_ok_at: None,
        }
    }

    pub(super) fn candidates(&self, if_index: u32) -> Vec<SocketAddr> {
        order_addrs_by_health(&self.peer, if_index, |ip| self.ip_health.get(ip))
    }

    pub(super) fn has_usable_remaining_addr(&self) -> bool {
        self.peer.addrs.iter().any(|&ip| {
            classify_usable_addr(ip, self.peer.port, 0).is_some() && !self.ip_health.is_excluded(ip)
        })
    }

    pub(super) fn on_refresh(&mut self, peer: CarPlayCtrlPeer, now: Instant) {
        self.last_seen = now;
        if self.peer.port != peer.port {
            // Fresh SRV port = brand-new `_carplay-ctrl._tcp` listener; reset per-port history.
            self.peer = peer;
            self.ip_health.clear();
            self.stale_since = None;
            self.last_invite_ok_at = None;
            self.consecutive_errors = 0;
            self.next_try = now;
            return;
        }
        let has_fresh_non_demoted = peer.addrs.iter().any(|&ip| {
            classify_usable_addr(ip, peer.port, 0).is_some()
                && !self.peer.addrs.contains(&ip)
                && self.ip_health.is_fresh_or_preferred(ip)
        });
        self.peer = peer;
        self.peer
            .addrs
            .retain(|&ip| !self.ip_health.is_excluded(ip));
        if self.has_usable_remaining_addr() {
            self.stale_since = None;
        }
        let recently_invited_ok = self
            .last_invite_ok_at
            .is_some_and(|t| now.saturating_duration_since(t) < INVITE_OK_COOLDOWN);
        if has_fresh_non_demoted && !recently_invited_ok {
            // Newly discovered working candidate (e.g. DHCP IPv4 arriving after `fe80::` timed out):
            // wake immediately while preserving demoted IPs so the fresh candidate is tried first.
            self.next_try = now;
            self.consecutive_errors = 0;
        }
    }

    /// Applies the outcome of one invite pass for `outcome.attempted_port`.
    ///
    /// - When all candidates on this port failed with `ENETUNREACH`/`EHOSTUNREACH` (no refusals),
    ///   signals `remove_key = true` so the dead entry is dropped immediately.
    /// - When all reachable candidates failed with `ECONNREFUSED` (no timeouts/connect successes),
    ///   evicts all refused candidates on this port, arms a bounded `STALE_PORT_TOMBSTONE_TTL`
    ///   tombstone so stale mDNS echoes of the closed ephemeral port cannot re-trigger retries,
    ///   and signals `stale_port_evicted = true` so the caller can issue one rate-limited mDNS
    ///   browse query for the peer's new ephemeral port.
    pub(super) fn record_attempt_outcome(
        &mut self,
        attempted_port: u16,
        outcome: &AttemptOutcome,
        now: Instant,
    ) -> RecordOutcome {
        if self.peer.port != attempted_port {
            return RecordOutcome::default();
        }
        for &ip in &outcome.unreachable_ips {
            self.ip_health.mark_unreachable(ip);
        }
        for &ip in &outcome.refused_ips {
            self.ip_health.mark_refused(ip);
        }
        if !outcome.unreachable_ips.is_empty() || !outcome.refused_ips.is_empty() {
            self.peer
                .addrs
                .retain(|&ip| !self.ip_health.is_excluded(ip));
        }
        for &ip in &outcome.failed_ips {
            self.ip_health.mark_demoted(ip);
        }
        if let Some(ok_ip) = outcome.succeeded_ip {
            self.ip_health.mark_preferred(ok_ip);
            self.stale_since = None;
            if let Some(pos) = self.peer.addrs.iter().position(|&ip| ip == ok_ip) {
                let ip = self.peer.addrs.remove(pos);
                self.peer.addrs.insert(0, ip);
            }
        }

        if !self.has_usable_remaining_addr() {
            let all_refused = !outcome.aborted_by_state
                && !outcome.connected_any
                && outcome.failed_ips.is_empty()
                && !outcome.refused_ips.is_empty();
            if all_refused {
                self.stale_since = Some(now);
                return RecordOutcome {
                    remove_key: false,
                    stale_port_evicted: true,
                };
            }
            return RecordOutcome {
                remove_key: true,
                stale_port_evicted: false,
            };
        }
        if outcome.got_200 {
            self.consecutive_errors = 0;
            self.last_invite_ok_at = Some(now);
            self.next_try = now + INVITE_OK_COOLDOWN;
        } else if outcome.aborted_by_state {
            self.next_try = now + Duration::from_millis(200);
        } else {
            let delay = invite_error_backoff(self.consecutive_errors);
            self.consecutive_errors = self.consecutive_errors.saturating_add(1);
            self.next_try = now + delay;
        }
        RecordOutcome::default()
    }
}
