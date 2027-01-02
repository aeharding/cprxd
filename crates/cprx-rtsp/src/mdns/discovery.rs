// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed `MdnsDiscoveryMode` state machine, burst/throttle scheduling, and trace formatters.

use crate::netinfo::IfaceNetInfo;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Bounded peer-triggered / post-handoff mDNS announce+query burst offsets after `t = 0` (`[150, 500]` ms).
/// Combined with `t = 0`, emits at most 3 bursts (`<= 12` dual-stack packets) in the first 500 ms.
pub const MDNS_BURST_SCHEDULE_MS: [u64; 2] = [150, 500];
/// Discovery boost window armed on explicit `boost_discovery()` triggers (e.g. BT handoff / reconnect).
pub const MDNS_BOOST_WINDOW: Duration = Duration::from_secs(12);
/// Shorter boost window armed by an idle `NUD_REACHABLE` Netlink neighbor event or peer mDNS query prior to discovery.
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

/// Typed discovery phase for `cprx-mdns`, making mutually exclusive states explicit at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsDiscoveryMode {
    /// Empty-AP / post-burst calm idle (`1,500 ms` steady PTR browse, or `400 ms` while boosted).
    Calm,
    /// Bounded `[150, 500]` ms announce+query burst armed by `trigger`, Netlink `NUD_REACHABLE`,
    /// or incoming peer mDNS query (`next_idx < MDNS_BURST_SCHEDULE_MS.len()`).
    Bursting { origin: Instant, next_idx: usize },
    /// Idle `_carplay-ctrl._tcp` peer discovered: bursts halted and Netlink/query re-bursts
    /// suppressed until reset by cache clear, explicit trigger, goodbye, or stale-port refresh.
    PeerDiscovered,
}

/// Deterministic mDNS discovery burst/throttle state machine for `cprx-mdns`.
///
/// Prevents multicast TX-queue saturation and empty-AP 2.4 GHz radio contention during Bluetooth
/// paging while preserving immediate peer discovery:
/// - starts in [`MdnsDiscoveryMode::Calm`] on interface bring-up (zero unsolicited `[150, 500]` ms
///   or `400 ms` boosted storm until an actual peer signal arrives via `trigger`, Netlink
///   `NUD_REACHABLE`, or incoming peer mDNS query),
/// - limits peer-triggered / handoff bursts to `[150, 500]` ms and boosted queries to `400 ms`,
/// - throttles Netlink `NUD_REACHABLE` and incoming peer-query bursts to `>= 3 s`,
/// - immediately transitions to [`MdnsDiscoveryMode::PeerDiscovered`] and clears `boost_until`
///   once a `_carplay-ctrl._tcp` peer is resolved while idle, and
/// - throttles peer-triggered `_airplay._tcp` announcements to `>= 1 s`.
#[derive(Debug)]
pub struct MdnsDiscoveryState {
    mode: MdnsDiscoveryMode,
    last_neigh_burst: Option<Instant>,
    last_peer_query_boost: Option<Instant>,
    last_ctrl_announce: Option<Instant>,
    last_stale_refresh: Option<Instant>,
    last_ctrl_query: Instant,
    trace_emitted: u8,
}

impl MdnsDiscoveryState {
    pub fn new(now: Instant) -> Self {
        Self {
            mode: MdnsDiscoveryMode::Calm,
            last_neigh_burst: None,
            last_peer_query_boost: None,
            last_ctrl_announce: None,
            last_stale_refresh: None,
            last_ctrl_query: now,
            trace_emitted: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn mode(&self) -> MdnsDiscoveryMode {
        self.mode
    }

    #[cfg(test)]
    pub(crate) fn ctrl_peer_discovered(&self) -> bool {
        matches!(self.mode, MdnsDiscoveryMode::PeerDiscovered)
    }

    #[cfg(test)]
    pub(crate) fn burst_idx(&self) -> usize {
        match self.mode {
            MdnsDiscoveryMode::Bursting { next_idx, .. } => next_idx,
            MdnsDiscoveryMode::Calm | MdnsDiscoveryMode::PeerDiscovered => {
                MDNS_BURST_SCHEDULE_MS.len()
            }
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

    #[cfg(test)]
    pub(crate) fn trace_emitted(&self) -> u8 {
        self.trace_emitted
    }

    pub fn on_clear_cache(&mut self) {
        if matches!(self.mode, MdnsDiscoveryMode::PeerDiscovered) {
            self.mode = MdnsDiscoveryMode::Calm;
        }
        self.trace_emitted = 0;
    }

    pub fn on_goodbye(&mut self) {
        self.mode = MdnsDiscoveryMode::Calm;
        self.trace_emitted = 0;
    }

    /// Resets discovery state for a fresh boost burst. Returns `true` if caller should emit an
    /// immediate `t = 0` announce + `_carplay-ctrl` query (`idle == true`).
    pub fn on_trigger(&mut self, now: Instant, idle: bool) -> bool {
        self.mode = MdnsDiscoveryMode::Bursting {
            origin: now,
            next_idx: 0,
        };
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
    /// Exits `PeerDiscovered` -> `Calm` so the peer's fresh ephemeral port is accepted cleanly,
    /// and returns `true` iff caller should emit ONE rate-limited `_carplay-ctrl._tcp` PTR browse
    /// query (`>= MDNS_STALE_REFRESH_COOLDOWN` = `2 s`, never arming a multi-packet burst or
    /// extending `boost_until`).
    pub fn on_stale_peer_refresh(&mut self, now: Instant, idle: bool) -> bool {
        if !idle {
            return false;
        }
        if matches!(self.mode, MdnsDiscoveryMode::PeerDiscovered) {
            self.mode = MdnsDiscoveryMode::Calm;
        }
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
        if matches!(self.mode, MdnsDiscoveryMode::PeerDiscovered) {
            return MdnsNeighborOutcome::Discovered;
        }
        if self
            .last_neigh_burst
            .is_some_and(|t| now.saturating_duration_since(t) < MDNS_NEIGH_BURST_COOLDOWN)
        {
            return MdnsNeighborOutcome::Cooldown;
        }
        self.last_neigh_burst = Some(now);
        self.mode = MdnsDiscoveryMode::Bursting {
            origin: now,
            next_idx: 0,
        };
        let min_until = now + MDNS_NEIGH_BOOST_WINDOW;
        if boost_until.is_none_or(|u| u < min_until) {
            *boost_until = Some(min_until);
        }
        self.last_ctrl_query = now;
        MdnsNeighborOutcome::Fired
    }

    /// Handles a Netlink `RTM_NEWNEIGH` (`NUD_REACHABLE`) event. Returns `true` if caller should
    /// emit an immediate announce + `_carplay-ctrl` query and run the bounded burst schedule.
    #[cfg(test)]
    pub fn on_neighbor_active(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> bool {
        self.on_neighbor_active_outcome(now, idle, boost_until)
            .fired()
    }

    /// Handles an incoming relevant mDNS query (`rx_query`) from a peer on the subnet (supporting
    /// direct Wi-Fi-without-BT and wired USB/Ethernet discovery even before Netlink `NUD_REACHABLE`).
    pub fn on_peer_query(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> bool {
        if !idle || matches!(self.mode, MdnsDiscoveryMode::PeerDiscovered) {
            return false;
        }
        if boost_until.is_some_and(|u| now < u) {
            return false;
        }
        if self
            .last_peer_query_boost
            .is_some_and(|t| now.saturating_duration_since(t) < MDNS_NEIGH_BURST_COOLDOWN)
        {
            return false;
        }
        self.last_peer_query_boost = Some(now);
        self.mode = MdnsDiscoveryMode::Bursting {
            origin: now,
            next_idx: 0,
        };
        let min_until = now + MDNS_NEIGH_BOOST_WINDOW;
        if boost_until.is_none_or(|u| u < min_until) {
            *boost_until = Some(min_until);
        }
        self.last_ctrl_query = now;
        true
    }

    /// Records that `peer_cache.ingest()` resolved a `_carplay-ctrl._tcp` peer.
    ///
    /// When `idle == false`, this is a no-op so stray packets never poison discovery state.
    /// When `idle == true`, transitions to [`MdnsDiscoveryMode::PeerDiscovered`], clears
    /// `boost_until`, resets the steady query interval, and returns `true` iff caller should
    /// send one immediate `_airplay._tcp` announce (throttled `>= 1 s`).
    pub fn on_ctrl_peer_discovered(
        &mut self,
        now: Instant,
        idle: bool,
        boost_until: &mut Option<Instant>,
    ) -> bool {
        if !idle {
            return false;
        }
        self.mode = MdnsDiscoveryMode::PeerDiscovered;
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

    /// Returns the exact duration until the next periodic burst or query action becomes due
    /// when `idle == true`, or `None` when non-idle (no periodic discovery transmissions).
    pub(crate) fn next_periodic_delay(
        &self,
        now: Instant,
        idle: bool,
        boosted: bool,
    ) -> Option<Duration> {
        if !idle {
            return None;
        }
        let query_iv = if boosted {
            MDNS_BOOSTED_QUERY_INTERVAL
        } else {
            MDNS_STEADY_QUERY_INTERVAL
        };
        let mut next_at = self.last_ctrl_query + query_iv;
        if let MdnsDiscoveryMode::Bursting { origin, next_idx } = self.mode {
            let burst_at = origin + Duration::from_millis(MDNS_BURST_SCHEDULE_MS[next_idx]);
            if burst_at < next_at {
                next_at = burst_at;
            }
        }
        Some(next_at.saturating_duration_since(now))
    }

    /// Evaluates periodic burst and steady query timers.
    pub fn poll_periodic(&mut self, now: Instant, idle: bool, boosted: bool) -> MdnsPeriodicAction {
        if !idle {
            return MdnsPeriodicAction::default();
        }
        if let MdnsDiscoveryMode::Bursting { origin, next_idx } = self.mode
            && now.saturating_duration_since(origin)
                >= Duration::from_millis(MDNS_BURST_SCHEDULE_MS[next_idx])
        {
            let kind = match next_idx {
                0 => MdnsPeriodicKind::Burst150,
                _ => MdnsPeriodicKind::Burst500,
            };
            self.mode = if next_idx + 1 < MDNS_BURST_SCHEDULE_MS.len() {
                MdnsDiscoveryMode::Bursting {
                    origin,
                    next_idx: next_idx + 1,
                }
            } else {
                MdnsDiscoveryMode::Calm
            };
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

/// Computes the exact event-driven `poll(2)` timeout (in ms) for the mDNS/Netlink event loop
/// from the earliest pending discovery burst/query deadline and interface address refresh cadence.
///
/// Because control actions (`MdnsControl`), UDP packets, and Netlink neighbor/address updates all
/// wake `poll(2)` immediately, idle loops sleep cleanly until the next real timer deadline instead
/// of spinning at 10–40 Hz.
pub(crate) fn mdns_next_poll_timeout_ms(
    periodic_delay: Option<Duration>,
    addr_refresh_delay: Duration,
    reannounce_delay: Option<Duration>,
) -> i32 {
    let mut wait = addr_refresh_delay;
    if let Some(d) = periodic_delay {
        wait = wait.min(d);
    }
    if let Some(d) = reannounce_delay {
        wait = wait.min(d);
    }
    if wait.is_zero() {
        return 0;
    }
    let ms = wait.as_nanos().saturating_add(999_999) / 1_000_000;
    ms.min(libc::c_int::MAX as u128) as i32
}

/// Computes the periodic `query_iface()` fallback refresh cadence.
///
/// Uses `50 ms` only while IPv4 is still missing. Once IPv4 is present, stays at `1 s` even on
/// IPv4-only interfaces because Netlink `RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR` wakes the loop
/// immediately on real address changes.
pub const fn mdns_addr_refresh_interval(has_ipv4: bool) -> Duration {
    if !has_ipv4 {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(1)
    }
}

/// Typed per-family socket action computed on interface address refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsSocketAction {
    /// Existing socket (or absence of one) stays valid.
    Keep,
    /// Address disappeared: drop the stale multicast socket.
    Drop,
    /// Address/interface changed or socket missing: drop any old socket and bind a fresh one.
    Rebind,
}

/// Socket rebind and teardown plan computed when interface index or addresses refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdnsIfaceRefreshPlan {
    pub addr_or_if_changed: bool,
    pub v4: MdnsSocketAction,
    pub v6: MdnsSocketAction,
}

impl MdnsIfaceRefreshPlan {
    pub const fn any_action(self) -> bool {
        self.addr_or_if_changed
            || !matches!(self.v4, MdnsSocketAction::Keep)
            || !matches!(self.v6, MdnsSocketAction::Keep)
    }
}

/// Computes which mDNS multicast sockets must be dropped or rebound after `query_iface()`.
///
/// Rebinds `sock_v4` on `v4_changed` (matching `sock_v6`'s `v6_changed` semantics) as well as
/// `if_changed` or a missing socket so an IPv4 address swap on the same `if_index` cleanly
/// refreshes `IP_ADD_MEMBERSHIP` and `IP_MULTICAST_IF`.
pub fn plan_mdns_iface_refresh(
    cur_if_index: u32,
    cur_ipv4: Option<Ipv4Addr>,
    cur_ipv6: Option<Ipv6Addr>,
    has_sock_v4: bool,
    has_sock_v6: bool,
    fresh: &IfaceNetInfo,
) -> MdnsIfaceRefreshPlan {
    let if_changed = fresh.if_index > 0 && fresh.if_index != cur_if_index;
    let v4_changed = fresh.ipv4 != cur_ipv4;
    let v6_changed = fresh.ipv6_link_local != cur_ipv6;
    let v4 = match fresh.ipv4 {
        Some(_) if !has_sock_v4 || v4_changed || if_changed => MdnsSocketAction::Rebind,
        None if has_sock_v4 => MdnsSocketAction::Drop,
        _ => MdnsSocketAction::Keep,
    };
    let v6 = match fresh.ipv6_link_local {
        Some(_) if !has_sock_v6 || v6_changed || if_changed => MdnsSocketAction::Rebind,
        None if has_sock_v6 => MdnsSocketAction::Drop,
        _ => MdnsSocketAction::Keep,
    };
    MdnsIfaceRefreshPlan {
        addr_or_if_changed: if_changed || v4_changed || v6_changed,
        v4,
        v6,
    }
}
