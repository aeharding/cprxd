// SPDX-License-Identifier: GPL-3.0-or-later
//! Live Linux mDNS responder thread and Netlink/UDP event loop.

use super::cache::MdnsPeerCache;
use super::control::{MdnsControl, MdnsPendingAction, wait_for_initial_iface};
use super::discovery::{
    MdnsDiscoveryState, MdnsSocketAction, mdns_addr_refresh_interval, mdns_next_poll_timeout_ms,
    plan_mdns_iface_refresh,
};
use super::netlink::NetlinkRouteWake;
use super::sockets::{
    OwnedNlFd, bind_mdns_v4, bind_mdns_v6, open_netlink_route_monitor, poll_mdns_and_netlink,
};
use super::wire::{build_airplay_response, build_carplay_ctrl_query, parse_relevant_query};
use super::{CarPlayCtrlPeer, MDNS_MCAST_V4, MDNS_MCAST_V6, MDNS_PORT, MdnsServiceConfig};
use crate::netinfo::{IfaceNetInfo, query_iface};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const REANNOUNCE_INTERVAL: Duration = Duration::from_secs(30);
const SEND_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);

type TraceCallback = Arc<Mutex<Box<dyn FnMut(&str) + Send>>>;

struct ResponderRuntime<FAnn, FPeer, FIdle> {
    cfg: MdnsServiceConfig,
    ctl: MdnsControl,
    cur_if_index: u32,
    cur_ipv4: Option<Ipv4Addr>,
    cur_ipv6: Option<Ipv6Addr>,
    sock_v4: Option<UdpSocket>,
    sock_v6: Option<UdpSocket>,
    mcast_v4: SocketAddr,
    mcast_v6: SocketAddr,
    query_pkt: Vec<u8>,
    nl_sock: Option<OwnedNlFd>,
    sched: MdnsDiscoveryState,
    peer_cache: MdnsPeerCache,
    last_reannounce: Instant,
    last_addr_refresh: Instant,
    last_send_err_log: Option<Instant>,
    is_idle: FIdle,
    on_announced: FAnn,
    on_ctrl_peer: FPeer,
    on_trace: TraceCallback,
}

impl<FAnn, FPeer, FIdle> ResponderRuntime<FAnn, FPeer, FIdle>
where
    FAnn: Fn(&IfaceNetInfo),
    FPeer: Fn(CarPlayCtrlPeer),
    FIdle: Fn() -> bool,
{
    fn trace(&self, line: &str) {
        if let Ok(mut cb) = self.on_trace.lock() {
            cb(line);
        }
    }

    fn trace_tx(&mut self, idle: bool, kind: &str, announce: bool, query: bool) {
        if self.sched.allow_trace(idle) {
            self.trace(&format!(
                "ev=tx kind={kind} announce={announce} query={query} v4={} v6={}",
                self.sock_v4.is_some(),
                self.sock_v6.is_some(),
            ));
        }
    }

    fn send_udp_checked(&mut self, is_v6: bool, pkt: &[u8], dst: SocketAddr) {
        let res = if is_v6 {
            self.sock_v6.as_ref().map(|s| s.send_to(pkt, dst))
        } else {
            self.sock_v4.as_ref().map(|s| s.send_to(pkt, dst))
        };
        if let Some(Err(e)) = res {
            self.log_send_err(if is_v6 { "v6" } else { "v4" }, dst, &e);
        }
    }

    fn send_announce(&mut self, goodbye: bool) {
        let pkt = build_airplay_response(&self.cfg, self.cur_ipv4, self.cur_ipv6, goodbye);
        let dst6 = self.mcast_v6;
        let dst4 = self.mcast_v4;
        self.send_udp_checked(true, &pkt, dst6);
        self.send_udp_checked(false, &pkt, dst4);
    }

    fn send_ctrl_query(&mut self) {
        let dst6 = self.mcast_v6;
        let dst4 = self.mcast_v4;
        if let Some(ref s) = self.sock_v6
            && let Err(e) = s.send_to(&self.query_pkt, dst6)
        {
            self.log_send_err("v6", dst6, &e);
        }
        if let Some(ref s) = self.sock_v4
            && let Err(e) = s.send_to(&self.query_pkt, dst4)
        {
            self.log_send_err("v4", dst4, &e);
        }
    }

    fn log_send_err(&mut self, ver: &str, dst: SocketAddr, err: &std::io::Error) {
        let now = Instant::now();
        if self
            .last_send_err_log
            .is_none_or(|t| now.saturating_duration_since(t) >= SEND_ERR_LOG_INTERVAL)
        {
            self.last_send_err_log = Some(now);
            self.trace(&format!("ev=send_err ver={ver} dst={dst} err={err}"));
        }
    }

    fn is_boosted(&self, now: Instant) -> bool {
        self.ctl.is_boosted(now)
    }

    fn handle_control_flags(&mut self, now: Instant) {
        let (clear_cache, action) = self.ctl.take_actions(now);
        if clear_cache {
            self.peer_cache.clear();
            self.sched.on_clear_cache();
        }
        match action {
            MdnsPendingAction::None => {}
            MdnsPendingAction::Goodbye => {
                self.sched.on_goodbye();
                self.send_announce(true);
            }
            MdnsPendingAction::Trigger => {
                let idle = (self.is_idle)();
                let fire = self.sched.on_trigger(now, idle);
                if self.sched.allow_trace(idle) {
                    self.trace(&format!(
                        "ev=trigger v4={} v6={}",
                        self.sock_v4.is_some(),
                        self.sock_v6.is_some(),
                    ));
                }
                if fire {
                    self.send_announce(false);
                    self.send_ctrl_query();
                    self.trace_tx(idle, "trigger", true, true);
                }
            }
            MdnsPendingAction::RefreshQuery => {
                let idle = (self.is_idle)();
                if self.sched.on_stale_peer_refresh(now, idle) {
                    self.send_ctrl_query();
                    self.trace_tx(idle, "stale_refresh", false, true);
                }
            }
        }
    }

    fn poll_sockets(&self, now: Instant) -> libc::c_short {
        let idle = (self.is_idle)();
        let boosted = self.is_boosted(now);
        let periodic_delay = self.sched.next_periodic_delay(now, idle, boosted);
        let refresh_iv = mdns_addr_refresh_interval(self.cur_ipv4.is_some());
        let addr_refresh_delay =
            refresh_iv.saturating_sub(now.saturating_duration_since(self.last_addr_refresh));
        let reannounce_delay = idle.then(|| {
            REANNOUNCE_INTERVAL.saturating_sub(now.saturating_duration_since(self.last_reannounce))
        });
        let wake_fd = self.ctl.wake_fd();
        let mut poll_ms =
            mdns_next_poll_timeout_ms(periodic_delay, addr_refresh_delay, reannounce_delay);
        if wake_fd < 0 {
            // Bounded fallback polling if `WakeNotifier` could not be allocated.
            poll_ms = poll_ms.min(100);
        }
        poll_mdns_and_netlink(
            self.sock_v6.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            self.sock_v4.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            self.nl_sock.as_ref().map_or(-1, OwnedNlFd::as_raw_fd),
            wake_fd,
            poll_ms,
        )
    }

    fn drain_netlink_and_handle_neighbor(&mut self, nl_revents: libc::c_short) -> NetlinkRouteWake {
        let nl_wake = if let Some(ref nl) = self.nl_sock
            && (nl_revents & (libc::POLLIN | libc::POLLERR)) != 0
        {
            nl.drain_route_events(self.cur_if_index)
        } else {
            NetlinkRouteWake::default()
        };
        if nl_wake.neighbor_active {
            let now_nl = Instant::now();
            let idle = (self.is_idle)();
            let outcome = self
                .ctl
                .with_boost_until(|g| self.sched.on_neighbor_active_outcome(now_nl, idle, g));
            if self.sched.allow_trace(idle) {
                self.trace(&format!(
                    "ev=neigh_active fired={} reason={}",
                    outcome.fired(),
                    outcome.reason()
                ));
            }
            if outcome.fired() {
                self.send_announce(false);
                self.send_ctrl_query();
                self.trace_tx(idle, "neigh", true, true);
            }
        }
        nl_wake
    }

    fn drain_udp_packets(&mut self, is_v6: bool, buf: &mut [u8; 2048]) {
        let ver = if is_v6 { "v6" } else { "v4" };
        let mcast_dst = if is_v6 { self.mcast_v6 } else { self.mcast_v4 };
        loop {
            let recv_res = {
                let sock = if is_v6 {
                    self.sock_v6.as_ref()
                } else {
                    self.sock_v4.as_ref()
                };
                sock.map(|s| s.recv_from(buf))
            };
            let Some(Ok((n, peer))) = recv_res else {
                break;
            };
            let pkt = &buf[..n];
            if let Some(want_uc) = parse_relevant_query(pkt, &self.cfg) {
                if (self.is_idle)() {
                    let resp =
                        build_airplay_response(&self.cfg, self.cur_ipv4, self.cur_ipv6, false);
                    let dst = if want_uc { peer } else { mcast_dst };
                    self.send_udp_checked(is_v6, &resp, dst);
                    let arm_query_boost = self
                        .ctl
                        .with_boost_until(|g| self.sched.on_peer_query(Instant::now(), true, g));
                    if arm_query_boost {
                        self.send_ctrl_query();
                    }
                    if self.sched.allow_trace(true) {
                        self.trace(&format!("ev=rx_query ver={ver} uc={want_uc}"));
                    }
                    if arm_query_boost {
                        self.trace_tx(true, "query_boost", false, true);
                    }
                }
            } else if let Some(ctrl) = self.peer_cache.ingest(pkt, Some(peer.ip())) {
                let idle = (self.is_idle)();
                let do_announce = self.ctl.with_boost_until(|g| {
                    self.sched.on_ctrl_peer_discovered(Instant::now(), idle, g)
                });
                if do_announce {
                    self.send_announce(false);
                }
                if self.sched.allow_trace(idle) {
                    self.trace(&format!(
                        "ev=rx_ctrl_peer ver={ver} port={} addrs={} announced={do_announce}",
                        ctrl.port,
                        ctrl.addrs.len()
                    ));
                }
                (self.on_ctrl_peer)(ctrl);
            }
        }
    }

    fn maybe_refresh_iface_addrs(&mut self, iface_addr_changed: bool) {
        let refresh_iv = mdns_addr_refresh_interval(self.cur_ipv4.is_some());
        if !iface_addr_changed && self.last_addr_refresh.elapsed() < refresh_iv {
            return;
        }
        self.last_addr_refresh = Instant::now();
        let fresh = query_iface(&self.cfg.iface);
        let trace_v4 = Arc::clone(&self.on_trace);
        let trace_v6 = Arc::clone(&self.on_trace);
        self.apply_iface_refresh(
            fresh,
            |iface, idx, v4| match bind_mdns_v4(iface, idx, v4) {
                Ok(s) => Some(s),
                Err(e) => {
                    if let Ok(mut cb) = trace_v4.lock() {
                        cb(&format!("ev=bind_err ver=v4 iface={iface} err={e}"));
                    }
                    None
                }
            },
            |iface, idx| match bind_mdns_v6(iface, idx) {
                Ok(s) => Some(s),
                Err(e) => {
                    if let Ok(mut cb) = trace_v6.lock() {
                        cb(&format!("ev=bind_err ver=v6 iface={iface} err={e}"));
                    }
                    None
                }
            },
        );
    }

    fn apply_iface_refresh<FV4, FV6>(&mut self, fresh: IfaceNetInfo, bind_v4: FV4, bind_v6: FV6)
    where
        FV4: FnOnce(&str, u32, Ipv4Addr) -> Option<UdpSocket>,
        FV6: FnOnce(&str, u32) -> Option<UdpSocket>,
    {
        let plan = plan_mdns_iface_refresh(
            self.cur_if_index,
            self.cur_ipv4,
            self.cur_ipv6,
            self.sock_v4.is_some(),
            self.sock_v6.is_some(),
            &fresh,
        );
        if !plan.any_action() {
            return;
        }
        let had_v4 = self.sock_v4.is_some();
        let had_v6 = self.sock_v6.is_some();
        if fresh.if_index > 0 {
            self.cur_if_index = fresh.if_index;
            self.mcast_v6 = SocketAddr::V6(SocketAddrV6::new(
                MDNS_MCAST_V6,
                MDNS_PORT,
                0,
                self.cur_if_index,
            ));
        }
        self.cur_ipv4 = fresh.ipv4;
        self.peer_cache.set_local_ipv4(fresh.ipv4_subnet());
        self.cur_ipv6 = fresh.ipv6_link_local;
        // Drop old multicast sockets before rebinding so kernel multicast group refcounts drop
        // 1 -> 0 -> 1 and trigger a fresh IGMP/MLD join for the new address/interface.
        match plan.v4 {
            MdnsSocketAction::Keep => {}
            MdnsSocketAction::Drop => self.sock_v4 = None,
            MdnsSocketAction::Rebind => {
                self.sock_v4 = None;
                if let Some(v4) = self.cur_ipv4 {
                    self.sock_v4 = bind_v4(&self.cfg.iface, self.cur_if_index, v4);
                }
            }
        }
        match plan.v6 {
            MdnsSocketAction::Keep => {}
            MdnsSocketAction::Drop => self.sock_v6 = None,
            MdnsSocketAction::Rebind => {
                self.sock_v6 = None;
                if self.cur_ipv6.is_some() {
                    self.sock_v6 = bind_v6(&self.cfg.iface, self.cur_if_index);
                }
            }
        }
        let recovered_sock =
            (!had_v4 && self.sock_v4.is_some()) || (!had_v6 && self.sock_v6.is_some());
        if !plan.addr_or_if_changed && !recovered_sock {
            return;
        }
        if (self.is_idle)() {
            self.send_announce(false);
            self.send_ctrl_query();
            self.trace_tx(true, "init", true, true);
        }
        (self.on_announced)(&fresh);
    }

    fn run_periodic_timers(&mut self) {
        let now_tick = Instant::now();
        let boosted_now = self.is_boosted(now_tick);
        let idle_tick = (self.is_idle)();
        let action = self.sched.poll_periodic(now_tick, idle_tick, boosted_now);
        if action.send_announce {
            self.send_announce(false);
        }
        if action.send_ctrl_query {
            self.send_ctrl_query();
        }
        if let Some(kind) = action.kind.as_trace_kind() {
            self.trace_tx(
                idle_tick,
                kind,
                action.send_announce,
                action.send_ctrl_query,
            );
        }
        if self.last_reannounce.elapsed() >= REANNOUNCE_INTERVAL {
            self.last_reannounce = Instant::now();
            if (self.is_idle)() {
                self.send_announce(false);
            }
        }
    }
}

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
    let (ctl, wake_err) = MdnsControl::new();
    let ctl_thread = ctl.clone();
    let trace_cb: TraceCallback = Arc::new(Mutex::new(Box::new(on_trace)));
    if let Some(e) = wake_err
        && let Ok(mut cb) = trace_cb.lock()
    {
        cb(&format!("ev=wake_err err={e}"));
    }
    let trace_err = Arc::clone(&trace_cb);

    if let Err(e) = thread::Builder::new()
        .name("cprx-mdns".into())
        .spawn(move || {
            let Some(info) = wait_for_initial_iface(&cfg.iface, &stop) else {
                return;
            };
            if cfg.device_id_mac.is_empty() || cfg.device_id_mac == "02:00:00:00:00:01" {
                cfg.device_id_mac = info.mac_upper_colon();
            }
            let cur_if_index = info.if_index;
            let cur_ipv4 = info.ipv4;
            let cur_ipv6 = info.ipv6_link_local;
            let log_init_err = |msg: &str| {
                if let Ok(mut cb) = trace_cb.lock() {
                    cb(msg);
                }
            };
            let sock_v6 = cur_ipv6.and_then(|_| match bind_mdns_v6(&cfg.iface, cur_if_index) {
                Ok(s) => Some(s),
                Err(e) => {
                    log_init_err(&format!("ev=bind_err ver=v6 iface={} err={e}", cfg.iface));
                    None
                }
            });
            let sock_v4 =
                cur_ipv4.and_then(|v4| match bind_mdns_v4(&cfg.iface, cur_if_index, v4) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        log_init_err(&format!("ev=bind_err ver=v4 iface={} err={e}", cfg.iface));
                        None
                    }
                });
            let nl_sock = match open_netlink_route_monitor() {
                Ok(nl) => Some(nl),
                Err(e) => {
                    log_init_err(&format!("ev=netlink_err err={e}"));
                    None
                }
            };
            let mut peer_cache = MdnsPeerCache::default();
            peer_cache.set_local_ipv4(info.ipv4_subnet());

            let now = Instant::now();
            let mut rt = ResponderRuntime {
                cfg,
                ctl: ctl_thread,
                cur_if_index,
                cur_ipv4,
                cur_ipv6,
                sock_v4,
                sock_v6,
                mcast_v4: SocketAddr::V4(SocketAddrV4::new(MDNS_MCAST_V4, MDNS_PORT)),
                mcast_v6: SocketAddr::V6(SocketAddrV6::new(
                    MDNS_MCAST_V6,
                    MDNS_PORT,
                    0,
                    cur_if_index,
                )),
                query_pkt: build_carplay_ctrl_query(),
                nl_sock,
                sched: MdnsDiscoveryState::new(now),
                peer_cache,
                last_reannounce: now,
                last_addr_refresh: now,
                last_send_err_log: None,
                is_idle,
                on_announced,
                on_ctrl_peer,
                on_trace: trace_cb,
            };

            if (rt.is_idle)() {
                rt.send_announce(false);
                rt.send_ctrl_query();
                rt.trace_tx(true, "init", true, true);
            }
            (rt.on_announced)(&info);

            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Acquire) {
                rt.ctl.drain_wake();
                let tick_now = Instant::now();
                rt.handle_control_flags(tick_now);
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let nl_revents = rt.poll_sockets(tick_now);
                if stop.load(Ordering::Acquire) {
                    break;
                }
                // Apply control actions woken out of `poll(2)` strictly before Netlink/UDP
                // drain and periodic timers so `boost_discovery()` cannot double-transmit and
                // `send_goodbye()`/`clear_peer_cache()` cannot ingest stale packets.
                rt.ctl.drain_wake();
                rt.handle_control_flags(Instant::now());
                let nl_wake = rt.drain_netlink_and_handle_neighbor(nl_revents);
                rt.drain_udp_packets(true, &mut buf);
                rt.drain_udp_packets(false, &mut buf);
                rt.maybe_refresh_iface_addrs(nl_wake.iface_addr_changed);
                rt.run_periodic_timers();
            }

            // Send TTL=0 goodbye packet on clean shutdown.
            rt.send_announce(true);
        })
        && let Ok(mut cb) = trace_err.lock()
    {
        cb(&format!("ev=spawn_err err={e}"));
    }

    ctl
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn test_service_cfg() -> MdnsServiceConfig {
        MdnsServiceConfig {
            iface: "wlan0".into(),
            instance_name: "TestCarPlay".into(),
            host_label: "test-host".into(),
            port: 7000,
            device_id_mac: "02:11:22:33:44:55".into(),
            features: 0,
            flags: 0,
            model: "cprxd-1".into(),
            srcvers: "366.0".into(),
            protovers: "1.1".into(),
            pi_uuid: "00000000-0000-4000-8000-000000000001".into(),
            pk_hex: "00".repeat(32),
        }
    }

    fn iface_info(if_index: u32, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> IfaceNetInfo {
        IfaceNetInfo {
            iface: "wlan0".into(),
            if_index,
            mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            ipv4,
            ipv4_netmask: ipv4.map(|_| Ipv4Addr::new(255, 255, 255, 0)),
            ipv6_link_local: ipv6,
        }
    }

    #[test]
    fn apply_iface_refresh_rebinds_ipv4_on_same_ifindex_drops_before_rebind_and_recovers() {
        let initial_sock_v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let exclusive_port = initial_sock_v4.local_addr().unwrap().port();
        let initial_sock_v6 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ap_ip = Ipv4Addr::new(198, 51, 100, 1);
        let sta_ip = Ipv4Addr::new(203, 0, 113, 42);
        let ll_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0211, 0x22ff, 0xfe33, 0x4455);
        let now = Instant::now();
        let announced = Arc::new(AtomicUsize::new(0));
        let announced_cb = Arc::clone(&announced);

        let mut rt = ResponderRuntime {
            cfg: test_service_cfg(),
            ctl: MdnsControl::new().0,
            cur_if_index: 3,
            cur_ipv4: Some(ap_ip),
            cur_ipv6: Some(ll_v6),
            sock_v4: Some(initial_sock_v4),
            sock_v6: Some(initial_sock_v6),
            mcast_v4: SocketAddr::V4(SocketAddrV4::new(MDNS_MCAST_V4, MDNS_PORT)),
            mcast_v6: SocketAddr::V6(SocketAddrV6::new(MDNS_MCAST_V6, MDNS_PORT, 0, 3)),
            query_pkt: build_carplay_ctrl_query(),
            nl_sock: None,
            sched: MdnsDiscoveryState::new(now),
            peer_cache: MdnsPeerCache::default(),
            last_reannounce: now,
            last_addr_refresh: now,
            last_send_err_log: None,
            is_idle: || false,
            on_announced: move |_: &IfaceNetInfo| {
                announced_cb.fetch_add(1, Ordering::Relaxed);
            },
            on_ctrl_peer: |_: CarPlayCtrlPeer| {},
            on_trace: Arc::new(Mutex::new(Box::new(|_| {}))),
        };

        // 1) IPv4 changes on identical if_index=3: old sock_v4 must be closed BEFORE bind_v4 runs
        //    (re-binding the exclusive loopback port proves drop-before-bind), while sock_v6 stays.
        let mut bound_v4: Vec<(u32, Ipv4Addr)> = Vec::new();
        let mut v6_binds = 0usize;
        rt.apply_iface_refresh(
            iface_info(3, Some(sta_ip), Some(ll_v6)),
            |_iface, idx, ip| {
                bound_v4.push((idx, ip));
                Some(
                    UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, exclusive_port))
                        .expect("old sock_v4 must already be dropped before rebind"),
                )
            },
            |_iface, _idx| {
                v6_binds += 1;
                None
            },
        );
        assert_eq!(bound_v4, vec![(3, sta_ip)]);
        assert_eq!(v6_binds, 0);
        assert_eq!(rt.cur_ipv4, Some(sta_ip));
        assert!(rt.sock_v4.is_some());
        assert!(rt.sock_v6.is_some());
        assert_eq!(announced.load(Ordering::Relaxed), 1);

        // 2) Flushing IPv4 (Some -> None) drops sock_v4 cleanly without attempting a bind.
        let mut flush_binds = 0usize;
        rt.apply_iface_refresh(
            iface_info(3, None, Some(ll_v6)),
            |_, _, _| {
                flush_binds += 1;
                None
            },
            |_, _| {
                v6_binds += 1;
                None
            },
        );
        assert_eq!(flush_binds, 0);
        assert_eq!(v6_binds, 0);
        assert!(rt.sock_v4.is_none());
        assert_eq!(rt.cur_ipv4, None);
        assert_eq!(announced.load(Ordering::Relaxed), 2);

        // 3) Restoring AP IPv4 where bind transiently fails -> retries silently without spam,
        //    then announces cleanly once bind succeeds.
        rt.apply_iface_refresh(
            iface_info(3, Some(ap_ip), Some(ll_v6)),
            |_, _, _| None,
            |_, _| None,
        );
        assert!(rt.sock_v4.is_none());
        assert_eq!(rt.cur_ipv4, Some(ap_ip));
        assert_eq!(announced.load(Ordering::Relaxed), 3);

        let mut retry_attempts = 0usize;
        rt.apply_iface_refresh(
            iface_info(3, Some(ap_ip), Some(ll_v6)),
            |_, _, _| {
                retry_attempts += 1;
                None
            },
            |_, _| None,
        );
        assert_eq!(retry_attempts, 1);
        assert_eq!(announced.load(Ordering::Relaxed), 3);

        rt.apply_iface_refresh(
            iface_info(3, Some(ap_ip), Some(ll_v6)),
            |_, idx, ip| {
                bound_v4.push((idx, ip));
                UdpSocket::bind("127.0.0.1:0").ok()
            },
            |_, _| None,
        );
        assert_eq!(bound_v4, vec![(3, sta_ip), (3, ap_ip)]);
        assert!(rt.sock_v4.is_some());
        assert_eq!(announced.load(Ordering::Relaxed), 4);
    }
}
