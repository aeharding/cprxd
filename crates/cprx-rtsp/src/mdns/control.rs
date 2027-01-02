// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `MdnsControl` handle for steering the Linux mDNS responder thread.

use super::discovery::MDNS_BOOST_WINDOW;
use crate::netinfo::{IfaceNetInfo, query_iface};
use cprx_os::wake::WakeNotifier;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum MdnsPendingAction {
    #[default]
    None,
    Trigger,
    RefreshQuery,
    Goodbye,
}

#[derive(Default)]
struct MdnsControlState {
    boost_until: Option<Instant>,
    clear_cache: bool,
    pending_action: MdnsPendingAction,
}

struct MdnsControlShared {
    state: Mutex<MdnsControlState>,
    wake: Option<WakeNotifier>,
}

/// Control handle to trigger an aggressive `_airplay._tcp` announce + `_carplay-ctrl._tcp`
/// query burst (e.g. immediately after BT iAP2 `WifiCredentialsSent` or unintentional disconnect)
/// or an immediate RFC 6762 `TTL=0` goodbye announcement (e.g. on explicit `DisconnectSession`
/// or `SetPairingMode(true)`).
#[derive(Clone)]
pub struct MdnsControl {
    shared: Arc<MdnsControlShared>,
}

impl MdnsControl {
    pub(super) fn new() -> (Self, Option<io::Error>) {
        let (wake, wake_err) = match WakeNotifier::new() {
            Ok(w) => (Some(w), None),
            Err(e) => (None, Some(e)),
        };
        (
            Self {
                shared: Arc::new(MdnsControlShared {
                    state: Mutex::new(MdnsControlState::default()),
                    wake,
                }),
            },
            wake_err,
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MdnsControlState> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wakes `cprx-mdns` immediately out of `poll(2)` (e.g. on daemon shutdown).
    pub fn signal_wake(&self) {
        if let Some(ref w) = self.shared.wake {
            w.signal();
        }
    }

    pub(super) fn wake_fd(&self) -> RawFd {
        self.shared
            .wake
            .as_ref()
            .map_or(-1, WakeNotifier::read_raw_fd)
    }

    pub(super) fn drain_wake(&self) {
        if let Some(ref w) = self.shared.wake {
            w.drain();
        }
    }

    pub fn boost_discovery(&self) {
        {
            let mut st = self.lock();
            st.boost_until = Some(Instant::now() + MDNS_BOOST_WINDOW);
            st.pending_action = MdnsPendingAction::Trigger;
        }
        self.signal_wake();
    }

    /// Requests ONE rate-limited `_carplay-ctrl._tcp` browse query after a cached peer port fails
    /// with `ECONNREFUSED`, without arming a multi-packet burst or extending `boost_until`.
    pub fn refresh_ctrl_peer(&self) {
        {
            let mut st = self.lock();
            if st.pending_action == MdnsPendingAction::None {
                st.pending_action = MdnsPendingAction::RefreshQuery;
            }
        }
        self.signal_wake();
    }

    /// Schedules an immediate wipe of `MdnsPeerCache` inside `cprx-mdns` so stale addresses
    /// or prior phones can never linger across disconnect/forget/phone-switch transitions.
    pub fn clear_peer_cache(&self) {
        self.lock().clear_cache = true;
        self.signal_wake();
    }

    /// Cancels any active discovery boost, schedules a peer-cache wipe, and sends an immediate
    /// RFC 6762 `TTL=0` goodbye packet so iOS `mDNSResponder` evicts our cached `_airplay._tcp`.
    pub fn send_goodbye(&self) {
        {
            let mut st = self.lock();
            st.boost_until = None;
            st.clear_cache = true;
            st.pending_action = MdnsPendingAction::Goodbye;
        }
        self.signal_wake();
    }

    pub(super) fn is_boosted(&self, now: Instant) -> bool {
        self.lock().boost_until.is_some_and(|until| now < until)
    }

    pub(super) fn with_boost_until<R>(&self, f: impl FnOnce(&mut Option<Instant>) -> R) -> R {
        let mut st = self.lock();
        f(&mut st.boost_until)
    }

    pub(super) fn take_actions(&self, now: Instant) -> (bool, MdnsPendingAction) {
        let mut st = self.lock();
        let clear_cache = std::mem::take(&mut st.clear_cache);
        let action = std::mem::take(&mut st.pending_action);
        if action == MdnsPendingAction::Trigger {
            let min_until = now + MDNS_BOOST_WINDOW;
            if st.boost_until.is_none_or(|u| u < min_until) {
                st.boost_until = Some(min_until);
            }
        }
        (clear_cache, action)
    }
}

pub(super) fn wait_for_initial_iface(iface: &str, stop: &AtomicBool) -> Option<IfaceNetInfo> {
    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        let q = query_iface(iface);
        if q.if_index > 0 && (q.ipv6_link_local.is_some() || q.ipv4.is_some()) {
            return Some(q);
        }
        thread::sleep(Duration::from_millis(20));
    }
}
