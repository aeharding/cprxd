// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `CarPlayCtrlInviter` handle and deadline-driven background invite worker loop.

use super::connect::{InviteErr, RaceConnectOutcome, connect_parallel_race, send_invite_on_stream};
use super::health::{AttemptOutcome, PeerRecord};
use super::{
    CTRL_CONNECT_TIMEOUT, STALE_PORT_TOMBSTONE_TTL, mac_bytes_to_u48_decimal,
    plan_parallel_race_batches,
};
use crate::mdns::CarPlayCtrlPeer;
use crate::server::ActiveSessionControl;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

type StalePortCallback = Arc<dyn Fn(&str, u16) + Send + Sync>;

const PEER_STALE_TTL: Duration = Duration::from_secs(60);
const SUPPRESSED_RECHECK_INTERVAL: Duration = Duration::from_millis(250);

/// Structured lifecycle event emitted by [`CarPlayCtrlInviter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtrlInviteEvent {
    Invited {
        peer: String,
        addr: SocketAddr,
        dev_id: u64,
        status: String,
        accepted: bool,
    },
    Error {
        peer: String,
        addr: Option<SocketAddr>,
        error: String,
    },
    StalePortEvicted {
        peer: String,
        port: u16,
    },
}

struct DuePeer {
    key: String,
    instance: String,
    port: u16,
    candidates: Vec<SocketAddr>,
    cur_mac: [u8; 6],
}

struct InviterState {
    peers: HashMap<String, PeerRecord>,
    iface: ([u8; 6], u32),
    pause_until: Option<Instant>,
    on_stale_port: Option<StalePortCallback>,
}

impl InviterState {
    fn prune_expired(&mut self, now: Instant) {
        self.peers.retain(|_, rec| {
            let unseen_ok = now.saturating_duration_since(rec.last_seen) < PEER_STALE_TTL;
            let tombstone_ok = rec
                .stale_since
                .is_none_or(|t| now.saturating_duration_since(t) < STALE_PORT_TOMBSTONE_TTL);
            unseen_ok && tombstone_ok
        });
    }

    fn next_wakeup(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |at: Instant| {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        };
        for rec in self.peers.values() {
            if rec.has_usable_remaining_addr() {
                consider(rec.next_try);
            }
            if let Some(stale) = rec.stale_since {
                consider(stale + STALE_PORT_TOMBSTONE_TTL);
            }
            consider(rec.last_seen + PEER_STALE_TTL);
        }
        earliest.map(|at| at.saturating_duration_since(now))
    }
}

struct InviterShared {
    state: Mutex<InviterState>,
    cv: Condvar,
}

impl InviterShared {
    fn lock(&self) -> std::sync::MutexGuard<'_, InviterState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct InviterWorker<FSup, FEvent> {
    shared: Arc<InviterShared>,
    session_ctl: ActiveSessionControl,
    stop: Arc<AtomicBool>,
    should_suppress: FSup,
    on_event: Arc<Mutex<FEvent>>,
}

impl<FSup, FEvent> InviterWorker<FSup, FEvent>
where
    FSup: Fn() -> bool,
    FEvent: Fn(CtrlInviteEvent),
{
    fn emit(&self, ev: CtrlInviteEvent) {
        if let Ok(f) = self.on_event.lock() {
            f(ev);
        }
    }

    fn is_externally_suppressed(&self) -> bool {
        self.session_ctl.is_active() || (self.should_suppress)()
    }

    fn is_suppressed(&self) -> bool {
        self.is_externally_suppressed()
            || self
                .shared
                .lock()
                .pause_until
                .is_some_and(|until| Instant::now() < until)
    }

    fn should_abort(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || self.is_suppressed()
    }

    fn record_batch_failures(
        &self,
        peer_instance: &str,
        errs: Vec<(SocketAddr, InviteErr)>,
        outcome: &mut AttemptOutcome,
    ) {
        for (faddr, ferr) in errs {
            let ip = faddr.ip();
            if ferr.unreachable {
                outcome.unreachable_ips.push(ip);
            } else if ferr.refused {
                outcome.refused_ips.push(ip);
            } else {
                outcome.failed_ips.push(ip);
            }
            self.emit(CtrlInviteEvent::Error {
                peer: peer_instance.to_string(),
                addr: Some(faddr),
                error: ferr.message,
            });
        }
    }

    /// Waits event-driven until a cached peer is due for an invite attempt (0 Hz indefinite sleep
    /// when `peers` is empty; exact deadline sleep while awaiting backoff, cooldown, or pause).
    fn next_due_peer(&self) -> Option<DuePeer> {
        let mut st = self.shared.lock();
        loop {
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            let now = Instant::now();
            st.prune_expired(now);

            if st.peers.is_empty() {
                st = self
                    .shared
                    .cv
                    .wait(st)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }

            if let Some(until) = st.pause_until
                && now < until
            {
                let rem = until.saturating_duration_since(now);
                let (next_st, _) = self
                    .shared
                    .cv
                    .wait_timeout(st, rem)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st = next_st;
                continue;
            }

            // Evaluate external suppression (`ActiveSessionControl` + caller closure) strictly
            // outside `self.shared.state` to prevent AB-BA or reentrant lock inversion.
            drop(st);
            let externally_suppressed = self.is_externally_suppressed();
            st = self.shared.lock();
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            let now = Instant::now();
            st.prune_expired(now);
            if st.peers.is_empty() || st.pause_until.is_some_and(|until| now < until) {
                continue;
            }
            if externally_suppressed {
                let (next_st, _) = self
                    .shared
                    .cv
                    .wait_timeout(st, SUPPRESSED_RECHECK_INTERVAL)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                st = next_st;
                continue;
            }

            let (cur_mac, cur_if_index) = st.iface;
            let due = st.peers.iter_mut().find_map(|(k, rec)| {
                if now < rec.next_try {
                    return None;
                }
                let candidates = rec.candidates(cur_if_index);
                if candidates.is_empty() {
                    return None;
                }
                rec.next_try = now + Duration::from_millis(1200);
                Some(DuePeer {
                    key: k.clone(),
                    instance: rec.peer.instance.clone(),
                    port: rec.peer.port,
                    candidates,
                    cur_mac,
                })
            });
            if let Some(due) = due {
                return Some(due);
            }

            let wait = st.next_wakeup(now).unwrap_or(PEER_STALE_TTL);
            let (next_st, _) = self
                .shared
                .cv
                .wait_timeout(st, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next_st;
        }
    }

    fn run_invite_pass(&self, due: &DuePeer) -> AttemptOutcome {
        let mut outcome = AttemptOutcome::default();
        let should_abort_invite = || self.should_abort();
        for batch in plan_parallel_race_batches(&due.candidates) {
            if should_abort_invite() {
                outcome.aborted_by_state = true;
                break;
            }
            match connect_parallel_race(&batch, CTRL_CONNECT_TIMEOUT, &should_abort_invite) {
                RaceConnectOutcome::Connected {
                    addr,
                    stream,
                    failures,
                } => {
                    outcome.connected_any = true;
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                    match send_invite_on_stream(stream, addr, due.port, due.cur_mac) {
                        Ok(status) => {
                            let accepted = status.contains("200");
                            if accepted {
                                outcome.got_200 = true;
                                outcome.succeeded_ip = Some(addr.ip());
                            }
                            self.emit(CtrlInviteEvent::Invited {
                                peer: due.instance.clone(),
                                addr,
                                dev_id: mac_bytes_to_u48_decimal(due.cur_mac),
                                status,
                                accepted,
                            });
                            break;
                        }
                        Err(err) => {
                            self.record_batch_failures(
                                &due.instance,
                                vec![(addr, err)],
                                &mut outcome,
                            );
                        }
                    }
                }
                RaceConnectOutcome::AllFailed { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                }
                RaceConnectOutcome::Aborted { failures } => {
                    self.record_batch_failures(&due.instance, failures, &mut outcome);
                    outcome.aborted_by_state = true;
                    break;
                }
            }
        }
        outcome
    }

    fn apply_pass_outcome(&self, due: &DuePeer, pass: &AttemptOutcome) {
        let (stale_evicted, cb) = {
            let mut st = self.shared.lock();
            let outcome = st
                .peers
                .get_mut(&due.key)
                .map(|rec| rec.record_attempt_outcome(due.port, pass, Instant::now()))
                .unwrap_or_default();
            if outcome.remove_key {
                st.peers.remove(&due.key);
            }
            (
                outcome.stale_port_evicted,
                outcome
                    .stale_port_evicted
                    .then(|| st.on_stale_port.clone())
                    .flatten(),
            )
        };
        if stale_evicted {
            self.emit(CtrlInviteEvent::StalePortEvicted {
                peer: due.instance.clone(),
                port: due.port,
            });
            if let Some(cb) = cb {
                cb(&due.instance, due.port);
            }
        }
    }

    fn run(self) {
        while let Some(due) = self.next_due_peer() {
            if self.is_suppressed() {
                continue;
            }
            let pass = self.run_invite_pass(&due);
            self.apply_pass_outcome(&due, &pass);
        }
    }
}

/// Thread-safe handle feeding discovered `_carplay-ctrl._tcp` peers into the background inviter.
#[derive(Clone)]
pub struct CarPlayCtrlInviter {
    shared: Arc<InviterShared>,
}

impl CarPlayCtrlInviter {
    pub fn spawn<FSup, FEvent>(
        receiver_mac: [u8; 6],
        if_index: u32,
        session_ctl: ActiveSessionControl,
        stop: Arc<AtomicBool>,
        should_suppress: FSup,
        on_event: FEvent,
    ) -> Self
    where
        FSup: Fn() -> bool + Send + 'static,
        FEvent: Fn(CtrlInviteEvent) + Send + 'static,
    {
        let shared = Arc::new(InviterShared {
            state: Mutex::new(InviterState {
                peers: HashMap::new(),
                iface: (receiver_mac, if_index),
                pause_until: None,
                on_stale_port: None,
            }),
            cv: Condvar::new(),
        });
        let on_event = Arc::new(Mutex::new(on_event));

        let worker = InviterWorker {
            shared: Arc::clone(&shared),
            session_ctl,
            stop,
            should_suppress,
            on_event: Arc::clone(&on_event),
        };

        if let Err(e) = thread::Builder::new()
            .name("cprx-cp-ctrl".into())
            .spawn(move || worker.run())
            && let Ok(f) = on_event.lock()
        {
            f(CtrlInviteEvent::Error {
                peer: "cprx-cp-ctrl".into(),
                addr: None,
                error: format!("failed to spawn cprx-cp-ctrl thread: {e}"),
            });
        }

        Self { shared }
    }

    /// Wakes the inviter worker immediately (e.g. on daemon shutdown).
    pub fn signal_wake(&self) {
        let _g = self.shared.lock();
        self.shared.cv.notify_all();
    }

    /// Registers a callback invoked once whenever all reachable candidates of a cached
    /// `(peer, port)` fail with `ECONNREFUSED`, allowing the mDNS responder to send one
    /// rate-limited `_carplay-ctrl._tcp` browse query for the peer's fresh ephemeral port.
    pub fn set_on_stale_port<F>(&self, cb: F)
    where
        F: Fn(&str, u16) + Send + Sync + 'static,
    {
        self.shared.lock().on_stale_port = Some(Arc::new(cb));
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        self.shared.lock().iface = (receiver_mac, if_index);
    }

    /// Clears all cached `_carplay-ctrl._tcp` peers immediately (called on explicit
    /// `DisconnectSession`, `SetPairingMode(true)`, `ForgetDevice`, and `ClearPairings`)
    /// so a disconnected phone is never re-invited from stale cache entries.
    pub fn clear_peers(&self) {
        self.shared.lock().peers.clear();
        self.shared.cv.notify_one();
    }

    /// Temporarily pauses outbound invites (e.g. while an RTSP handshake is already in flight
    /// prior to Pair-Verify M4 so duplicate `/ctrl-int/1/connect` requests never disrupt setup).
    pub fn pause_for(&self, dur: Duration) {
        let next = Instant::now() + dur;
        let mut st = self.shared.lock();
        st.pause_until = Some(match st.pause_until {
            Some(prev) if prev > next => prev,
            _ => next,
        });
    }

    /// Clears any temporary handshake pause and wakes the inviter immediately.
    pub fn clear_pause(&self) {
        self.shared.lock().pause_until = None;
        self.shared.cv.notify_one();
    }

    /// Returns `true` if a temporary outbound invite pause is currently active.
    pub fn is_paused(&self) -> bool {
        self.shared
            .lock()
            .pause_until
            .is_some_and(|until| Instant::now() < until)
    }

    /// Registers or refreshes a resolved `_carplay-ctrl._tcp` peer and wakes the inviter immediately.
    pub fn on_peer(&self, peer: CarPlayCtrlPeer) {
        if peer.port == 0 || peer.addrs.is_empty() {
            return;
        }
        {
            let mut st = self.shared.lock();
            let now = Instant::now();
            match st.peers.get_mut(&peer.instance) {
                Some(rec) => rec.on_refresh(peer, now),
                None => {
                    st.peers
                        .insert(peer.instance.clone(), PeerRecord::new(peer, now));
                }
            }
        }
        self.shared.cv.notify_one();
    }
}
