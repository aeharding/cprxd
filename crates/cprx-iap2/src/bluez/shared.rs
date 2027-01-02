// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared BlueZ transport state, configuration, status events, and RAII concurrency guards.

use super::RfcommConnectionSource;
use super::disconnect::{BtAclDisconnectResult, dispatch_pending_disconnect};
use super::policy::{
    AdapterPairingTracker, PageLaunchKind, PagePolicyGate, PageRuntimeState,
    should_abort_page_worker,
};
use super::state::{ActivePage, BtTransportState};
use super::transport::{BtPeerCache, BtTransportPolicy};
use crate::bt_cache::{format_mac, parse_mac};
use crate::control::Iap2Event;
use crate::rfcomm_runner::RfcommCloseReason;
use cprx_mfi::MfiProvider;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum BtStatusEvent {
    WaitingHci {
        hci: String,
        elapsed_s: u64,
        bluez_online: bool,
    },
    HciReady {
        adapter_mac: String,
    },
    ProfilesReady,
    AdapterPairingWindow {
        active: bool,
    },
    PageSent {
        peer_mac: String,
    },
    AclConnected {
        peer_mac: String,
        source: RfcommConnectionSource,
    },
    BtBootstrapComplete {
        peer_mac: String,
        wifi_creds_sent: bool,
        disconnect: Option<BtAclDisconnectResult>,
        close_reason: RfcommCloseReason,
        elapsed_ms: u64,
        unacked: usize,
    },
    AclDisconnected {
        peer_mac: String,
        confirmed: bool,
        elapsed_ms: u64,
        via: &'static str,
        error: Option<String>,
    },
    DirectRfcomm {
        peer_mac: String,
        channel: u8,
        outcome: String,
    },
    Iap2Event {
        peer_mac: String,
        event: Iap2Event,
    },
    Error(String),
}

#[derive(Clone)]
pub struct BluezConfig {
    pub hci: String,
    pub alias: String,
    /// Directory holding standard BlueZ persistent adapter/peer `info` files
    /// (default `/var/lib/bluetooth`). Strictly read-only on the direct-MGMT hot path.
    pub bt_lib_dir: PathBuf,
    pub explicit_bt_mac: Option<String>,
    pub wifi_bssid: [u8; 6],
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_channel: u8,
    pub firmware_version: String,
    /// When `true`, `cprx-iap2-bt` synchronously tears down the peer BR/EDR ACL immediately after
    /// closing RFCOMM on `WifiCredentialsSent` before emitting [`BtStatusEvent::BtBootstrapComplete`].
    pub disconnect_acl_on_bootstrap: bool,
    /// Shared host audio-output readiness flag (`true` = speakers powered / normal boot,
    /// `false` = silent pre-wake where BT iAP2 probes `0x4154`/`0x4155` and defers `0x5703`
    /// during an active phone call).
    pub audio_output_ready: Arc<AtomicBool>,
    /// Authoritative connection/pairing policy queried by the transport layer.
    pub policy: Arc<dyn BtTransportPolicy>,
    /// Unified persistent Bluetooth peer cache (`last_bt_mac` + learned RFCOMM channels).
    pub peer_cache: Arc<dyn BtPeerCache>,
}

/// RAII guard releasing both `BtTransportState::active_rfcomm` and `BluezShared::active_rfcomm`.
pub(super) struct ActiveRfcommGuard(Arc<BluezShared>);

impl Drop for ActiveRfcommGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.state.lock() {
            st.release_active_rfcomm();
            self.0
                .active_rfcomm
                .store(st.has_active_rfcomm(), Ordering::SeqCst);
        } else {
            self.0.active_rfcomm.store(false, Ordering::SeqCst);
        }
    }
}

/// RAII guard releasing both `BtTransportState::active_page` and `BluezShared::page_in_flight`.
pub(super) struct PageInFlightGuard {
    shared: Arc<BluezShared>,
    gen_id: u32,
    released: bool,
}

impl PageInFlightGuard {
    #[cfg(target_os = "linux")]
    pub fn abort_unspawned(mut self, peer_mac: &str, now: Instant, delay: std::time::Duration) {
        self.released = true;
        if let Ok(mut st) = self.shared.state.lock() {
            st.abort_unspawned_page(peer_mac, self.gen_id, now, delay);
            self.shared
                .page_in_flight
                .store(st.has_active_page(), Ordering::SeqCst);
        } else {
            self.shared.page_in_flight.store(false, Ordering::SeqCst);
        }
    }
}

impl Drop for PageInFlightGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if let Ok(mut st) = self.shared.state.lock() {
            st.release_active_page(self.gen_id, Instant::now());
            self.shared
                .page_in_flight
                .store(st.has_active_page(), Ordering::SeqCst);
        } else {
            self.shared.page_in_flight.store(false, Ordering::SeqCst);
        }
    }
}

/// Shared transport state owned jointly by [`super::control::BluezControl`], the D-Bus loop, and
/// workers. All mutable peer/link/pager/pause/disconnect lifecycle state lives inside the single
/// leaf `Mutex<BtTransportState>` (`state`).
pub(super) struct BluezShared {
    pub cfg: BluezConfig,
    pub mfi: Arc<dyn MfiProvider>,
    pub stop: Arc<AtomicBool>,
    pub wifi_carplay_active: AtomicBool,
    pub bluez_online: AtomicBool,
    pub active_rfcomm: AtomicBool,
    pub rfcomm_cancel_epoch: AtomicU32,
    pub page_in_flight: AtomicBool,
    pub page_abort_epoch: AtomicU32,
    pub adapter_mac_state: Mutex<(String, [u8; 6])>,
    pub state: Mutex<BtTransportState>,
    pub on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
}

impl BluezShared {
    pub fn new(
        cfg: BluezConfig,
        mfi: Arc<dyn MfiProvider>,
        stop: Arc<AtomicBool>,
        on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) -> Arc<Self> {
        let initial_adapter_mac = cfg
            .explicit_bt_mac
            .as_deref()
            .and_then(parse_mac)
            .map(|b| (format_mac(&b), b))
            .unwrap_or_else(|| (String::new(), [0u8; 6]));
        Arc::new(Self {
            cfg,
            mfi,
            stop,
            wifi_carplay_active: AtomicBool::new(false),
            bluez_online: AtomicBool::new(false),
            active_rfcomm: AtomicBool::new(false),
            rfcomm_cancel_epoch: AtomicU32::new(0),
            page_in_flight: AtomicBool::new(false),
            page_abort_epoch: AtomicU32::new(0),
            adapter_mac_state: Mutex::new(initial_adapter_mac),
            state: Mutex::new(BtTransportState::new(Instant::now())),
            on_status,
        })
    }

    pub fn emit(&self, ev: BtStatusEvent) {
        (self.on_status)(ev);
    }

    pub fn cancel_post_creds_rfcomm_hold(&self) {
        self.rfcomm_cancel_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn abort_in_flight_pages(&self) {
        self.page_abort_epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub fn try_claim_active_rfcomm(self: &Arc<Self>, peer_mac: &str) -> Option<ActiveRfcommGuard> {
        let claimed = self
            .state
            .lock()
            .map(|mut st| {
                let ok = st.try_begin_rfcomm(peer_mac);
                if ok {
                    self.active_rfcomm.store(true, Ordering::SeqCst);
                }
                ok
            })
            .unwrap_or(false);
        claimed.then(|| ActiveRfcommGuard(Arc::clone(self)))
    }

    pub fn try_begin_page_from_candidates(
        self: &Arc<Self>,
        candidates: &[String],
        now: Instant,
        abort_epoch: u32,
        launch_kind: PageLaunchKind,
    ) -> Option<(ActivePage, PageInFlightGuard)> {
        let active = self.state.lock().ok().and_then(|mut st| {
            let active =
                st.begin_page_from_candidates(candidates, now, abort_epoch, launch_kind)?;
            self.page_in_flight.store(true, Ordering::SeqCst);
            Some(active)
        })?;
        let gen_id = active.gen_id;
        Some((
            active,
            PageInFlightGuard {
                shared: Arc::clone(self),
                gen_id,
                released: false,
            },
        ))
    }

    #[cfg(target_os = "linux")]
    pub fn try_begin_direct_boot_page(
        self: &Arc<Self>,
        peer_mac: &str,
        abort_epoch: u32,
    ) -> Option<(ActivePage, PageInFlightGuard)> {
        let active = self.state.lock().ok().and_then(|mut st| {
            let active = st.begin_direct_boot_page(peer_mac, abort_epoch)?;
            self.page_in_flight.store(true, Ordering::SeqCst);
            Some(active)
        })?;
        let gen_id = active.gen_id;
        Some((
            active,
            PageInFlightGuard {
                shared: Arc::clone(self),
                gen_id,
                released: false,
            },
        ))
    }

    pub fn resolve_target_mac(&self, explicit: Option<&str>) -> Option<String> {
        let fallback_cached = self.cfg.peer_cache.last_bt_mac();
        self.state
            .lock()
            .ok()
            .and_then(|st| st.resolve_target_mac(explicit, fallback_cached))
    }

    /// Atomically handles pairing-window start (`SetPairingMode(true)` or `Adapter1.Discoverable=true`):
    /// aborts any RFCOMM hold and in-flight direct RFCOMM dials, clears pre-pairing echo & stale-ACL
    /// state, and queues (or dispatches immediately pre-BlueZ) forced `CancelPendingPage` disconnects.
    pub fn on_pairing_started(self: &Arc<Self>) {
        let now = Instant::now();
        self.cancel_post_creds_rfcomm_hold();
        self.abort_in_flight_pages();
        let bluez_online = self.bluez_online.load(Ordering::Acquire);
        let immediate = self
            .state
            .lock()
            .map(|mut st| st.on_pairing_started(now, bluez_online))
            .unwrap_or_default();
        for pending in immediate {
            dispatch_pending_disconnect(self, pending);
        }
    }

    pub fn is_external_pairing_active(&self, tracker: &Mutex<AdapterPairingTracker>) -> bool {
        tracker.lock().map(|t| t.is_active()).unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    pub fn is_direct_rfcomm_suppressed(&self) -> bool {
        let now = Instant::now();
        self.stop.load(Ordering::Relaxed)
            || self.wifi_carplay_active.load(Ordering::Relaxed)
            || self.active_rfcomm.load(Ordering::Relaxed)
            || self
                .state
                .lock()
                .map(|st| st.is_paging_paused(now))
                .unwrap_or(false)
            || self.cfg.policy.is_explicit_pairing_active(now)
            || self.cfg.policy.is_paging_suppressed(now)
    }

    pub fn is_page_worker_aborted(
        &self,
        launched_abort_epoch: u32,
        launch_kind: PageLaunchKind,
    ) -> bool {
        let now = Instant::now();
        let runtime = if self.stop.load(Ordering::Relaxed)
            || self.wifi_carplay_active.load(Ordering::Relaxed)
            || self.active_rfcomm.load(Ordering::Relaxed)
        {
            PageRuntimeState::BusyOrStopping
        } else {
            PageRuntimeState::Idle
        };
        let policy_gate = if self.cfg.policy.is_paging_suppressed(now) {
            PagePolicyGate::Suppressed
        } else if self.cfg.policy.is_explicit_pairing_active(now) {
            PagePolicyGate::ExplicitPairingActive
        } else {
            PagePolicyGate::Allowed
        };
        should_abort_page_worker(
            runtime,
            policy_gate,
            launch_kind,
            launched_abort_epoch,
            self.page_abort_epoch.load(Ordering::Acquire),
        )
    }
}
