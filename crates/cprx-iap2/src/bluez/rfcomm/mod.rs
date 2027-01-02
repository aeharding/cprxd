// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth iAP2 RFCOMM session worker and zero-D-Bus direct-RFCOMM fast-connect paths.

#[cfg(target_os = "linux")]
mod direct;

#[cfg(target_os = "linux")]
pub(super) use direct::{
    DirectPageResult, run_direct_rfcomm_boot_fast_path, try_direct_rfcomm_page,
};

use super::disconnect::{DisconnectMode, disconnect_peer_sync_with_mode};
use super::shared::{ActiveRfcommGuard, BluezShared, BtStatusEvent};
use super::state::RfcommClosePlan;
use super::{POST_WIFI_DISCONNECT_WAIT, RfcommConnectionSource, should_persist_bt_last};
use crate::control::{Iap2Event, Iap2SessionConfig, Iap2TransportMode};
use crate::rfcomm_runner::{
    PostWifiClosePolicy, RfcommSessionOptions, UNPAIRED_RFCOMM_MAX_HOLD,
    run_rfcomm_session_with_options,
};
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn build_iap2_session_config(shared: &BluezShared) -> Iap2SessionConfig {
    let cfg = &shared.cfg;
    let serial = format!(
        "CP{:02X}{:02X}{:02X}{:02X}",
        cfg.wifi_bssid[2], cfg.wifi_bssid[3], cfg.wifi_bssid[4], cfg.wifi_bssid[5]
    );
    let adapter_mac_bytes = shared
        .adapter_mac_state
        .lock()
        .map(|g| g.1)
        .unwrap_or([0u8; 6]);
    let enable_call_state = !cfg.audio_output_ready.load(Ordering::Acquire);
    Iap2SessionConfig {
        mode: Iap2TransportMode::BluetoothBootstrap,
        name: cfg.alias.clone(),
        model: "cprxd-1".into(),
        manufacturer: "cprxd".into(),
        serial,
        firmware_version: cfg.firmware_version.clone(),
        hardware_version: "1.0".into(),
        bt_mac: adapter_mac_bytes,
        wifi_bssid: cfg.wifi_bssid,
        wifi_ssid: cfg.wifi_ssid.clone(),
        wifi_passphrase: cfg.wifi_passphrase.clone(),
        wifi_channel: cfg.wifi_channel,
        enable_location: false,
        enable_route_guidance: false,
        enable_call_state,
    }
}

fn run_rfcomm_worker_with_hold(
    fd: RawFd,
    peer_mac: String,
    sess_cfg: Iap2SessionConfig,
    shared_t: Arc<BluezShared>,
    active_guard: ActiveRfcommGuard,
    max_unpaired_hold: Duration,
) {
    let _active_guard = active_guard;
    let mut wifi_creds_sent = false;
    // Latched on the first `WifiCredentialsSent` strictly before `shared_t.emit(...)` so a
    // pre-credentials retry or delayed `Discoverable=true` edge cannot cancel `0x5703` at 0 ms,
    // while synchronous `TargetMismatch` cancellation or Wi-Fi arrival / control preemption
    // during/after `WifiCredentialsSent` releases the unpaired hold promptly.
    let hold_cancel_epoch = Arc::new(AtomicU32::new(
        shared_t.rfcomm_cancel_epoch.load(Ordering::Acquire),
    ));
    let hold_cancel_epoch_ev = Arc::clone(&hold_cancel_epoch);
    let shared_policy = Arc::clone(&shared_t);
    let peer_mac_policy = peer_mac.clone();
    let shared_cancel = Arc::clone(&shared_t);
    let res = run_rfcomm_session_with_options(
        fd,
        sess_cfg,
        Arc::clone(&shared_t.mfi),
        Arc::clone(&shared_t.stop),
        RfcommSessionOptions {
            audio_output_ready: Arc::clone(&shared_t.cfg.audio_output_ready),
            resolve_post_wifi_policy: move || {
                // Query external policy/store strictly outside `BtTransportState::lock`.
                let paired_now = shared_policy.cfg.policy.is_bootstrap_handoff_in_flight()
                    || shared_policy
                        .cfg
                        .peer_cache
                        .is_peer_hap_paired(&peer_mac_policy);
                shared_policy
                    .state
                    .lock()
                    .map(|mut st| {
                        st.on_rfcomm_wifi_creds_sent(
                            &peer_mac_policy,
                            paired_now,
                            max_unpaired_hold,
                        )
                    })
                    .unwrap_or(if paired_now {
                        PostWifiClosePolicy::FastClose
                    } else {
                        PostWifiClosePolicy::HoldUntilPeerOrCancel {
                            max_hold: max_unpaired_hold,
                        }
                    })
            },
            should_cancel_hold: move || {
                shared_cancel.rfcomm_cancel_epoch.load(Ordering::Acquire)
                    != hold_cancel_epoch.load(Ordering::Acquire)
                    || shared_cancel.wifi_carplay_active.load(Ordering::Relaxed)
            },
        },
        |ev| {
            if matches!(ev, Iap2Event::WifiCredentialsSent) && !wifi_creds_sent {
                wifi_creds_sent = true;
                hold_cancel_epoch_ev.store(
                    shared_t.rfcomm_cancel_epoch.load(Ordering::Acquire),
                    Ordering::Release,
                );
            }
            shared_t.emit(BtStatusEvent::Iap2Event {
                peer_mac: peer_mac.clone(),
                event: ev,
            });
        },
    );
    let outcome = match res {
        Ok(out) => out,
        Err((out, err)) => {
            shared_t.emit(BtStatusEvent::Error(format!(
                "BT iAP2 session error: {err}"
            )));
            // Back off 5 s after auth/identification errors so we don't thrash BT.
            if let Ok(mut st) = shared_t.state.lock() {
                st.defer_paging(Instant::now(), Duration::from_secs(5));
            }
            out
        }
    };
    // `run_rfcomm_session_with_options` has already closed `fd` via FdGuard.
    // Query `BtTransportState` for synchronous post-close BR/EDR ACL teardown:
    // - Already-HAP-paired `FastClose` handoff, OR
    // - First-time unpaired hold expiry by `Timeout` without Wi-Fi CarPlay arriving.
    let runtime_idle = !shared_t.stop.load(Ordering::Relaxed)
        && !shared_t.wifi_carplay_active.load(Ordering::Relaxed);
    let close_plan = shared_t
        .state
        .lock()
        .map(|st| {
            st.plan_rfcomm_close(
                &peer_mac,
                outcome.close_reason,
                shared_t.cfg.disconnect_acl_on_bootstrap,
                runtime_idle,
            )
        })
        .unwrap_or(RfcommClosePlan {
            wifi_creds_sent,
            sync_disconnect_epoch: None,
            is_unpaired_timeout: false,
        });
    let disconnect = close_plan.sync_disconnect_epoch.map(|expected_epoch| {
        let disc = disconnect_peer_sync_with_mode(
            &shared_t.cfg.hci,
            &peer_mac,
            POST_WIFI_DISCONNECT_WAIT,
            DisconnectMode::ForceAcl,
        );
        if let Ok(mut st) = shared_t.state.lock() {
            st.finish_rfcomm_sync_disconnect(
                &peer_mac,
                expected_epoch,
                disc.confirmed,
                disc.error.is_some(),
                close_plan.is_unpaired_timeout,
                Instant::now(),
            );
        }
        disc
    });
    shared_t.emit(BtStatusEvent::BtBootstrapComplete {
        peer_mac,
        wifi_creds_sent: close_plan.wifi_creds_sent || wifi_creds_sent,
        disconnect,
        close_reason: outcome.close_reason,
        elapsed_ms: outcome.elapsed_ms,
        unacked: outcome.unacked,
    });
    drop(_active_guard);
}

/// Spawns the `cprx-iap2-bt` RFCOMM worker thread, transferring exclusive ownership of `fd` and
/// `active_guard` before invoking `AclConnected` callbacks or persisting `last_bt_mac`.
pub(super) fn spawn_rfcomm_worker(
    fd: RawFd,
    peer_mac: String,
    source: RfcommConnectionSource,
    persist_bt_last: bool,
    shared: &Arc<BluezShared>,
    active_guard: ActiveRfcommGuard,
) {
    spawn_rfcomm_worker_with_hold(
        fd,
        peer_mac,
        source,
        persist_bt_last,
        shared,
        active_guard,
        UNPAIRED_RFCOMM_MAX_HOLD,
    );
}

pub(super) fn spawn_rfcomm_worker_with_hold(
    fd: RawFd,
    peer_mac: String,
    source: RfcommConnectionSource,
    persist_bt_last: bool,
    shared: &Arc<BluezShared>,
    active_guard: ActiveRfcommGuard,
    max_unpaired_hold: Duration,
) {
    let sess_cfg = build_iap2_session_config(shared);
    let peer_mac_post_spawn = peer_mac.clone();
    let shared_t = Arc::clone(shared);

    // Spawn `cprx-iap2-bt` BEFORE `on_status(AclConnected)` and any persistent `last_bt_mac`
    // disk I/O so `iAP2_DETECT #1` hits the wire in < 1 ms regardless of callback or storage
    // work, and `AclConnected` is skipped if thread spawn fails.
    if let Err(e) = thread::Builder::new()
        .name("cprx-iap2-bt".into())
        .spawn(move || {
            run_rfcomm_worker_with_hold(
                fd,
                peer_mac,
                sess_cfg,
                shared_t,
                active_guard,
                max_unpaired_hold,
            );
        })
    {
        // SAFETY: `fd` is an open, exclusively owned RFCOMM descriptor that was not transferred
        // to `run_rfcomm_session_with_options` because spawning `cprx-iap2-bt` failed.
        unsafe {
            libc::close(fd);
        }
        shared.emit(BtStatusEvent::Error(format!(
            "spawn cprx-iap2-bt thread failed: {e}"
        )));
        return;
    }

    shared.emit(BtStatusEvent::AclConnected {
        peer_mac: peer_mac_post_spawn.clone(),
        source,
    });

    if should_persist_bt_last(persist_bt_last, &peer_mac_post_spawn)
        && let Err(e) = shared.cfg.peer_cache.set_last_bt_mac(&peer_mac_post_spawn)
    {
        shared.emit(BtStatusEvent::Error(format!(
            "write bt_last cache failed: {e}"
        )));
    }
}
