// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` cold-boot fast-connect and paging paths.

use super::spawn_rfcomm_worker;
use crate::bluez::pager::PageAttemptOutcome;
use crate::bluez::policy::PageLaunchKind;
use crate::bluez::shared::{BluezShared, BtStatusEvent};
use crate::bluez::state::PageCompletionInput;
use crate::bluez::{DIRECT_RFCOMM_BOOT_TIMEOUT, RfcommConnectionSource};
use crate::bt_cache::{format_mac, parse_mac};
use crate::bt_mgmt::DirectRfcommOutcome;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Outcome of a `try_direct_rfcomm_page` attempt before optional BlueZ `ConnectProfile` fallback.
pub(crate) enum DirectPageResult {
    Outcome(PageAttemptOutcome),
    Aborted,
    FallbackToBluez,
}

fn record_refused_direct_channel(shared: &BluezShared, peer_mac: &str, channel: u8) {
    if let Ok(mut st) = shared.state.lock() {
        st.record_refused_rfcomm(peer_mac, channel);
    }
    if let Err(e) = shared.cfg.peer_cache.remove_rfcomm_channel(peer_mac) {
        shared.emit(BtStatusEvent::Error(format!(
            "remove stale rfcomm channel entry failed: {e}"
        )));
    }
    shared.emit(BtStatusEvent::DirectRfcomm {
        peer_mac: peer_mac.to_string(),
        channel,
        outcome: "channel_refused_fallback".into(),
    });
}

fn accept_direct_rfcomm_fd(
    fd: RawFd,
    peer_mac: String,
    source: RfcommConnectionSource,
    channel: u8,
    persist_bt_last: bool,
    suppressed: bool,
    shared: &Arc<BluezShared>,
) {
    if suppressed {
        // SAFETY: `fd` was just returned exclusively by `connect_direct_rfcomm` and will not
        // be handed to a worker because paging was suppressed while connecting.
        unsafe {
            libc::close(fd);
        }
        return;
    }
    let Some(active_guard) = shared.try_claim_active_rfcomm(&peer_mac) else {
        // SAFETY: `fd` was just returned exclusively by `connect_direct_rfcomm` and another
        // RFCOMM session already holds `active_rfcomm`.
        unsafe {
            libc::close(fd);
        }
        return;
    };
    shared.emit(BtStatusEvent::DirectRfcomm {
        peer_mac: peer_mac.clone(),
        channel,
        outcome: "connected".into(),
    });
    spawn_rfcomm_worker(fd, peer_mac, source, persist_bt_last, shared, active_guard);
}

fn finish_boot_page_no_backoff(shared: &BluezShared, launched_gen: u32) {
    if let Ok(mut st) = shared.state.lock() {
        st.finish_page_without_backoff(launched_gen, Instant::now());
    }
}

fn handle_boot_direct_rfcomm_outcome(
    shared: &Arc<BluezShared>,
    peer_mac: String,
    channel: u8,
    launched_gen: u32,
    launched_abort_epoch: u32,
    outcome: DirectRfcommOutcome,
) {
    match outcome {
        DirectRfcommOutcome::Connected(fd) => {
            finish_boot_page_no_backoff(shared, launched_gen);
            // `peer_mac` was just read verbatim from `BtPeerCache::last_bt_mac()` above: skip redundant write.
            accept_direct_rfcomm_fd(
                fd,
                peer_mac,
                RfcommConnectionSource::DirectBoot,
                channel,
                false,
                shared.is_direct_rfcomm_suppressed()
                    || shared.page_abort_epoch.load(Ordering::Acquire) != launched_abort_epoch,
                shared,
            );
        }
        DirectRfcommOutcome::ChannelRefused => {
            finish_boot_page_no_backoff(shared, launched_gen);
            record_refused_direct_channel(shared, &peer_mac, channel);
        }
        DirectRfcommOutcome::AuthFailed(msg) => {
            if let Ok(mut st) = shared.state.lock() {
                let _ = st.complete_page_attempt(PageCompletionInput {
                    peer_mac: &peer_mac,
                    launched_gen,
                    now: Instant::now(),
                    outcome: PageAttemptOutcome::AuthFailed,
                    connection_refused: false,
                    eligible_stale_heal: false,
                    bluez_online: shared.bluez_online.load(Ordering::Acquire),
                });
            }
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: format!("auth_failed({msg})"),
            });
        }
        DirectRfcommOutcome::TimedOut => {
            finish_boot_page_no_backoff(shared, launched_gen);
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: "timeout_fallback".into(),
            });
        }
        DirectRfcommOutcome::Aborted => {
            finish_boot_page_no_backoff(shared, launched_gen);
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: "aborted".into(),
            });
        }
        DirectRfcommOutcome::Unavailable(msg) => {
            finish_boot_page_no_backoff(shared, launched_gen);
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac,
                channel,
                outcome: format!("unavailable_fallback({msg})"),
            });
        }
    }
}

/// Zero-D-Bus cold-boot fast connector: runs immediately at `DAEMON_START + ~5 ms` before
/// `dbus-daemon` / `bluetoothd` even start, bringing up `hci0` via Linux MGMT (`SET_BREDR`,
/// `SET_SSP`, `SET_CONNECTABLE`, `SET_FAST_CONNECTABLE`, `LOAD_LINK_KEYS`, `SET_POWERED`) if cold
/// and dialing `(bt_last, cached_rc_channel)` directly over `AF_BLUETOOTH` `BTPROTO_RFCOMM`.
pub(crate) fn run_direct_rfcomm_boot_fast_path(shared: Arc<BluezShared>) {
    let Some(peer_mac) = shared.cfg.peer_cache.last_bt_mac() else {
        return;
    };
    let Some(peer_bytes) = parse_mac(&peer_mac) else {
        return;
    };
    let Some(channel) = shared.cfg.peer_cache.rfcomm_channel(&peer_mac) else {
        return;
    };
    if shared
        .state
        .lock()
        .map(|st| st.is_refused_rfcomm(&peer_mac, channel))
        .unwrap_or(false)
    {
        return;
    }
    let launched_abort_epoch = shared.page_abort_epoch.load(Ordering::Acquire);
    if shared.is_direct_rfcomm_suppressed() {
        return;
    }
    let Some((active, page_guard)) =
        shared.try_begin_direct_boot_page(&peer_mac, launched_abort_epoch)
    else {
        return;
    };

    let local_adapter_mac = match crate::bt_mgmt::linux::ensure_hci_ready_for_direct_rfcomm(
        &shared.cfg.hci,
        &shared.cfg.bt_lib_dir,
        &shared.stop,
        Duration::from_millis(1_500),
    ) {
        Ok((info, warnings)) => {
            for w in warnings {
                shared.emit(BtStatusEvent::Error(w));
            }
            let adapter_str = format_mac(&info.adapter_mac);
            if let Ok(mut g) = shared.adapter_mac_state.lock() {
                *g = (adapter_str.clone(), info.adapter_mac);
            }
            shared.emit(BtStatusEvent::HciReady {
                adapter_mac: adapter_str,
            });
            Some(info.adapter_mac)
        }
        Err(reason) => {
            page_guard.abort_unspawned(&active.peer_mac, Instant::now(), Duration::ZERO);
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac: active.peer_mac,
                channel,
                outcome: format!("mgmt_fallback({reason})"),
            });
            return;
        }
    };

    if shared.is_direct_rfcomm_suppressed()
        || shared.page_abort_epoch.load(Ordering::Acquire) != active.abort_epoch
    {
        page_guard.abort_unspawned(&active.peer_mac, Instant::now(), Duration::ZERO);
        return;
    }

    shared.emit(BtStatusEvent::PageSent {
        peer_mac: active.peer_mac.clone(),
    });

    let outcome = crate::bt_mgmt::linux::connect_direct_rfcomm(
        local_adapter_mac,
        peer_bytes,
        channel,
        DIRECT_RFCOMM_BOOT_TIMEOUT,
        || {
            shared.is_direct_rfcomm_suppressed()
                || shared.page_abort_epoch.load(Ordering::Acquire) != active.abort_epoch
        },
    );
    handle_boot_direct_rfcomm_outcome(
        &shared,
        active.peer_mac,
        channel,
        active.gen_id,
        active.abort_epoch,
        outcome,
    );
    drop(page_guard);
}

/// Attempts direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` paging on a cached channel before falling
/// back to BlueZ `Device1.ConnectProfile(IAP2_PHONE_UUID)`.
pub(crate) fn try_direct_rfcomm_page(
    shared: &Arc<BluezShared>,
    peer_mac: &str,
    launched_abort_epoch: u32,
    launch_kind: PageLaunchKind,
) -> DirectPageResult {
    let Some(ch) = shared.cfg.peer_cache.rfcomm_channel(peer_mac) else {
        return DirectPageResult::FallbackToBluez;
    };
    if shared
        .state
        .lock()
        .map(|st| st.is_refused_rfcomm(peer_mac, ch))
        .unwrap_or(false)
    {
        return DirectPageResult::FallbackToBluez;
    }
    let Some(peer_bytes) = parse_mac(peer_mac) else {
        return DirectPageResult::FallbackToBluez;
    };
    let local_mac = shared
        .adapter_mac_state
        .lock()
        .ok()
        .map(|g| g.1)
        .filter(|m| *m != [0u8; 6]);
    match crate::bt_mgmt::linux::connect_direct_rfcomm(
        local_mac,
        peer_bytes,
        ch,
        DIRECT_RFCOMM_BOOT_TIMEOUT,
        || shared.is_page_worker_aborted(launched_abort_epoch, launch_kind),
    ) {
        DirectRfcommOutcome::Connected(fd) => {
            let aborted = shared.is_page_worker_aborted(launched_abort_epoch, launch_kind);
            accept_direct_rfcomm_fd(
                fd,
                peer_mac.to_string(),
                RfcommConnectionSource::DirectPage,
                ch,
                true,
                aborted,
                shared,
            );
            if aborted {
                DirectPageResult::Aborted
            } else {
                DirectPageResult::Outcome(PageAttemptOutcome::Ok)
            }
        }
        DirectRfcommOutcome::ChannelRefused => {
            record_refused_direct_channel(shared, peer_mac, ch);
            DirectPageResult::FallbackToBluez
        }
        DirectRfcommOutcome::AuthFailed(msg) => {
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac: peer_mac.to_string(),
                channel: ch,
                outcome: format!("auth_failed({msg})"),
            });
            DirectPageResult::Outcome(PageAttemptOutcome::AuthFailed)
        }
        DirectRfcommOutcome::TimedOut => {
            shared.emit(BtStatusEvent::DirectRfcomm {
                peer_mac: peer_mac.to_string(),
                channel: ch,
                outcome: "timeout".into(),
            });
            DirectPageResult::Outcome(PageAttemptOutcome::OtherError)
        }
        DirectRfcommOutcome::Aborted => DirectPageResult::Aborted,
        DirectRfcommOutcome::Unavailable(_) => DirectPageResult::FallbackToBluez,
    }
}
