// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus iAP2 RFCOMM profile, CarPlay EIR UUID, and fast-reconnect transport manager
//! (`docs/WIRE_SPEC.md` §5.1).

#[cfg(feature = "bluez-dbus")]
mod control;
mod dbus_ops;
mod disconnect;
#[cfg(feature = "bluez-dbus")]
mod event_loop;
#[cfg(feature = "bluez-dbus")]
mod handlers;
#[cfg(feature = "bluez-dbus")]
mod page_worker;
mod pager;
mod policy;
#[cfg(feature = "bluez-dbus")]
mod rfcomm;
#[cfg(feature = "bluez-dbus")]
mod shared;
mod state;
#[cfg(test)]
mod tests;
mod transport;

use crate::bt_cache::parse_mac;
use std::time::Duration;

pub use dbus_ops::{BluezOwnerAction, BluezOwnerTracker, is_bluez_already_exists_err};
pub use disconnect::{
    BtAclDisconnectResult, DisconnectMode, RfcommBootstrapMode, dbus_disconnect_call_timeout,
    is_already_disconnected_dbus_err, resolve_bt_disconnect_with,
    resolve_cancel_page_disconnect_with, should_disconnect_acl_after_rfcomm,
    system_dbus_socket_ready, wait_for_bt_disconnect,
};
pub use pager::{
    BtPagerState, PageAttemptOutcome, RefusedRfcommCache, classify_dbus_page_error,
    classify_page_error, collect_paging_candidates, is_connection_refused_dbus_error,
    is_connection_refused_error,
};
pub use policy::{
    AdapterPairingState, AdapterPairingTracker, PageLaunchKind, PagePolicyGate, PageRuntimeState,
    PagingPause, should_abort_page_worker,
};
pub use state::{
    ActivePage, BtTransportState, PageCompletionInput, PeerAclState, PeerLinkMap,
    PendingDisconnect, RequestDisconnectPlan, RfcommClosePlan,
};
#[cfg(test)]
pub(crate) use transport::AllowAllBtPolicy;
pub use transport::{BtPeerCache, BtTransportPolicy};

/// Origin of an established Bluetooth iAP2 RFCOMM connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfcommConnectionSource {
    /// Inbound phone connection accepted on the local iAP2 RFCOMM server profile.
    Server,
    /// Outbound BlueZ `Device1.ConnectProfile(IAP2_PHONE_UUID)` client profile connection.
    Client,
    /// Zero-D-Bus cold-boot direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` connection.
    DirectBoot,
    /// Direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` outbound page connection.
    DirectPage,
}

impl RfcommConnectionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::DirectBoot => "direct_boot",
            Self::DirectPage => "direct_page",
        }
    }
}

/// Maximum synchronous wait for BlueZ `Device1.Connected=false` after `WifiCredentialsSent`
/// so `LMP_DETACH` completes over the air while `bt_coex_state=1` is still enabled.
/// Real dual-radio `Device1.Disconnect()` teardown can take 380–2,450 ms under 2.4 GHz
/// contention; `3,000 ms` gives comfortable headroom against premature D-Bus reply timeouts
/// while still returning immediately once `Connected=false`.
pub const POST_WIFI_DISCONNECT_WAIT: Duration = Duration::from_millis(3_000);
/// Floor for BlueZ `Device1.Disconnect()` D-Bus reply timeouts in `disconnect_peer_sync`.
pub const BT_DISCONNECT_DBUS_TIMEOUT_MIN: Duration = Duration::from_millis(3_000);
/// Hard upper cap for BlueZ `Device1.Disconnect()` D-Bus reply timeouts in `disconnect_peer_sync`.
pub const BT_DISCONNECT_DBUS_TIMEOUT_MAX: Duration = Duration::from_millis(3_500);
/// Maximum wait for the pre-BlueZ cold-boot direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` fast path
/// before falling back to BlueZ `ConnectProfile`.
///
/// Standard Bluetooth BR/EDR HCI `Page_Timeout` is `5,120 ms` (`0x2000` slots), after which
/// late-answering `R2` (`2.56 s`) page-scan peers still need `~1,000 ms` to complete ACL
/// authentication, role switch, L2CAP, and RFCOMM `SABM`/`UA`. `6,200 ms` covers the full
/// `5,120 ms` page window plus `~1,000 ms` L2CAP/RFCOMM completion margin so an established ACL
/// is never killed mid-handshake, while absent peers still fail fast via kernel `EHOSTDOWN` at
/// `5.12 s` and `is_suppressed()` still aborts in `<= 50 ms` on Wi-Fi connect, disconnect,
/// pairing mode, or daemon stop.
pub const DIRECT_RFCOMM_BOOT_TIMEOUT: Duration = Duration::from_millis(6_200);
/// Maximum wait for BlueZ `Device1.ConnectProfile(IAP2_PHONE_UUID)` D-Bus replies.
/// Exceeds the standard `5,120 ms` BR/EDR `Page_Timeout` plus SDP/RFCOMM handshake margin so
/// `cprx-bt-page` does not hit a premature D-Bus `NoReply` timeout while the kernel page is still
/// running (which would drop `page_in_flight` early and trigger rapid `InProgress` retries).
pub const CONNECT_PROFILE_DBUS_TIMEOUT: Duration = Duration::from_millis(6_500);
/// Bounded D-Bus reply timeout when cancelling an in-flight `ConnectProfile` via `Device1.Disconnect`.
pub const CANCEL_PAGE_DBUS_TIMEOUT: Duration = Duration::from_millis(1_500);
pub const BT_DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Settle window after `Device1.Connected=true` before firing an outbound `ConnectProfile` page,
/// letting SSP/SDP and iPhone's inbound RFCOMM ch 19 connection win without RFCOMM glare.
pub const CONNECTED_SETTLE_DELAY: Duration = Duration::from_millis(300);
/// Settle delay after exiting explicit pairing mode (`SetPairingMode(false)`) before launching a
/// fresh background BR/EDR page, preventing quick cancel/re-open pairing toggles from immediately
/// colliding with a new `5.12 s` kernel `HCI_OP_CREATE_CONN` page.
pub const PAIRING_EXIT_SETTLE_DELAY: Duration = Duration::from_millis(1_500);
/// Brief post-disconnect settle after tearing down a stale ACL on an unpaired RFCOMM hold timeout
/// so `bluetoothd` processes `Device1.Connected=false` cleanly before Retry #2 opens a fresh ACL.
pub const UNPAIRED_TIMEOUT_POST_DISCONNECT_SETTLE: Duration = Duration::from_millis(500);
/// Post-attempt echo window during which `Device1.Connected=true` / `ServicesResolved=true`
/// signals for the same peer we just paged are treated as self-induced ACL flaps from our own
/// outbound attempt rather than fresh inbound wakes (covers residual kernel 5.12 s `Page_Timeout`
/// and delayed BlueZ D-Bus signal delivery).
pub const SELF_CONNECTED_ECHO_WINDOW: Duration = Duration::from_secs(5);
/// Bounded exponential backoff steps (`1 s -> 2 s -> 4 s -> 8 s -> 15 s`) for outbound BT paging.
pub const PAGER_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 15];
/// Maximum consecutive outbound BT page attempts before entering calm passive listen until
/// `ConnectSession`, Wi-Fi session end, or an inbound phone event wakes the pager.
pub const PAGER_MAX_ATTEMPTS: u8 = 6;
/// Calm backoff intervals (seconds) for transient `InProgress`/`busy` responses before consuming
/// a bounded attempt slot, preventing tight 500 ms `bt_page_sent` bursts while a page winds down.
pub const PAGE_IN_PROGRESS_BACKOFF_SECS: [u64; 2] = [2, 3];
/// Maximum transient `InProgress`/`busy` retries that do not consume a bounded attempt slot.
pub const PAGE_IN_PROGRESS_MAX_BURST: u8 = PAGE_IN_PROGRESS_BACKOFF_SECS.len() as u8;
/// Consecutive `ConnectionRefused` (`ECONNREFUSED` / `br-connection-refused`) outcomes on an open
/// peer ACL required before dispatching one bounded stale-ACL disconnect self-heal.
pub const STALE_ACL_REFUSED_THRESHOLD: u8 = 2;
/// Hard per-cycle cap on automatic stale-ACL self-heal disconnects so non-CarPlay or disabled
/// peers can never cause repeated BT disconnect loops.
pub const STALE_ACL_MAX_DISCONNECTS_PER_CYCLE: u8 = 1;
/// Retry delay after dispatching a stale-ACL self-heal disconnect so `MGMT_OP_DISCONNECT` and
/// `bluetoothd` finish tearing down the old ACL before opening a fresh one.
pub const STALE_ACL_RETRY_DELAY: Duration = Duration::from_secs(2);
/// Startup delay before emitting the first `BT_WAITING_HCI` fail-loudly warning.
pub const HCI_WAIT_WARN_INITIAL: Duration = Duration::from_secs(5);
/// Repeat cadence for `BT_WAITING_HCI` warnings while `hci0` remains absent.
pub const HCI_WAIT_WARN_INTERVAL: Duration = Duration::from_secs(15);
/// Steady-state retry interval when polling for `/run/dbus/system_bus_socket` or `org.bluez`
/// after the initial startup fast-poll window (calm backoff when BlueZ is absent).
pub const DBUS_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);
/// Fast startup poll interval used during the first `DBUS_CONNECT_FAST_WINDOW` so asynchronously
/// launched `dbus-daemon` and `bluetoothd` are detected within `<= 25 ms`.
pub const DBUS_CONNECT_FAST_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// Initial window during which startup D-Bus / BlueZ readiness polls at `25 ms` before stepping
/// down to `DBUS_CONNECT_RETRY_INTERVAL` (`200 ms`).
pub const DBUS_CONNECT_FAST_WINDOW: Duration = Duration::from_secs(10);

/// Clamps the D-Bus `Device1.Disconnect()` reply timeout to `[3,000 ms, 3,500 ms]` so
/// `LMP_DETACH` never hits a premature D-Bus reply timeout while remaining tightly bounded.
pub fn disconnect_dbus_timeout(timeout: Duration) -> Duration {
    timeout
        .max(BT_DISCONNECT_DBUS_TIMEOUT_MIN)
        .min(BT_DISCONNECT_DBUS_TIMEOUT_MAX)
}

/// Returns `true` when `spawn_rfcomm_worker` should persist `peer_mac` to the peer cache after
/// spawning the `cprx-iap2-bt` thread. Skipped on the direct-RFCOMM cold-boot fast path (which
/// just read `peer_mac` verbatim from the cache) and for invalid or all-zero MACs.
#[inline]
pub fn should_persist_bt_last(persist_bt_last: bool, peer_mac: &str) -> bool {
    persist_bt_last && parse_mac(peer_mac).is_some_and(|m| m != [0u8; 6])
}

/// Returns the startup retry sleep interval for D-Bus / BlueZ readiness polling: `25 ms` while
/// `elapsed < DBUS_CONNECT_FAST_WINDOW` (`10 s`), then `DBUS_CONNECT_RETRY_INTERVAL` (`200 ms`).
#[inline]
pub fn dbus_connect_retry_interval(elapsed: Duration) -> Duration {
    if elapsed < DBUS_CONNECT_FAST_WINDOW {
        DBUS_CONNECT_FAST_RETRY_INTERVAL
    } else {
        DBUS_CONNECT_RETRY_INTERVAL
    }
}

/// Returns `true` when late-starting BlueZ (`cprx-bluez` connecting after direct-RFCOMM
/// already brought up CarPlay or entered handoff) MUST NOT emit a spurious `BT_WAITING_HCI`
/// warning or initiate an unsolicited reconnect page.
pub fn late_bluez_suppress_wait_or_page(wifi_carplay_active: bool, paging_paused: bool) -> bool {
    wifi_carplay_active || paging_paused
}

#[cfg(feature = "bluez-dbus")]
pub mod dbus_impl {
    pub use super::RfcommConnectionSource;
    pub use super::control::BluezControl;
    pub use super::dbus_ops::{
        CARPLAY_ACCESSORY_EIR_UUID, IAP2_ACCESSORY_UUID, IAP2_PHONE_UUID, IAP2_RFCOMM_CHANNEL,
    };
    pub use super::event_loop::spawn_bluez_manager;
    pub use super::shared::{BluezConfig, BtStatusEvent};

    #[cfg(all(test, target_os = "linux"))]
    pub(super) use super::rfcomm::{spawn_rfcomm_worker, spawn_rfcomm_worker_with_hold};
    #[cfg(all(test, target_os = "linux"))]
    pub(super) use super::shared::BluezShared;
}
