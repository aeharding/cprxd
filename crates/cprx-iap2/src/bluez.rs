// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus iAP2 RFCOMM profile, CarPlay EIR UUID, SSP Agent, and fast-reconnect manager
//! (`docs/WIRE_SPEC.md` §5.1).

use crate::bt_cache::parse_mac;
use std::time::{Duration, Instant};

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
/// Real-world Bluetooth BR/EDR `1.28–2.56 s` page-scan windows plus link-key encryption setup
/// routinely take `2.1–3.4 s` on cold boot (within standard `5,120 ms` HCI `Page_Timeout`);
/// `4,500 ms` lets the in-flight cold-boot page complete without sitting idle waiting for
/// `bluez_profiles_ready`, while staying immediately abortable (`<= 50 ms` poll) via
/// `is_suppressed()` on Wi-Fi connect, disconnect, pairing mode, or daemon stop.
pub const DIRECT_RFCOMM_BOOT_TIMEOUT: Duration = Duration::from_millis(4_500);

/// Clamps the D-Bus `Device1.Disconnect()` reply timeout to `[3,000 ms, 3,500 ms]` so
/// `LMP_DETACH` never hits a premature D-Bus reply timeout while remaining tightly bounded.
pub fn disconnect_dbus_timeout(timeout: Duration) -> Duration {
    timeout
        .max(BT_DISCONNECT_DBUS_TIMEOUT_MIN)
        .min(BT_DISCONNECT_DBUS_TIMEOUT_MAX)
}
/// Bounded target-pinning window for an explicit `ConnectSession { bt_mac: Some(mac) }` so
/// outbound BT paging and inbound `Device1` / `Profile1.NewConnection` signals never fall back
/// to a displaced phone during a multi-phone hot-swap or first-time `"Use CarPlay?"` consent dwell.
pub const BT_CONNECT_TARGET_WINDOW: Duration = Duration::from_secs(120);
pub const BT_DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Settle window after `Device1.Connected=true` before firing an outbound `ConnectProfile` page,
/// letting SSP/SDP and iPhone's inbound RFCOMM ch 19 connection win without RFCOMM glare.
pub const CONNECTED_SETTLE_DELAY: Duration = Duration::from_millis(300);
/// Bounded exponential backoff steps (`1 s -> 2 s -> 4 s -> 8 s -> 15 s`) for outbound BT paging.
pub const PAGER_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 15];
/// Maximum consecutive outbound BT page attempts before entering calm passive listen until
/// `ConnectSession`, Wi-Fi session end, or an inbound phone event wakes the pager.
pub const PAGER_MAX_ATTEMPTS: u8 = 6;
/// Maximum transient `InProgress`/`busy` retries that do not consume a bounded attempt slot.
pub const PAGE_IN_PROGRESS_MAX_BURST: u8 = 2;
/// Startup delay before emitting the first `BT_WAITING_HCI` fail-loudly warning.
pub const HCI_WAIT_WARN_INITIAL: Duration = Duration::from_secs(5);
/// Repeat cadence for `BT_WAITING_HCI` warnings while `hci0` remains absent.
pub const HCI_WAIT_WARN_INTERVAL: Duration = Duration::from_secs(15);

/// Classification of one outbound `Device1.ConnectProfile(IAP2_PHONE_UUID)` attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageAttemptOutcome {
    Ok,
    InProgress,
    AuthFailed,
    ConnectionRefusedOrUnsupported,
    UnknownObject,
    OtherError,
}

/// Classifies a BlueZ `ConnectProfile` D-Bus error string into a backoff category.
pub fn classify_page_error(msg: &str) -> PageAttemptOutcome {
    if msg.contains("InProgress") || msg.contains("busy") || msg.contains("Busy") {
        PageAttemptOutcome::InProgress
    } else if msg.contains("Authentication") {
        PageAttemptOutcome::AuthFailed
    } else if msg.contains("DoesNotExist")
        || msg.contains("NotSupported")
        || msg.contains("Connection refused")
        || msg.contains("refused")
        || msg.contains("Protocol not available")
    {
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    } else if msg.contains("UnknownObject") {
        PageAttemptOutcome::UnknownObject
    } else {
        PageAttemptOutcome::OtherError
    }
}

/// Bounded exponential-backoff state machine for outbound Bluetooth iAP2 paging.
///
/// Attempt 1 fires immediately on boot/wake (preserving fast ~6 s cold-boot bring-up); failures
/// step through `1 s -> 2 s -> 4 s -> 8 s -> 15 s` (and `10–30 s` on `Authentication` /
/// `Connection refused` / `DoesNotExist`), stopping after `PAGER_MAX_ATTEMPTS` (`6`) in calm
/// passive listen so unbonded or out-of-range phones never trigger infinite `Paired`/`Connecting`
/// flip-flops.
#[derive(Debug, Clone)]
pub struct BtPagerState {
    attempts: u8,
    in_progress_streak: u8,
    rr_index: usize,
    next_page_at: Instant,
    gen_id: u32,
    event_triggered: bool,
}

impl BtPagerState {
    pub fn new(now: Instant) -> Self {
        Self {
            attempts: 0,
            in_progress_streak: 0,
            rr_index: 1,
            next_page_at: now,
            gen_id: 0,
            event_triggered: false,
        }
    }

    pub fn gen_id(&self) -> u32 {
        self.gen_id
    }

    pub fn attempts(&self) -> u8 {
        self.attempts
    }

    pub fn is_event_triggered(&self) -> bool {
        self.event_triggered
    }

    pub fn is_exhausted(&self) -> bool {
        self.attempts >= PAGER_MAX_ATTEMPTS
    }

    pub fn is_due(&self, now: Instant) -> bool {
        !self.is_exhausted() && now >= self.next_page_at
    }

    pub fn next_page_at(&self) -> Instant {
        self.next_page_at
    }

    /// Resets attempt budget for background paging and arms the next outbound page after `delay`.
    pub fn reset_and_arm(&mut self, now: Instant, delay: Duration) {
        self.attempts = 0;
        self.in_progress_streak = 0;
        self.rr_index = 1;
        self.next_page_at = now + delay;
        self.gen_id = self.gen_id.wrapping_add(1);
        self.event_triggered = false;
    }

    /// Resets attempt budget for an explicit or event-driven wake (`ConnectSession` or a newly
    /// connected/resolved peer) so it can fire even if the adapter is still in a Discoverable window.
    pub fn reset_and_arm_triggered(&mut self, now: Instant, delay: Duration) {
        self.reset_and_arm(now, delay);
        self.event_triggered = true;
    }

    /// Arms an outbound page on `Device1.PropertiesChanged`:
    /// - `services_resolved == true`: SDP finished -> fire immediately (`0 ms`).
    /// - `Connected == true` only: settle for `300 ms` so SSP & inbound RFCOMM ch 19 win without glare.
    pub fn on_device_connected_signal(&mut self, now: Instant, services_resolved: bool) {
        let delay = if services_resolved {
            Duration::ZERO
        } else {
            CONNECTED_SETTLE_DELAY
        };
        self.reset_and_arm_triggered(now, delay);
    }

    /// Marks the start of an outbound page attempt, clearing any one-shot event trigger and
    /// returning the generation ID to match against `record_outcome`.
    pub fn begin_attempt(&mut self) -> u32 {
        self.event_triggered = false;
        self.gen_id
    }

    /// Delays the next outbound page to at least `now + delay` without resetting attempt budget.
    pub fn defer_at_least(&mut self, now: Instant, delay: Duration) {
        let target = now + delay;
        if target > self.next_page_at {
            self.next_page_at = target;
        }
    }

    /// Picks the next target MAC (primary for first 2 attempts, then round-robin across bonded peers).
    pub fn pick_candidate<'a>(&mut self, candidates: &'a [String]) -> Option<&'a str> {
        if candidates.is_empty() || self.is_exhausted() {
            return None;
        }
        if self.attempts < 2 || candidates.len() == 1 {
            Some(candidates[0].as_str())
        } else {
            let pick = candidates[self.rr_index % candidates.len()].as_str();
            self.rr_index = self.rr_index.wrapping_add(1);
            Some(pick)
        }
    }

    /// Applies the outcome of an outbound page launched at `launched_gen`.
    /// Stale completions (when `launched_gen != self.gen_id`, e.g. a fresh `ConnectSession` or
    /// `ServicesResolved` arrived mid-flight) are ignored so fresh wakes are never clobbered.
    pub fn record_outcome(
        &mut self,
        launched_gen: u32,
        now: Instant,
        outcome: PageAttemptOutcome,
    ) -> Option<Duration> {
        if launched_gen != self.gen_id {
            return None;
        }
        let step_idx = usize::from(self.attempts).min(PAGER_BACKOFF_SECS.len() - 1);
        let step_delay = Duration::from_secs(PAGER_BACKOFF_SECS[step_idx]);
        let delay = match outcome {
            PageAttemptOutcome::Ok => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay.max(Duration::from_secs(2))
            }
            PageAttemptOutcome::InProgress => {
                if self.in_progress_streak < PAGE_IN_PROGRESS_MAX_BURST {
                    self.in_progress_streak += 1;
                    Duration::from_millis(500)
                } else {
                    self.in_progress_streak = 0;
                    self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                    step_delay
                }
            }
            PageAttemptOutcome::AuthFailed => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                if self.attempts <= 1 {
                    Duration::from_secs(15)
                } else {
                    Duration::from_secs(30)
                }
            }
            PageAttemptOutcome::ConnectionRefusedOrUnsupported => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                match self.attempts {
                    1 => Duration::from_secs(10),
                    2 => Duration::from_secs(20),
                    _ => Duration::from_secs(30),
                }
            }
            PageAttemptOutcome::UnknownObject => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay.max(Duration::from_secs(5))
            }
            PageAttemptOutcome::OtherError => {
                self.in_progress_streak = 0;
                self.attempts = self.attempts.saturating_add(1).min(PAGER_MAX_ATTEMPTS);
                step_delay
            }
        };
        self.next_page_at = now + delay;
        Some(delay)
    }
}

/// Action derived from a D-Bus `org.freedesktop.DBus.NameOwnerChanged` signal for `org.bluez`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BluezOwnerAction {
    Noop,
    WentOffline,
    NeedsReregister,
}

/// Tracks the active D-Bus unique owner of `org.bluez` so `bluetoothd` restarts reliably trigger
/// profile & CarPlay EIR re-registration without duplicate startup registrations.
#[derive(Debug, Default)]
pub struct BluezOwnerTracker {
    current_owner: Option<String>,
}

impl BluezOwnerTracker {
    pub fn new(initial_owner: Option<String>) -> Self {
        Self {
            current_owner: initial_owner.filter(|s| !s.is_empty()),
        }
    }

    pub fn current_owner(&self) -> Option<&str> {
        self.current_owner.as_deref()
    }

    pub fn on_name_owner_changed(&mut self, name: &str, new_owner: &str) -> BluezOwnerAction {
        if name != "org.bluez" {
            return BluezOwnerAction::Noop;
        }
        if new_owner.is_empty() {
            if self.current_owner.take().is_some() {
                BluezOwnerAction::WentOffline
            } else {
                BluezOwnerAction::Noop
            }
        } else if self.current_owner.as_deref() == Some(new_owner) {
            BluezOwnerAction::Noop
        } else {
            self.current_owner = Some(new_owner.to_string());
            BluezOwnerAction::NeedsReregister
        }
    }
}

/// Returns `true` if a BlueZ `Device1.Disconnect()` D-Bus error indicates the peer ACL is
/// already disconnected or the `Device1` object was removed concurrently (e.g. during Forget).
pub fn is_already_disconnected_dbus_err(msg: &str) -> bool {
    msg.contains("NotConnected")
        || msg.contains("DoesNotExist")
        || msg.contains("UnknownObject")
        || msg.contains("doesn't exist")
        || msg.contains("No such interface")
}

/// Returns `true` if a BlueZ `RegisterProfile` / `RegisterAgent` D-Bus error is
/// `org.bluez.Error.AlreadyExists`, making partial-failure retries and startup restart
/// re-registrations 100% idempotent (never livelocking on an already-registered endpoint).
pub fn is_bluez_already_exists_err(err_name: Option<&str>, msg: &str) -> bool {
    err_name == Some("org.bluez.Error.AlreadyExists") || msg.contains("AlreadyExists")
}

/// Synchronously polls `is_connected` up to `timeout` (in `poll_interval` steps) until the
/// peer reports disconnected. Returns `(confirmed_disconnected, elapsed)`.
pub fn wait_for_bt_disconnect<F>(
    timeout: Duration,
    poll_interval: Duration,
    mut is_connected: F,
) -> (bool, Duration)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    if !is_connected() {
        return (true, start.elapsed());
    }
    let step = poll_interval.max(Duration::from_millis(1));
    while start.elapsed() < timeout {
        let rem = timeout.saturating_sub(start.elapsed());
        if rem.is_zero() {
            break;
        }
        std::thread::sleep(step.min(rem));
        if !is_connected() {
            return (true, start.elapsed());
        }
    }
    (!is_connected(), start.elapsed())
}

/// Outcome of a synchronous BT ACL disconnect (kernel `MGMT_OP_DISCONNECT` primary,
/// BlueZ D-Bus `Device1.Disconnect()` fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtAclDisconnectResult {
    pub peer_mac: Option<String>,
    pub confirmed: bool,
    pub elapsed_ms: u64,
    pub via: &'static str,
    pub error: Option<String>,
}

/// Checks whether the system D-Bus socket is reachable (either via an explicit
/// `DBUS_SYSTEM_BUS_ADDRESS` override or `/run/dbus/system_bus_socket`).
pub fn system_dbus_socket_ready() -> bool {
    std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
        || std::path::Path::new("/run/dbus/system_bus_socket").exists()
}

/// Resolves a synchronous BT ACL disconnect using Linux kernel `MGMT_OP_DISCONNECT` first,
/// falling back to BlueZ D-Bus `Device1.Disconnect()` only when MGMT did not confirm the
/// disconnect AND the system D-Bus socket is ready.
///
/// When `dbus_socket_ready == false` (early deferred boot before `dbus-daemon` starts):
/// - A confirmed MGMT result (`0x00 SUCCESS`, `0x02 NOT_CONNECTED`, `0x0E DISCONNECTED`,
///   `0x0F NOT_POWERED`) completes immediately with `via = "mgmt", confirmed = true, error = None`.
/// - A real MGMT failure is surfaced loudly with `via = "mgmt", confirmed = false` instead of
///   masking it behind a misleading `dbus connect failed: No such file or directory`.
pub fn resolve_bt_disconnect_with<FDbus>(
    peer_mac: &str,
    mgmt_result: Option<Result<crate::bt_mgmt::MgmtDisconnectOutcome, String>>,
    fallback_elapsed_ms: u64,
    dbus_socket_ready: bool,
    run_dbus: FDbus,
) -> BtAclDisconnectResult
where
    FDbus: FnOnce() -> BtAclDisconnectResult,
{
    match mgmt_result {
        Some(Ok(mgmt_res)) if mgmt_res.confirmed => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: true,
            elapsed_ms: mgmt_res.elapsed_ms,
            via: "mgmt",
            error: None,
        },
        Some(Ok(mgmt_res)) if !dbus_socket_ready => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: false,
            elapsed_ms: mgmt_res.elapsed_ms,
            via: "mgmt",
            error: Some(format!("MGMT DISCONNECT status=0x{:02x}", mgmt_res.status)),
        },
        Some(Err(mgmt_err)) if !dbus_socket_ready => BtAclDisconnectResult {
            peer_mac: Some(peer_mac.to_string()),
            confirmed: false,
            elapsed_ms: fallback_elapsed_ms,
            via: "mgmt",
            error: Some(mgmt_err),
        },
        _ => run_dbus(),
    }
}

/// Returns `true` when `spawn_rfcomm_worker` should persist `peer_mac` to `bt-last.txt` after
/// spawning the `cprx-iap2-bt` thread. Skipped on the direct-RFCOMM cold-boot fast path (which
/// just read `peer_mac` verbatim from `bt-last.txt`) and for invalid or all-zero MACs.
#[inline]
pub fn should_persist_bt_last(persist_bt_last: bool, peer_mac: &str) -> bool {
    persist_bt_last && parse_mac(peer_mac).is_some_and(|m| m != [0u8; 6])
}

/// Steady-state retry interval when polling for `/run/dbus/system_bus_socket` or `org.bluez`
/// after the initial startup fast-poll window (calm backoff when BlueZ is absent).
pub const DBUS_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);
/// Fast startup poll interval used during the first `DBUS_CONNECT_FAST_WINDOW` so asynchronously
/// launched `dbus-daemon` and `bluetoothd` are detected within `<= 25 ms`.
pub const DBUS_CONNECT_FAST_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// Initial window during which startup D-Bus / BlueZ readiness polls at `25 ms` before stepping
/// down to `DBUS_CONNECT_RETRY_INTERVAL` (`200 ms`).
pub const DBUS_CONNECT_FAST_WINDOW: Duration = Duration::from_secs(10);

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

/// Builds the ordered, deduplicated Bluetooth peer paging candidate list while strictly rejecting
/// malformed MACs and our own local `hci0` adapter MAC (e.g., when a supervisor exports `CPRX_BT_MAC`
/// with the local adapter address for `GET /info` `bluetoothIDs`).
pub fn collect_paging_candidates(
    adapter_mac: &str,
    last_connected: Option<&str>,
    bt_last: Option<&str>,
    explicit_bt_mac: Option<&str>,
    bonded_peers: &[String],
) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let adapter_upper = adapter_mac.to_ascii_uppercase();
    let mut push_unique = |mac: &str| {
        let up = mac.to_ascii_uppercase();
        if parse_mac(&up).is_some() && up != adapter_upper && !candidates.iter().any(|m| m == &up) {
            candidates.push(up);
        }
    };
    if let Some(m) = last_connected {
        push_unique(m);
    }
    if let Some(m) = bt_last {
        push_unique(m);
    }
    if let Some(m) = explicit_bt_mac {
        push_unique(m);
    }
    for m in bonded_peers {
        push_unique(m);
    }
    candidates
}

/// Tracks BlueZ `Adapter1.Discoverable` / `Pairable` transitions to detect an active user
/// pairing window (including post-SSP handoff grace where `Discoverable`
/// turns `false` while `Pairable` remains `true`) without false-triggering on stock BlueZ's
/// default `Pairable=true, Discoverable=false` boot state.
#[derive(Debug, Default)]
pub struct AdapterPairingTracker {
    discoverable: bool,
    pairable: bool,
    window_active: bool,
}

impl AdapterPairingTracker {
    pub fn new(initial_discoverable: bool, initial_pairable: bool) -> Self {
        Self {
            discoverable: initial_discoverable,
            pairable: initial_pairable,
            window_active: initial_discoverable,
        }
    }

    pub fn is_active(&self) -> bool {
        self.window_active
    }

    pub fn is_discoverable(&self) -> bool {
        self.discoverable
    }

    /// Applies updated `Discoverable` and/or `Pairable` properties.
    /// Returns `Some(new_state)` when `window_active` changes OR on a fresh `Discoverable: false -> true`
    /// edge (so a second *Pair Phone* click re-notifies even if an earlier grace period was cleared early).
    pub fn update(&mut self, discoverable: Option<bool>, pairable: Option<bool>) -> Option<bool> {
        let entered_disc = !self.discoverable && discoverable == Some(true);
        if let Some(d) = discoverable {
            self.discoverable = d;
        }
        if let Some(p) = pairable {
            self.pairable = p;
        }
        let next = if self.discoverable {
            true
        } else if self.window_active {
            // Stay active through post-SSP handoff grace ONLY while Pairable remains true
            self.pairable
        } else {
            false
        };
        if next != self.window_active || entered_disc {
            self.window_active = next;
            Some(next)
        } else {
            None
        }
    }
}

/// Tracks temporary outbound BT paging pauses (e.g. post-`WifiCredentialsSent` handoff wait
/// so `cprxd` never re-pages the same phone and dismisses iOS's `"Use CarPlay?"` consent modal).
#[derive(Debug, Default, Clone)]
pub struct PagingPauseState {
    until: Option<Instant>,
    /// Peer MAC that triggered a post-`WifiCredentialsSent` pause (if any).
    /// While this pause is active, `Device1.Connected` / `ServicesResolved` signals from this
    /// *same* MAC MUST NOT wipe the pause or reset the pager.
    handoff_mac: Option<String>,
}

impl PagingPauseState {
    /// Arms or monotonically extends a generic paging pause (never shortens a longer active pause
    /// and preserves any active post-creds `handoff_mac` while that pause remains active).
    pub fn pause_generic(&mut self, now: Instant, dur: Duration) {
        let next_until = now + dur;
        if self.is_paused(now) {
            if let Some(prev) = self.until
                && next_until > prev
            {
                self.until = Some(next_until);
            }
        } else {
            self.until = Some(next_until);
            self.handoff_mac = None;
        }
    }

    /// Arms a post-`WifiCredentialsSent` handoff pause bound to `peer_mac` (45 s for first-time
    /// unpaired phones so the user can read and tap `"Use CarPlay?"`, 20 s for already-paired
    /// reconnects). Extends monotonically if the same peer re-enters handoff.
    pub fn pause_for_post_creds(&mut self, peer_mac: Option<&str>, now: Instant, dur: Duration) {
        let norm = peer_mac
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| parse_mac(m).is_some());
        let next_until = now + dur;
        let same_peer = norm.is_some() && self.handoff_mac == norm;
        if same_peer && let Some(prev) = self.until {
            self.until = Some(prev.max(next_until));
        } else {
            self.until = Some(next_until);
            self.handoff_mac = norm;
        }
    }

    pub fn is_paused(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    pub fn handoff_mac(&self, now: Instant) -> Option<&str> {
        if self.is_paused(now) {
            self.handoff_mac.as_deref()
        } else {
            None
        }
    }

    pub fn clear(&mut self) {
        self.until = None;
        self.handoff_mac = None;
    }

    /// Clears a generic (non-post-creds) paging pause while preserving any active
    /// post-`WifiCredentialsSent` `handoff_mac` pause (`45 s` unpaired / `20 s` paired).
    /// Returns `true` iff no active post-creds pause remains (caller may safely re-arm pager).
    pub fn clear_generic(&mut self, now: Instant) -> bool {
        if self.handoff_mac(now).is_some() {
            return false;
        }
        self.until = None;
        self.handoff_mac = None;
        true
    }

    /// Evaluates an allowed `Device1.Connected=true` / `ServicesResolved=true` signal:
    /// - When a post-creds handoff pause is active for `handoff_mac` and the signal comes from
    ///   that *same* peer (or an unparseable path), preserves the pause and returns `false` so
    ///   `cprxd` does not re-page the phone while `"Use CarPlay?"` is still on screen!
    /// - Otherwise clears any expired/generic pause (or pauses belonging to a different peer) and
    ///   returns `true` to wake the pager normally.
    pub fn should_wake_on_device_connected(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
    ) -> bool {
        if !self.is_paused(now) {
            self.until = None;
            self.handoff_mac = None;
            return true;
        }
        if let Some(ref hm) = self.handoff_mac {
            let same_or_unknown = match peer_mac {
                Some(m) => m.eq_ignore_ascii_case(hm),
                None => true,
            };
            if same_or_unknown {
                return false;
            }
        }
        self.until = None;
        self.handoff_mac = None;
        true
    }
}

/// Tracks post-disconnect Bluetooth paging and per-peer `Device1` / `Profile1.NewConnection`
/// suppression, cleanly separating two distinct intents:
/// 1. **Bounded pairing-mode hold** (`SetPairingMode { active: true }`): suppresses outbound
///    background paging and the previous peer until the pairing timeout expires, pairing exits,
///    or any *other* newly paired peer connects.
/// 2. **Indefinite explicit user disconnect** (standalone `DisconnectSession`, `ForgetDevice`,
///    or `ClearPairings`): suppresses outbound background paging and unsolicited reconnects of
///    the disconnected peer indefinitely (never expiring after 25 s) until the user explicitly
///    re-initiates (`ConnectSession`), a *different* peer connects/pairs, or daemon restart.
#[derive(Debug, Default, Clone)]
pub struct DisconnectHoldState {
    pairing_hold_until: Option<std::time::Instant>,
    user_disconnected: bool,
    suppressed_mac: Option<String>,
    /// Displaced phone carried across premature `SetPairingMode(false)` or `ConnectSession(PhoneB)`:
    /// stays suppressed against background paging and unsolicited inbound reconnects until a phone
    /// actually reaches live Wi-Fi CarPlay (`clear()`), or an explicit `ConnectSession` targets it
    /// (or `ConnectSession { bt_mac: None }` clears all suppression). Never cleared by bare
    /// `Device1.Connected`!
    displaced_after_pairing_exit: Option<String>,
    /// Bounded (`120 s`, refreshed on `AclConnected` / `WifiCredentialsSent`) explicit connect
    /// target set by `ConnectSession { bt_mac: Some(mac) }`. While active, rejects non-target
    /// inbound `Device1` / `Profile1.NewConnection` signals outside a pairing window.
    connect_target: Option<(String, std::time::Instant)>,
    /// Persistent outbound paging pin for an explicit `ConnectSession { bt_mac: Some(mac) }`:
    /// guarantees `filter_paging_candidates()` NEVER round-robins onto another bonded phone even
    /// if the user pauses past `BT_CONNECT_TARGET_WINDOW` before tapping `"Use CarPlay?"`.
    /// Cleared only on live Wi-Fi CarPlay, `ConnectSession(None)`, new `ConnectSession(other)`,
    /// `DisconnectSession`, `SetPairingMode(true)`, or `ClearPairings`.
    pinned_paging_target: Option<String>,
}

impl DisconnectHoldState {
    /// Arms a bounded pairing-mode hold (`SetPairingMode { active: true }`), preserving any
    /// already-suppressed peer MAC and extending the pairing deadline monotonically.
    pub fn arm_pairing(
        &mut self,
        mac: Option<&str>,
        now: std::time::Instant,
        dur: std::time::Duration,
    ) {
        self.connect_target = None;
        self.pinned_paging_target = None;
        self.displaced_after_pairing_exit = None;
        let was_active = self.is_paging_suppressed(now);
        let next_mac = mac
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| parse_mac(m).is_some())
            .or_else(|| {
                if was_active {
                    self.suppressed_mac.clone()
                } else {
                    None
                }
            });
        let next_until = now + dur;
        self.pairing_hold_until = Some(match self.pairing_hold_until {
            Some(prev) if prev > next_until => prev,
            _ => next_until,
        });
        self.suppressed_mac = next_mac;
    }

    /// Arms explicit user-disconnect suppression:
    /// - When `preserve_pairing_bound` is `true` and a bounded pairing window is already active
    ///   (e.g. *Pair New Phone* sending `SetPairingMode(true)` followed by `DisconnectSession`),
    ///   keeps the hold bounded by the active pairing deadline while recording `mac`.
    /// - Otherwise arms **indefinite** `user_disconnected` suppression (no 25 s auto-expiry).
    ///   When `preserve_existing_mac` is `false` (e.g. `ClearPairings`), clears any stale prior MAC.
    pub fn arm_user_disconnect(
        &mut self,
        mac: Option<&str>,
        now: std::time::Instant,
        preserve_pairing_bound: bool,
        preserve_existing_mac: bool,
    ) {
        self.connect_target = None;
        self.pinned_paging_target = None;
        self.displaced_after_pairing_exit = None;
        let valid_mac = mac
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| parse_mac(m).is_some());
        let next_mac = valid_mac.or_else(|| {
            if preserve_existing_mac && self.is_paging_suppressed(now) {
                self.suppressed_mac.clone()
            } else {
                None
            }
        });
        self.suppressed_mac = next_mac;
        if !(preserve_pairing_bound && self.is_pairing_hold_active(now)) {
            self.user_disconnected = true;
        }
    }

    /// Arms a bounded explicit connect target (`ConnectSession { bt_mac: Some(mac) }`):
    /// clears global paging holds (`pairing_hold_until`, `user_disconnected`), releases `mac`
    /// from suppression if it was previously displaced/disconnected, preserves any *other*
    /// phone's suppression, and pins outbound paging + inbound acceptance strictly to `mac`.
    pub fn arm_connect_target(
        &mut self,
        mac: &str,
        now: std::time::Instant,
        dur: std::time::Duration,
    ) {
        self.pairing_hold_until = None;
        self.user_disconnected = false;
        let up = mac.to_ascii_uppercase();
        if parse_mac(&up).is_none() {
            self.connect_target = None;
            self.pinned_paging_target = None;
            return;
        }
        if self.suppressed_mac.as_deref() == Some(up.as_str()) {
            self.suppressed_mac = None;
        } else if let Some(other_sup) = self.suppressed_mac.take() {
            // Preserve the other displaced phone's suppression until Wi-Fi CarPlay goes live.
            self.displaced_after_pairing_exit = Some(other_sup);
        }
        if self.displaced_after_pairing_exit.as_deref() == Some(up.as_str()) {
            self.displaced_after_pairing_exit = None;
        }
        self.connect_target = Some((up.clone(), now + dur));
        self.pinned_paging_target = Some(up);
    }

    /// Refreshes the bounded `connect_target` deadline when `peer_mac` matches the currently
    /// targeted/pinned phone (e.g. on `AclConnected` or `WifiCredentialsSent`).
    pub fn refresh_connect_target(
        &mut self,
        peer_mac: &str,
        now: std::time::Instant,
        dur: std::time::Duration,
    ) {
        let up = peer_mac.to_ascii_uppercase();
        if parse_mac(&up).is_none() {
            return;
        }
        let matches_target = self.pinned_paging_target.as_deref() == Some(up.as_str())
            || self.connect_target.as_ref().is_some_and(|(m, _)| m == &up);
        if matches_target {
            let next_until = now + dur;
            let deadline = match self.connect_target.as_ref() {
                Some((m, prev)) if m == &up && *prev > next_until => *prev,
                _ => next_until,
            };
            self.connect_target = Some((up.clone(), deadline));
            self.pinned_paging_target = Some(up);
        }
    }

    pub fn active_connect_target(&self, now: std::time::Instant) -> Option<&str> {
        self.connect_target
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(m, _)| m.as_str())
    }

    pub fn pinned_paging_target(&self) -> Option<&str> {
        self.pinned_paging_target.as_deref()
    }

    /// Clears only the bounded pairing-mode hold (`SetPairingMode { active: false }`), keeping
    /// any pre-existing indefinite `user_disconnected` hold intact and carrying forward any
    /// pairing-displaced `suppressed_mac` into `displaced_after_pairing_exit` so premature
    /// pairing exit after bare SSP `Bonded=true` cannot immediately page the displaced phone.
    pub fn clear_pairing(&mut self) {
        self.pairing_hold_until = None;
        if !self.user_disconnected
            && let Some(mac) = self.suppressed_mac.take()
        {
            self.displaced_after_pairing_exit = Some(mac);
        }
    }

    /// Clears pairing and global disconnect holds once a peer finishes BT iAP2 `WifiCredentialsSent`,
    /// preserving any displaced phone's suppression until Wi-Fi CarPlay actually goes live and
    /// refreshing/pinning `connect_target` for `peer_mac` across the `"Use CarPlay?"` consent wait.
    pub fn clear_for_handoff(
        &mut self,
        peer_mac: Option<&str>,
        now: std::time::Instant,
        target_dur: std::time::Duration,
    ) {
        self.pairing_hold_until = None;
        self.user_disconnected = false;
        let valid_peer = peer_mac
            .map(|m| m.to_ascii_uppercase())
            .filter(|m| parse_mac(m).is_some());
        if let Some(up) = valid_peer {
            if self.suppressed_mac.as_deref() == Some(up.as_str()) {
                self.suppressed_mac = None;
            } else if let Some(other_sup) = self.suppressed_mac.take() {
                self.displaced_after_pairing_exit = Some(other_sup);
            }
            if self.displaced_after_pairing_exit.as_deref() == Some(up.as_str()) {
                self.displaced_after_pairing_exit = None;
            }
            let should_pin = self.pinned_paging_target.as_deref() == Some(up.as_str())
                || self.connect_target.as_ref().is_some_and(|(m, _)| m == &up)
                || self.displaced_after_pairing_exit.is_some();
            if should_pin {
                let next_until = now + target_dur;
                let deadline = match self.connect_target.as_ref() {
                    Some((m, prev)) if m == &up && *prev > next_until => *prev,
                    _ => next_until,
                };
                self.connect_target = Some((up.clone(), deadline));
                self.pinned_paging_target = Some(up);
            } else if self.active_connect_target(now).is_none() {
                self.connect_target = None;
                self.pinned_paging_target = None;
            }
        } else if self.connect_target.is_none() && self.pinned_paging_target.is_none() {
            self.suppressed_mac = None;
        }
    }

    /// Clears all pairing, target-pinning, and user-disconnect suppression (used on generic
    /// `ConnectSession { bt_mac: None }`, live Wi-Fi CarPlay start, or `ClearPairings`).
    pub fn clear(&mut self) {
        self.pairing_hold_until = None;
        self.user_disconnected = false;
        self.suppressed_mac = None;
        self.displaced_after_pairing_exit = None;
        self.connect_target = None;
        self.pinned_paging_target = None;
    }

    pub fn is_pairing_hold_active(&self, now: std::time::Instant) -> bool {
        self.pairing_hold_until.is_some_and(|until| now < until)
    }

    pub fn is_user_disconnected(&self) -> bool {
        self.user_disconnected
    }

    pub fn suppressed_mac(&self) -> Option<&str> {
        self.suppressed_mac
            .as_deref()
            .or(self.displaced_after_pairing_exit.as_deref())
    }

    pub fn active_suppressed_mac(&self, now: std::time::Instant) -> Option<&str> {
        if self.is_paging_suppressed(now) {
            self.suppressed_mac.as_deref()
        } else {
            self.displaced_after_pairing_exit.as_deref()
        }
    }

    /// Filters outbound paging candidates according to active target-pinning and suppression:
    /// - When an explicit targeted `ConnectSession { bt_mac: Some(target) }` is active or pinned,
    ///   returns strictly `[target_mac]` (NEVER round-robins onto another bonded phone!).
    /// - Otherwise removes any active `suppressed_mac` / `displaced_after_pairing_exit`.
    pub fn filter_paging_candidates(
        &self,
        mut candidates: Vec<String>,
        now: std::time::Instant,
    ) -> Vec<String> {
        if let Some(target) = self
            .active_connect_target(now)
            .or(self.pinned_paging_target.as_deref())
        {
            return vec![target.to_string()];
        }
        if let Some(sup) = self.active_suppressed_mac(now) {
            candidates.retain(|m| m != sup);
        }
        candidates
    }

    pub fn is_paging_suppressed(&self, now: std::time::Instant) -> bool {
        self.user_disconnected || self.is_pairing_hold_active(now)
    }

    /// Clears all pairing and user-disconnect suppression after `ClearPairings` so no blank
    /// `(user_disconnected=true, suppressed_mac=None)` trap can reject future inbound connections.
    pub fn clear_all_pairings(&mut self) {
        self.clear();
    }

    /// Evaluates an incoming `Device1.Connected=true` / `ServicesResolved=true` signal for
    /// outbound paging triggers:
    /// - While a bounded `connect_target` is active outside a pairing window, rejects any
    ///   non-target peer MAC so a displaced phone cannot hijack a targeted 2-phone switch.
    /// - Rejects a `displaced_after_pairing_exit` peer outside a pairing window and NEVER clears
    ///   `displaced_after_pairing_exit` on bare `Device1.Connected` (only live Wi-Fi CarPlay or
    ///   an explicit `ConnectSession` clears it!).
    /// - Returns `false` if suppression is active and `peer_mac` matches `suppressed_mac`, OR
    ///   if `user_disconnected` is active with no specific MAC outside a pairing window.
    /// - Returns `true` if no hold blocks `peer_mac` (carrying any displaced other peer into
    ///   `displaced_after_pairing_exit` rather than wiping its suppression before CarPlay is live).
    pub fn on_device_connected(
        &mut self,
        peer_mac: &str,
        now: std::time::Instant,
        in_pairing_window: bool,
    ) -> bool {
        if !self.is_pairing_hold_active(now) {
            self.pairing_hold_until = None;
        }
        if self.active_connect_target(now).is_none() {
            self.connect_target = None;
        }
        let up = peer_mac.to_ascii_uppercase();
        if !in_pairing_window && let Some(target) = self.active_connect_target(now) {
            return up == target;
        }
        if !self.is_paging_suppressed(now) {
            if let Some(ref displaced) = self.displaced_after_pairing_exit
                && displaced == &up
            {
                return false;
            }
            self.pairing_hold_until = None;
            self.user_disconnected = false;
            self.suppressed_mac = None;
            return true;
        }
        match self.suppressed_mac.as_deref() {
            Some(sup) if sup == up => false,
            Some(_) => {
                // Different (newly paired or distinct) phone -> allow it while keeping the
                // displaced peer suppressed until Wi-Fi CarPlay actually goes live!
                if let Some(other_sup) = self.suppressed_mac.take() {
                    self.displaced_after_pairing_exit = Some(other_sup);
                }
                self.pairing_hold_until = None;
                self.user_disconnected = false;
                true
            }
            None => {
                if in_pairing_window || self.is_pairing_hold_active(now) {
                    // Fresh zero-bond car or post-ClearPairings pairing window -> allow new phone!
                    self.clear();
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Evaluates an **inbound** `Profile1.NewConnection` (iPhone explicitly opened RFCOMM ch 19):
    /// - During an active pairing window (`in_pairing_window || is_pairing_hold_active`), **ALWAYS**
    ///   accepts — clearing the hold for same-phone re-pairing (`peer_mac == suppressed_mac`, fixing
    ///   `"Connection Unsuccessful"`), and preserving any *other* displaced phone in
    ///   `displaced_after_pairing_exit` when a different phone connects.
    /// - Outside a pairing window: rejects any non-target peer while a bounded `connect_target`
    ///   is active, rejects a `displaced_after_pairing_exit` peer (without clearing it on another
    ///   peer's bare RFCOMM connect), and rejects `suppressed_mac` while `user_disconnected` is
    ///   active. Never rejects on a blank `suppressed_mac == None`!
    pub fn on_inbound_profile_connection(
        &mut self,
        peer_mac: &str,
        now: std::time::Instant,
        in_pairing_window: bool,
    ) -> bool {
        if !self.is_pairing_hold_active(now) {
            self.pairing_hold_until = None;
        }
        if self.active_connect_target(now).is_none() {
            self.connect_target = None;
        }
        let up = peer_mac.to_ascii_uppercase();
        if in_pairing_window || self.is_pairing_hold_active(now) {
            let displaced = self.suppressed_mac.take().filter(|m| m != &up).or_else(|| {
                self.displaced_after_pairing_exit
                    .take()
                    .filter(|m| m != &up)
            });
            self.clear();
            self.displaced_after_pairing_exit = displaced;
            return true;
        }
        if let Some(target) = self.active_connect_target(now) {
            return up == target;
        }
        if !self.is_paging_suppressed(now) {
            if let Some(ref displaced) = self.displaced_after_pairing_exit
                && displaced == &up
            {
                return false;
            }
            self.pairing_hold_until = None;
            self.user_disconnected = false;
            self.suppressed_mac = None;
            return true;
        }
        match self.suppressed_mac.as_deref() {
            Some(sup) if sup == up => false,
            Some(_) => {
                if let Some(other_sup) = self.suppressed_mac.take() {
                    self.displaced_after_pairing_exit = Some(other_sup);
                }
                self.pairing_hold_until = None;
                self.user_disconnected = false;
                true
            }
            None => {
                self.clear();
                true
            }
        }
    }
}

/// Bounded in-memory guard recording `(peer_mac, rfcomm_channel)` pairs that returned
/// `ECONNREFUSED` (`ChannelRefused`) during direct `BTPROTO_RFCOMM` dial.
/// Prevents re-dialing a stale cached channel if `bt-rfcomm-channels.txt` could not be pruned
/// on disk yet (e.g., early read-only boot `EROFS`); cleared for `peer_mac` as soon as BlueZ
/// `Profile1.NewConnection` learns a fresh channel or on `ClearPairings` / `ForgetDevice`.
#[derive(Debug, Default)]
pub struct RefusedRfcommCache {
    entries: Vec<(String, u8)>,
}

impl RefusedRfcommCache {
    const MAX_ENTRIES: usize = 16;

    pub fn record_refused(&mut self, peer_mac: &str, channel: u8) {
        let up = peer_mac.to_ascii_uppercase();
        if self.entries.iter().any(|(m, c)| m == &up && *c == channel) {
            return;
        }
        if self.entries.len() >= Self::MAX_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((up, channel));
    }

    pub fn is_refused(&self, peer_mac: &str, channel: u8) -> bool {
        let up = peer_mac.to_ascii_uppercase();
        self.entries.iter().any(|(m, c)| m == &up && *c == channel)
    }

    pub fn clear_peer(&mut self, peer_mac: &str) {
        let up = peer_mac.to_ascii_uppercase();
        self.entries.retain(|(m, _)| m != &up);
    }

    pub fn clear_all(&mut self) {
        self.entries.clear();
    }
}

/// Tracks peer BT MACs whose BR/EDR ACL disconnect has already been confirmed so subsequent
/// redundant disconnect triggers (`CARPLAY_CTRL_INVITE`, `disableBluetooth`) do not wake the
/// shared BT controller with duplicate `MGMT_OP_DISCONNECT` HCI commands until a fresh
/// `AclConnected` / `Device1.Connected=true` event clears the latch.
#[derive(Debug, Default)]
pub struct AclDisconnectTracker {
    disconnected_macs: Vec<[u8; 6]>,
}

impl AclDisconnectTracker {
    const MAX_ENTRIES: usize = 8;

    fn normalize(mac: &str) -> Option<[u8; 6]> {
        let bytes = crate::bt_cache::parse_mac(mac)?;
        (bytes != [0u8; 6]).then_some(bytes)
    }

    pub fn should_execute_disconnect(&self, mac: &str) -> bool {
        let Some(norm) = Self::normalize(mac) else {
            return true;
        };
        !self.disconnected_macs.contains(&norm)
    }

    pub fn record_disconnect_result(&mut self, mac: &str, confirmed: bool, has_error: bool) {
        if !confirmed || has_error {
            return;
        }
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        if self.disconnected_macs.contains(&norm) {
            return;
        }
        if self.disconnected_macs.len() >= Self::MAX_ENTRIES {
            self.disconnected_macs.remove(0);
        }
        self.disconnected_macs.push(norm);
    }

    pub fn on_acl_connected(&mut self, mac: &str) {
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        self.disconnected_macs.retain(|m| *m != norm);
    }

    pub fn clear(&mut self) {
        self.disconnected_macs.clear();
    }
}

#[cfg(feature = "bluez-dbus")]
pub mod dbus_impl {
    use crate::bt_cache::{
        bt_rfcomm_channels_path, clear_bt_last, clear_bt_rfcomm_channels, format_mac,
        is_read_only_fs_err, list_bonded_peers, parse_mac, read_bt_last, read_bt_rfcomm_channel,
        remove_bt_rfcomm_channel, write_bt_last, write_bt_rfcomm_channel,
    };
    use crate::bt_mgmt::DirectRfcommOutcome;
    use crate::control::{Iap2Event, Iap2SessionConfig, Iap2TransportMode};
    use crate::rfcomm_runner::{RfcommCloseReason, run_rfcomm_session_with_readiness};
    use cprx_mfi::MfiProvider;
    use dbus::arg::{ArgType, OwnedFd, PropMap, RefArg, Variant, prop_cast};
    use dbus::blocking::Connection;
    use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
    use dbus::channel::{MatchingReceiver, Sender};
    use dbus::message::MatchRule;
    use std::collections::HashMap;
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    pub const IAP2_ACCESSORY_UUID: &str = "00000000-deca-fade-deca-deafdecacaff";
    pub const IAP2_PHONE_UUID: &str = "00000000-deca-fade-deca-deafdecacafe";
    pub const CARPLAY_ACCESSORY_EIR_UUID: &str = "ec884348-cd41-40a2-9727-575d50bf1fd3";
    pub const IAP2_RFCOMM_CHANNEL: u16 = 19;

    const IAP2_SERVER_PROFILE_PATH: &str = "/org/bluez/iap_server";
    const IAP2_CLIENT_PROFILE_PATH: &str = "/org/bluez/iap_client";
    const CARPLAY_EIR_PROFILE_PATH: &str = "/org/cprxd/carplay_eir";
    const AGENT_PATH: &str = "/org/cprxd/agent";

    const IAP2_SDP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<record>
  <attribute id="0x0001">
    <sequence>
      <uuid value="00000000-deca-fade-deca-deafdecacaff"/>
    </sequence>
  </attribute>
  <attribute id="0x0004">
    <sequence>
      <sequence>
        <uuid value="0x0100"/>
      </sequence>
      <sequence>
        <uuid value="0x0003"/>
        <uint8 value="19"/>
      </sequence>
    </sequence>
  </attribute>
  <attribute id="0x0009">
    <sequence>
      <sequence>
        <uuid value="0x1101"/>
        <uint16 value="0x0102"/>
      </sequence>
    </sequence>
  </attribute>
  <attribute id="0x0100">
    <text value="Wireless iAP"/>
  </attribute>
</record>"#;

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
        },
        RfcommClosed {
            peer_mac: String,
            wifi_creds_sent: bool,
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
        pub bt_cache_path: PathBuf,
        /// Directory holding standard BlueZ persistent adapter/peer `info` files
        /// (default `/var/lib/bluetooth`). Strictly read-only on the direct-MGMT hot path.
        pub bt_lib_dir: PathBuf,
        pub explicit_bt_mac: Option<String>,
        pub wifi_bssid: [u8; 6],
        pub wifi_ssid: String,
        pub wifi_passphrase: String,
        pub wifi_channel: u8,
        pub firmware_version: String,
        /// Opt-in BlueZ SSP Agent registration (`CPRX_BT_MANAGE_AGENT=1`).
        /// Default `false` so the host supervisor remains the sole default pairing agent.
        pub manage_agent: bool,
        /// Opt-in BlueZ `Adapter1.Discoverable`/`Pairable` management (`CPRX_BT_MANAGE_DISCOVERABLE=1`).
        /// Default `false` so the host supervisor owns bounded discoverability & 2.4 GHz coex.
        pub manage_discoverable: bool,
        /// Shared host audio-output readiness flag (`true` = speakers powered / normal boot,
        /// `false` = silent pre-wake where BT iAP2 probes `0x4154`/`0x4155` and defers `0x5703`
        /// during an active phone call).
        pub audio_output_ready: Arc<AtomicBool>,
    }

    type DisconnectReqSlot = Arc<Mutex<Option<(Option<String>, bool)>>>;

    struct AtomicFlagResetGuard(Arc<AtomicBool>);
    impl Drop for AtomicFlagResetGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    /// Runtime handle allowing the AirPlay session to pause BT paging or disconnect BT ACL.
    #[derive(Clone)]
    pub struct BluezControl {
        hci: String,
        bt_cache_path: PathBuf,
        wifi_carplay_active: Arc<AtomicBool>,
        bluez_online: Arc<AtomicBool>,
        explicit_pairing_until: Arc<Mutex<Option<Instant>>>,
        pause_paging: Arc<Mutex<super::PagingPauseState>>,
        last_connected_mac: Arc<Mutex<Option<String>>>,
        disconnect_hold: Arc<Mutex<super::DisconnectHoldState>>,
        disconnect_req: DisconnectReqSlot,
        acl_disconnected: Arc<Mutex<super::AclDisconnectTracker>>,
        disable_bt_for_session: Arc<AtomicBool>,
        pager: Arc<Mutex<super::BtPagerState>>,
        refused_rfcomm: Arc<Mutex<super::RefusedRfcommCache>>,
        on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    }

    impl BluezControl {
        pub fn set_wifi_carplay_active(&self, active: bool) {
            self.wifi_carplay_active.store(active, Ordering::SeqCst);
            if active {
                if let Ok(mut p) = self.explicit_pairing_until.lock() {
                    *p = None;
                }
                if let Ok(mut p) = self.pause_paging.lock() {
                    p.clear();
                }
                if let Ok(mut h) = self.disconnect_hold.lock() {
                    h.clear();
                }
            }
        }

        /// Enters bounded Bluetooth pairing mode (`SetPairingMode { active: true }`):
        /// suppresses unprompted background paging for `timeout`, disconnects any active BT ACL
        /// (preserving `bt-last.txt`), and holds off the previous peer (`displaced_mac` if known,
        /// else `last_connected_mac` / `bt-last.txt`) while immediately allowing any newly paired
        /// peer (or user-initiated inbound same-phone tap) to connect.
        pub fn enter_pairing_mode(&self, timeout: Duration, displaced_mac: Option<String>) {
            let now = Instant::now();
            if let Ok(mut p) = self.explicit_pairing_until.lock() {
                *p = Some(now + timeout);
            }
            let valid_displaced = displaced_mac
                .map(|m| m.to_ascii_uppercase())
                .filter(|m| parse_mac(m).is_some());
            let resolved_mac = valid_displaced
                .clone()
                .or_else(|| self.last_connected_mac.lock().ok().and_then(|g| g.clone()))
                .or_else(|| read_bt_last(&self.bt_cache_path));
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.arm_pairing(resolved_mac.as_deref(), now, timeout);
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.defer_at_least(now, Duration::from_millis(500));
            }
            self.request_disconnect(valid_displaced, false);
        }

        /// Exits Bluetooth pairing mode (`SetPairingMode { active: false }`), clearing the
        /// bounded pairing hold while preserving any pre-existing indefinite user-disconnect hold
        /// and keeping any pairing-displaced peer out of background paging until explicitly reconnected.
        pub fn exit_pairing_mode(&self) {
            let now = Instant::now();
            if let Ok(mut p) = self.explicit_pairing_until.lock() {
                *p = None;
            }
            let still_user_disconnected = self
                .disconnect_hold
                .lock()
                .map(|mut h| {
                    h.clear_pairing();
                    h.is_user_disconnected()
                })
                .unwrap_or(false);
            let cleared_pause = self
                .pause_paging
                .lock()
                .map(|mut p| p.clear_generic(now))
                .unwrap_or(true);
            if cleared_pause
                && !still_user_disconnected
                && !self.wifi_carplay_active.load(Ordering::Relaxed)
                && let Ok(mut pg) = self.pager.lock()
            {
                pg.reset_and_arm(now, Duration::from_millis(300));
            }
        }

        /// Clears suppression (`ConnectSession`) and immediately triggers active paging.
        /// When `mac` is `Some(valid_mac)`, pins outbound paging + inbound BT acceptance strictly
        /// to `valid_mac` for `BT_CONNECT_TARGET_WINDOW` (120 s) while preserving any OTHER phone's
        /// suppression so a displaced phone can never hijack a targeted 2-phone switch over BT!
        pub fn resume_connect(&self, mac: Option<String>) {
            let now = Instant::now();
            if let Ok(mut p) = self.explicit_pairing_until.lock() {
                *p = None;
            }
            let valid_target = mac
                .map(|s| s.to_ascii_uppercase())
                .filter(|s| parse_mac(s).is_some());
            if let Ok(mut h) = self.disconnect_hold.lock() {
                if let Some(ref target) = valid_target {
                    h.arm_connect_target(target, now, super::BT_CONNECT_TARGET_WINDOW);
                } else {
                    h.clear();
                }
            }
            if let Ok(mut p) = self.pause_paging.lock() {
                p.clear();
            }
            if let Some(m) = valid_target {
                if let Ok(mut ad) = self.acl_disconnected.lock() {
                    ad.on_acl_connected(&m);
                }
                if let Ok(mut g) = self.last_connected_mac.lock() {
                    *g = Some(m);
                }
            } else if let Ok(mut ad) = self.acl_disconnected.lock() {
                ad.clear();
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.reset_and_arm_triggered(now, Duration::ZERO);
            }
        }

        /// Refreshes the bounded `BT_CONNECT_TARGET_WINDOW` (120 s) deadline when `peer_mac`
        /// matches the currently targeted/pinned peer (e.g. on `AclConnected` / `WifiCredentialsSent`).
        pub fn refresh_connect_target(&self, peer_mac: &str) {
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.refresh_connect_target(peer_mac, Instant::now(), super::BT_CONNECT_TARGET_WINDOW);
            }
        }

        /// Clears explicit pairing and user-disconnect suppression once a newly bootstrapped peer
        /// finishes BT iAP2 `WifiCredentialsSent` (keeping any displaced phone suppressed and
        /// refreshing the target pin for `peer_mac` across the `"Use CarPlay?"` consent dwell).
        pub fn clear_explicit_pairing_mode_for_handoff(&self, peer_mac: Option<&str>) {
            if let Ok(mut p) = self.explicit_pairing_until.lock() {
                *p = None;
            }
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.clear_for_handoff(peer_mac, Instant::now(), super::BT_CONNECT_TARGET_WINDOW);
            }
        }

        /// Temporarily pauses outbound BT paging (monotonic extension; never shortens an active
        /// longer post-creds handoff pause).
        pub fn pause_paging_for(&self, dur: Duration) {
            if let Ok(mut g) = self.pause_paging.lock() {
                g.pause_generic(Instant::now(), dur);
            }
        }

        /// Pauses outbound BT paging after `WifiCredentialsSent` for `peer_mac` (`45 s` unpaired /
        /// `20 s` paired), deferring `BtPagerState` and guarding the pause against same-MAC
        /// `Device1.Connected` / `ServicesResolved` churn while `"Use CarPlay?"` is displayed.
        pub fn pause_paging_for_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
            let now = Instant::now();
            if let Ok(mut g) = self.pause_paging.lock() {
                g.pause_for_post_creds(peer_mac, now, dur);
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.defer_at_least(now, dur);
            }
        }

        /// Clears any generic outbound BT paging pause (e.g. after rejecting an unauthorized or
        /// suppressed RTSP peer so targeted BT paging resumes without a stall), while preserving
        /// any active post-`WifiCredentialsSent` `handoff_mac` pause so a stray displaced-peer
        /// probe can never wipe iOS's `"Use CarPlay?"` protection window.
        pub fn clear_paging_pause(&self) {
            if let Ok(mut g) = self.pause_paging.lock() {
                let _ = g.clear_generic(Instant::now());
            }
        }

        pub fn request_disconnect(&self, mac: Option<String>, clear_cache: bool) {
            let resolved_before_clear = mac
                .clone()
                .filter(|m| parse_mac(m).is_some())
                .or_else(|| self.last_connected_mac.lock().ok().and_then(|g| g.clone()))
                .or_else(|| read_bt_last(&self.bt_cache_path));
            if clear_cache {
                clear_bt_last(&self.bt_cache_path);
                if let Some(ref peer) = resolved_before_clear
                    && let Ok(mut rc) = self.refused_rfcomm.lock()
                {
                    rc.clear_peer(peer);
                }
                if let Ok(mut g) = self.last_connected_mac.lock() {
                    *g = None;
                }
            }
            if clear_cache {
                // Pause briefly so a forgotten phone is never re-paged before Disconnect completes
                self.pause_paging_for(Duration::from_secs(2));
            }
            // If `dbus-daemon` / `bluetoothd` have not come online yet (early deferred boot),
            // fire immediate kernel `MGMT_OP_DISCONNECT` directly without waiting for BlueZ!
            if !self.bluez_online.load(Ordering::Acquire) {
                if let Some(target_mac) = resolved_before_clear {
                    dispatch_async_disconnect(
                        &self.hci,
                        target_mac,
                        &self.acl_disconnected,
                        &self.on_status,
                    );
                }
                return;
            }
            if let Ok(mut guard) = self.disconnect_req.lock() {
                *guard = Some(match guard.take() {
                    Some((prev_mac, prev_clear)) => (mac.or(prev_mac), clear_cache || prev_clear),
                    None => (mac, clear_cache),
                });
            }
        }

        /// Handles CarPlay `disableBluetooth` while a wireless session is active:
        /// drops outbound BT paging & inbound profile re-triggers, requests non-discoverable /
        /// non-pairable when `manage_discoverable` is enabled, and disconnects the peer BT ACL
        /// (preserving `bt-last.txt`).
        pub fn disable_bluetooth_for_session(&self, mac: Option<String>, disconnect_acl: bool) {
            self.wifi_carplay_active.store(true, Ordering::SeqCst);
            self.disable_bt_for_session.store(true, Ordering::SeqCst);
            self.pause_paging_for(Duration::from_secs(10));
            if let Ok(mut pg) = self.pager.lock() {
                pg.defer_at_least(Instant::now(), Duration::from_secs(10));
            }
            if disconnect_acl {
                self.request_disconnect(mac, false);
            }
        }

        /// Synchronously disconnects the target peer BT ACL via BlueZ `Device1.Disconnect()` and
        /// waits up to `timeout` for `Device1.Connected == false` so `LMP_DETACH` completes over
        /// the air BEFORE `bt_coex_state=0` cuts BT airtime. Runs on the caller's thread using a
        /// dedicated D-Bus connection so the main `cprx-bluez` dispatch loop never blocks.
        pub fn disconnect_and_wait(
            &self,
            mac: Option<String>,
            clear_cache: bool,
            timeout: Duration,
        ) -> super::BtAclDisconnectResult {
            if clear_cache {
                clear_bt_last(&self.bt_cache_path);
                if let Ok(mut g) = self.last_connected_mac.lock() {
                    *g = None;
                }
                self.pause_paging_for(Duration::from_secs(2));
                if let Ok(mut pg) = self.pager.lock() {
                    pg.defer_at_least(Instant::now(), Duration::from_secs(2));
                }
            }
            let target_mac = mac
                .filter(|m| parse_mac(m).is_some())
                .or_else(|| self.last_connected_mac.lock().ok().and_then(|g| g.clone()))
                .or_else(|| read_bt_last(&self.bt_cache_path));
            let Some(peer_mac) = target_mac else {
                return super::BtAclDisconnectResult {
                    peer_mac: None,
                    confirmed: true,
                    elapsed_ms: 0,
                    via: "none",
                    error: None,
                };
            };
            let already_disc = self
                .acl_disconnected
                .lock()
                .map(|ad| !ad.should_execute_disconnect(&peer_mac))
                .unwrap_or(false);
            if already_disc {
                return super::BtAclDisconnectResult {
                    peer_mac: Some(peer_mac),
                    confirmed: true,
                    elapsed_ms: 0,
                    via: "skipped_already_disconnected",
                    error: None,
                };
            }
            let res = disconnect_peer_sync(&self.hci, &peer_mac, timeout);
            if let Ok(mut ad) = self.acl_disconnected.lock() {
                ad.record_disconnect_result(&peer_mac, res.confirmed, res.error.is_some());
            }
            res
        }

        /// Disconnects the target BT peer and arms explicit user-disconnect suppression:
        /// - If `preserve_pairing_bound` is `true` and a bounded `SetPairingMode(true)` window
        ///   is already active, updates the suppressed peer within that bounded window.
        /// - Otherwise suppresses outbound paging and unsolicited reconnects of the disconnected
        ///   peer indefinitely (no 25 s auto-reconnect), while still immediately allowing any
        ///   *other* newly paired peer, an explicit `resume_connect()`, or a user-initiated
        ///   inbound `Profile1.NewConnection` during an active pairing window.
        pub fn request_disconnect_user(
            &self,
            mac: Option<String>,
            clear_cache: bool,
            preserve_pairing_bound: bool,
        ) {
            let now = Instant::now();
            let resolved_mac = mac
                .clone()
                .or_else(|| self.last_connected_mac.lock().ok().and_then(|g| g.clone()))
                .or_else(|| read_bt_last(&self.bt_cache_path));
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.arm_user_disconnect(resolved_mac.as_deref(), now, preserve_pairing_bound, true);
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.defer_at_least(now, Duration::from_secs(2));
            }
            self.request_disconnect(mac, clear_cache);
        }

        /// Arms user-disconnect suppression & defers outbound paging WITHOUT issuing a blind
        /// `Device1.Disconnect()` against `last_connected_mac` / `bt-last.txt` (used when
        /// `DisconnectSession { bt_mac: None }` tears down a Wi-Fi CarPlay session whose BT MAC
        /// is unmapped or during an open pairing window so an unrelated phone's BT ACL is never killed).
        pub fn suppress_user_disconnect_without_acl_drop(&self, preserve_pairing_bound: bool) {
            let now = Instant::now();
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.arm_user_disconnect(None, now, preserve_pairing_bound, true);
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.defer_at_least(now, Duration::from_secs(2));
            }
        }

        /// Handles `ClearPairings` (and `ForgetDevice` when removing the last remaining pairing):
        /// clears `bt-last.txt`, in-memory `last_connected_mac`, and all suppression state
        /// WITHOUT arming a blank `(user_disconnected=true, suppressed_mac=None)` trap that would
        /// reject future inbound `Profile1.NewConnection` attempts, pauses paging briefly while
        /// bonds are removed, and disconnects any currently connected BT ACL.
        pub fn clear_all_pairings_disconnect(&self) {
            self.clear_all_pairings_disconnect_peer(None);
        }

        /// Variant of [`Self::clear_all_pairings_disconnect`] targeting an explicit `target_mac`
        /// when known (falling back to in-memory `last_connected_mac` / `bt-last.txt`).
        pub fn clear_all_pairings_disconnect_peer(&self, target_mac: Option<String>) {
            let now = Instant::now();
            let last_mem = self
                .last_connected_mac
                .lock()
                .ok()
                .and_then(|mut g| g.take());
            let active_mac = target_mac
                .filter(|m| parse_mac(m).is_some())
                .or(last_mem)
                .or_else(|| read_bt_last(&self.bt_cache_path));
            clear_bt_last(&self.bt_cache_path);
            clear_bt_rfcomm_channels(&bt_rfcomm_channels_path(&self.bt_cache_path));
            if let Ok(mut rc) = self.refused_rfcomm.lock() {
                rc.clear_all();
            }
            if let Ok(mut p) = self.explicit_pairing_until.lock() {
                *p = None;
            }
            if let Ok(mut p) = self.pause_paging.lock() {
                p.clear();
            }
            if let Ok(mut h) = self.disconnect_hold.lock() {
                h.clear_all_pairings();
            }
            if let Ok(mut pg) = self.pager.lock() {
                pg.reset_and_arm(now, Duration::from_secs(2));
            }
            self.request_disconnect(active_mac, true);
        }

        pub fn hci(&self) -> &str {
            &self.hci
        }
    }

    fn device_path_to_mac(dev_path: &str) -> Option<String> {
        let tail = dev_path.rsplit('/').next()?;
        let raw = tail.strip_prefix("dev_")?;
        let mac = raw.replace('_', ":");
        parse_mac(&mac)?;
        Some(mac.to_ascii_uppercase())
    }

    fn mac_to_device_path(hci: &str, mac: &str) -> String {
        format!(
            "/org/bluez/{}/dev_{}",
            hci,
            mac.to_ascii_uppercase().replace(':', "_")
        )
    }

    fn dispatch_async_disconnect(
        hci: &str,
        mac: String,
        acl_disconnected: &Arc<Mutex<super::AclDisconnectTracker>>,
        on_status: &Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) {
        let already_disc = acl_disconnected
            .lock()
            .map(|ad| !ad.should_execute_disconnect(&mac))
            .unwrap_or(false);
        if already_disc {
            on_status(BtStatusEvent::AclDisconnected {
                peer_mac: mac,
                confirmed: true,
                elapsed_ms: 0,
                via: "skipped_already_disconnected",
                error: None,
            });
            return;
        }
        let hci = hci.to_string();
        let acl_disc_t = Arc::clone(acl_disconnected);
        let on_status_disc = Arc::clone(on_status);
        if let Err(e) = thread::Builder::new()
            .name("cprx-bt-disc".into())
            .spawn(move || {
                let res = disconnect_peer_sync(&hci, &mac, super::POST_WIFI_DISCONNECT_WAIT);
                if let Ok(mut ad) = acl_disc_t.lock() {
                    ad.record_disconnect_result(&mac, res.confirmed, res.error.is_some());
                }
                on_status_disc(BtStatusEvent::AclDisconnected {
                    peer_mac: mac,
                    confirmed: res.confirmed,
                    elapsed_ms: res.elapsed_ms,
                    via: res.via,
                    error: res.error,
                });
            })
        {
            on_status(BtStatusEvent::Error(format!(
                "spawn cprx-bt-disc thread failed: {e}"
            )));
        }
    }

    fn disconnect_peer_sync(
        hci: &str,
        peer_mac: &str,
        timeout: Duration,
    ) -> super::BtAclDisconnectResult {
        let start = Instant::now();
        // Fast path: Linux kernel `MGMT_OP_DISCONNECT (0x0014)` tears down BR/EDR ACL directly
        // in ~15–155 ms (or confirms already-disconnected `0x02`/`0x0E` in <1 ms), bypassing
        // BlueZ's 2 s `DISCONNECT_TIMER` and working even before `dbus-daemon`/`bluetoothd` start.
        #[cfg(target_os = "linux")]
        let mgmt_res = Some(crate::bt_mgmt::linux::mgmt_disconnect_acl(
            hci, peer_mac, timeout,
        ));
        #[cfg(not(target_os = "linux"))]
        let mgmt_res = None;

        super::resolve_bt_disconnect_with(
            peer_mac,
            mgmt_res,
            start.elapsed().as_millis() as u64,
            super::system_dbus_socket_ready(),
            || {
                let dev_path = mac_to_device_path(hci, peer_mac);
                let conn = match Connection::new_system() {
                    Ok(c) => c,
                    Err(e) => {
                        return super::BtAclDisconnectResult {
                            peer_mac: Some(peer_mac.to_string()),
                            confirmed: false,
                            elapsed_ms: start.elapsed().as_millis() as u64,
                            via: "dbus",
                            error: Some(format!("dbus connect failed: {e}")),
                        };
                    }
                };
                let rem_for_dbus = timeout.saturating_sub(start.elapsed());
                let dbus_timeout = super::disconnect_dbus_timeout(rem_for_dbus);
                let dev_proxy = conn.with_proxy("org.bluez", &dev_path, dbus_timeout);
                if let Err(e) =
                    dev_proxy.method_call::<(), _, _, _>("org.bluez.Device1", "Disconnect", ())
                {
                    let msg = e.to_string();
                    if super::is_already_disconnected_dbus_err(&msg) {
                        return super::BtAclDisconnectResult {
                            peer_mac: Some(peer_mac.to_string()),
                            confirmed: true,
                            elapsed_ms: start.elapsed().as_millis() as u64,
                            via: "dbus",
                            error: None,
                        };
                    }
                    return super::BtAclDisconnectResult {
                        peer_mac: Some(peer_mac.to_string()),
                        confirmed: false,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        via: "dbus",
                        error: Some(msg),
                    };
                }
                let rem = timeout.saturating_sub(start.elapsed());
                let (confirmed, _) =
                    super::wait_for_bt_disconnect(rem, super::BT_DISCONNECT_POLL_INTERVAL, || {
                        match dev_proxy.get::<bool>("org.bluez.Device1", "Connected") {
                            Ok(conn_state) => conn_state,
                            Err(e) => !super::is_already_disconnected_dbus_err(&e.to_string()),
                        }
                    });
                super::BtAclDisconnectResult {
                    peer_mac: Some(peer_mac.to_string()),
                    confirmed,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    via: "dbus",
                    error: None,
                }
            },
        )
    }

    fn bluez_has_owner(conn: &Connection) -> bool {
        let dbus_proxy = conn.with_proxy(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            Duration::from_secs(1),
        );
        dbus_proxy
            .method_call::<(bool,), _, _, _>("org.freedesktop.DBus", "NameHasOwner", ("org.bluez",))
            .map(|(owned,)| owned)
            .unwrap_or(false)
    }

    fn get_bluez_owner(conn: &Connection) -> Option<String> {
        let dbus_proxy = conn.with_proxy(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            Duration::from_secs(1),
        );
        dbus_proxy
            .method_call::<(String,), _, _, _>(
                "org.freedesktop.DBus",
                "GetNameOwner",
                ("org.bluez",),
            )
            .ok()
            .map(|(owner,)| owner)
            .filter(|s| !s.is_empty())
    }

    fn probe_and_configure_adapter(
        conn: &Connection,
        adapter_path: &str,
        cfg: &BluezConfig,
        wifi_active: bool,
        on_status: &dyn Fn(BtStatusEvent),
    ) -> Option<(String, bool, bool)> {
        let proxy = conn.with_proxy("org.bluez", adapter_path, Duration::from_secs(2));
        // Single D-Bus `Properties.GetAll("org.bluez.Adapter1")` round-trip instead of 4 sequential calls!
        let props = proxy.get_all("org.bluez.Adapter1").ok()?;
        let addr = prop_cast::<String>(&props, "Address")?.clone();
        parse_mac(&addr)?;
        let already_powered = prop_cast::<bool>(&props, "Powered")
            .copied()
            .unwrap_or(false);
        let cur_alias = prop_cast::<String>(&props, "Alias").map(String::as_str);
        let mut d = prop_cast::<bool>(&props, "Discoverable")
            .copied()
            .unwrap_or(false);
        let mut p = prop_cast::<bool>(&props, "Pairable")
            .copied()
            .unwrap_or(false);

        if !already_powered {
            set_adapter_bool(&proxy, "Powered", true, on_status);
        }
        if cfg.manage_discoverable {
            if cur_alias != Some(cfg.alias.as_str()) {
                set_adapter_string(&proxy, "Alias", &cfg.alias, on_status);
            }
            let want_open = !wifi_active;
            if p != want_open {
                set_adapter_bool(&proxy, "Pairable", want_open, on_status);
                p = want_open;
            }
            if d != want_open {
                set_adapter_bool(&proxy, "Discoverable", want_open, on_status);
                d = want_open;
            }
        }
        Some((addr.to_ascii_uppercase(), d, p))
    }

    fn register_bluez_profiles(
        conn: &Connection,
        cfg: &BluezConfig,
        on_status: &dyn Fn(BtStatusEvent),
    ) -> bool {
        let mut all_ok = true;
        let bluez_root = conn.with_proxy("org.bluez", "/org/bluez", Duration::from_secs(3));
        // Register SSP Agent1 only when explicitly opted in (`CPRX_BT_MANAGE_AGENT=1`)
        // so the host supervisor stays the sole default BlueZ pairing agent.
        if cfg.manage_agent
            && let Ok(agent_path) = dbus::Path::new(AGENT_PATH)
        {
            if let Err(e) = bluez_root.method_call::<(), _, _, _>(
                "org.bluez.AgentManager1",
                "RegisterAgent",
                (agent_path.clone(), "NoInputNoOutput"),
            ) && !super::is_bluez_already_exists_err(e.name(), &e.to_string())
            {
                all_ok = false;
                on_status(BtStatusEvent::Error(format!(
                    "AgentManager1.RegisterAgent failed: {e}"
                )));
            }
            if let Err(e) = bluez_root.method_call::<(), _, _, _>(
                "org.bluez.AgentManager1",
                "RequestDefaultAgent",
                (agent_path,),
            ) {
                all_ok = false;
                on_status(BtStatusEvent::Error(format!(
                    "AgentManager1.RequestDefaultAgent failed: {e}"
                )));
            }
        }

        // Register iAP2 Accessory Server Profile (inbound from iPhone, ch 19 + SDP XML)
        if let Ok(srv_path) = dbus::Path::new(IAP2_SERVER_PROFILE_PATH) {
            let mut opts: PropMap = HashMap::new();
            opts.insert(
                "Role".into(),
                Variant(Box::new("server".to_string()) as Box<dyn RefArg>),
            );
            opts.insert(
                "Channel".into(),
                Variant(Box::new(IAP2_RFCOMM_CHANNEL) as Box<dyn RefArg>),
            );
            opts.insert(
                "RequireAuthentication".into(),
                Variant(Box::new(true) as Box<dyn RefArg>),
            );
            opts.insert(
                "RequireAuthorization".into(),
                Variant(Box::new(false) as Box<dyn RefArg>),
            );
            opts.insert(
                "ServiceRecord".into(),
                Variant(Box::new(IAP2_SDP_XML.to_string()) as Box<dyn RefArg>),
            );
            if let Err(e) = bluez_root.method_call::<(), _, _, _>(
                "org.bluez.ProfileManager1",
                "RegisterProfile",
                (srv_path, IAP2_ACCESSORY_UUID, opts),
            ) && !super::is_bluez_already_exists_err(e.name(), &e.to_string())
            {
                all_ok = false;
                on_status(BtStatusEvent::Error(format!(
                    "RegisterProfile iAP2 server failed: {e}"
                )));
            }
        }

        // Register iAP2 Phone Client Profile (outbound ConnectProfile to iPhone ...deafdecacafe).
        // Must NOT include Channel, ServiceRecord, OR AutoConnect=true:
        // - Omitting Channel/ServiceRecord lets BlueZ resolve iPhone's RFCOMM channel via SDP.
        // - Omitting AutoConnect prevents BlueZ from fighting SSP/inbound ch 19 with unsolicited
        //   ext_connect() storms (Connection refused / RFCOMM glare).
        if let Ok(cli_path) = dbus::Path::new(IAP2_CLIENT_PROFILE_PATH) {
            let mut cli_opts: PropMap = HashMap::new();
            cli_opts.insert(
                "Role".into(),
                Variant(Box::new("client".to_string()) as Box<dyn RefArg>),
            );
            if let Err(e) = bluez_root.method_call::<(), _, _, _>(
                "org.bluez.ProfileManager1",
                "RegisterProfile",
                (cli_path, IAP2_PHONE_UUID, cli_opts),
            ) && !super::is_bluez_already_exists_err(e.name(), &e.to_string())
            {
                all_ok = false;
                on_status(BtStatusEvent::Error(format!(
                    "RegisterProfile iAP2 client failed: {e}"
                )));
            }
        }

        // Register CarPlay EIR UUID so iOS Settings -> General -> CarPlay discovers the head unit
        if let Ok(eir_path) = dbus::Path::new(CARPLAY_EIR_PROFILE_PATH) {
            let mut eir_opts: PropMap = HashMap::new();
            eir_opts.insert(
                "Role".into(),
                Variant(Box::new("server".to_string()) as Box<dyn RefArg>),
            );
            eir_opts.insert(
                "Name".into(),
                Variant(Box::new("CarPlay".to_string()) as Box<dyn RefArg>),
            );
            if let Err(e) = bluez_root.method_call::<(), _, _, _>(
                "org.bluez.ProfileManager1",
                "RegisterProfile",
                (eir_path, CARPLAY_ACCESSORY_EIR_UUID, eir_opts),
            ) && !super::is_bluez_already_exists_err(e.name(), &e.to_string())
            {
                all_ok = false;
                on_status(BtStatusEvent::Error(format!(
                    "RegisterProfile CarPlay EIR failed: {e}"
                )));
            }
        }
        all_ok
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_rfcomm_worker(
        fd: RawFd,
        peer_mac: String,
        persist_bt_last: bool,
        cfg: &BluezConfig,
        adapter_mac_state: &Arc<Mutex<(String, [u8; 6])>>,
        last_connected_mac: &Arc<Mutex<Option<String>>>,
        acl_disconnected: &Arc<Mutex<super::AclDisconnectTracker>>,
        mfi: &Arc<dyn MfiProvider>,
        stop: &Arc<AtomicBool>,
        active_rfcomm: &Arc<AtomicBool>,
        pager: &Arc<Mutex<super::BtPagerState>>,
        on_status: &Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) {
        // Caller must have already claimed `active_rfcomm` via `compare_exchange(false, true)`.
        let active_guard = AtomicFlagResetGuard(Arc::clone(active_rfcomm));

        let serial = format!(
            "CP{:02X}{:02X}{:02X}{:02X}",
            cfg.wifi_bssid[2], cfg.wifi_bssid[3], cfg.wifi_bssid[4], cfg.wifi_bssid[5]
        );
        let adapter_mac_bytes = adapter_mac_state.lock().map(|g| g.1).unwrap_or([0u8; 6]);
        let audio_ready_t = Arc::clone(&cfg.audio_output_ready);
        let enable_call_state = !audio_ready_t.load(Ordering::Acquire);
        let sess_cfg = Iap2SessionConfig {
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
        };

        let peer_mac_post_spawn = peer_mac.clone();
        let mfi_t = Arc::clone(mfi);
        let stop_t = Arc::clone(stop);
        let on_status_t = Arc::clone(on_status);
        let pager_t = Arc::clone(pager);
        // Spawn `cprx-iap2-bt` BEFORE `on_status(AclConnected)` and any persistent `bt-last.txt`
        // disk I/O so `iAP2_DETECT #1` hits the wire in < 1 ms regardless of callback or storage
        // work, and `AclConnected` is skipped if thread spawn fails.
        if let Err(e) = thread::Builder::new()
            .name("cprx-iap2-bt".into())
            .spawn(move || {
                let _active_guard = active_guard;
                let mut wifi_creds_sent = false;
                let res = run_rfcomm_session_with_readiness(
                    fd,
                    sess_cfg,
                    mfi_t,
                    stop_t,
                    audio_ready_t,
                    |ev| {
                        if matches!(ev, Iap2Event::WifiCredentialsSent) {
                            wifi_creds_sent = true;
                        }
                        on_status_t(BtStatusEvent::Iap2Event {
                            peer_mac: peer_mac.clone(),
                            event: ev,
                        });
                    },
                );
                let outcome = match res {
                    Ok(out) => out,
                    Err((out, e)) => {
                        on_status_t(BtStatusEvent::Error(format!("BT iAP2 session error: {e}")));
                        // Back off 5 s after auth/identification errors so we don't thrash BT
                        if let Ok(mut pg) = pager_t.lock() {
                            pg.defer_at_least(Instant::now(), Duration::from_secs(5));
                        }
                        out
                    }
                };
                drop(_active_guard);
                // `run_rfcomm_session` has already closed `fd` via FdGuard.
                on_status_t(BtStatusEvent::RfcommClosed {
                    peer_mac,
                    wifi_creds_sent,
                    close_reason: outcome.close_reason,
                    elapsed_ms: outcome.elapsed_ms,
                    unacked: outcome.unacked,
                });
            })
        {
            unsafe {
                libc::close(fd);
            }
            // `_active_guard` dropped automatically here on spawn failure
            on_status(BtStatusEvent::Error(format!(
                "spawn cprx-iap2-bt thread failed: {e}"
            )));
            return;
        }

        if parse_mac(&peer_mac_post_spawn).is_some_and(|m| m != [0u8; 6]) {
            if let Ok(mut ad) = acl_disconnected.lock() {
                ad.on_acl_connected(&peer_mac_post_spawn);
            }
            if let Ok(mut g) = last_connected_mac.lock() {
                *g = Some(peer_mac_post_spawn.clone());
            }
        }
        on_status(BtStatusEvent::AclConnected {
            peer_mac: peer_mac_post_spawn.clone(),
        });

        if super::should_persist_bt_last(persist_bt_last, &peer_mac_post_spawn)
            && let Err(e) = write_bt_last(&cfg.bt_cache_path, &peer_mac_post_spawn)
            && !is_read_only_fs_err(&e)
        {
            on_status(BtStatusEvent::Error(format!(
                "write bt_last cache failed: {e}"
            )));
        }
    }

    /// Zero-D-Bus cold-boot fast connector: runs immediately at `DAEMON_START + ~5 ms` before
    /// `dbus-daemon` / `bluetoothd` even start, bringing up `hci0` via Linux MGMT (`SET_BREDR`,
    /// `SET_SSP`, `LOAD_LINK_KEYS`, `SET_POWERED`) if cold and dialing `(bt_last, cached_rc_channel)`
    /// directly over `AF_BLUETOOTH` `BTPROTO_RFCOMM` (`BT_SECURITY_MEDIUM`).
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn run_direct_rfcomm_boot_fast_path(
        cfg: BluezConfig,
        mfi: Arc<dyn MfiProvider>,
        stop: Arc<AtomicBool>,
        wifi_carplay_active: Arc<AtomicBool>,
        explicit_pairing_until: Arc<Mutex<Option<Instant>>>,
        pause_paging: Arc<Mutex<super::PagingPauseState>>,
        last_connected_mac: Arc<Mutex<Option<String>>>,
        acl_disconnected: Arc<Mutex<super::AclDisconnectTracker>>,
        disconnect_hold: Arc<Mutex<super::DisconnectHoldState>>,
        adapter_mac_state: Arc<Mutex<(String, [u8; 6])>>,
        active_rfcomm: Arc<AtomicBool>,
        page_in_flight: Arc<AtomicBool>,
        pager: Arc<Mutex<super::BtPagerState>>,
        refused_rfcomm: Arc<Mutex<super::RefusedRfcommCache>>,
        on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) {
        let Some(peer_mac) = read_bt_last(&cfg.bt_cache_path) else {
            return;
        };
        let Some(peer_bytes) = parse_mac(&peer_mac) else {
            return;
        };
        let channels_path = bt_rfcomm_channels_path(&cfg.bt_cache_path);
        let Some(channel) = read_bt_rfcomm_channel(&channels_path, &peer_mac) else {
            return;
        };
        if refused_rfcomm
            .lock()
            .map(|rc| rc.is_refused(&peer_mac, channel))
            .unwrap_or(false)
        {
            return;
        }

        let is_suppressed = || {
            let now = Instant::now();
            stop.load(Ordering::Relaxed)
                || wifi_carplay_active.load(Ordering::Relaxed)
                || active_rfcomm.load(Ordering::Relaxed)
                || explicit_pairing_until
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|u| now < u)
                || pause_paging
                    .lock()
                    .map(|p| p.is_paused(now))
                    .unwrap_or(false)
                || disconnect_hold
                    .lock()
                    .map(|h| h.is_paging_suppressed(now))
                    .unwrap_or(false)
        };
        if is_suppressed() {
            return;
        }
        if page_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let _page_guard = AtomicFlagResetGuard(Arc::clone(&page_in_flight));

        let local_adapter_mac = match crate::bt_mgmt::linux::ensure_hci_ready_for_direct_rfcomm(
            &cfg.hci,
            &cfg.bt_lib_dir,
            &stop,
            Duration::from_millis(1_500),
        ) {
            Ok((info, warnings)) => {
                for w in warnings {
                    on_status(BtStatusEvent::Error(w));
                }
                let adapter_str = format_mac(&info.adapter_mac);
                if let Ok(mut g) = adapter_mac_state.lock() {
                    *g = (adapter_str.clone(), info.adapter_mac);
                }
                on_status(BtStatusEvent::HciReady {
                    adapter_mac: adapter_str,
                });
                Some(info.adapter_mac)
            }
            Err(reason) => {
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome: format!("mgmt_fallback({reason})"),
                });
                return;
            }
        };

        if is_suppressed() {
            return;
        }

        on_status(BtStatusEvent::PageSent {
            peer_mac: peer_mac.clone(),
        });

        match crate::bt_mgmt::linux::connect_direct_rfcomm(
            local_adapter_mac,
            peer_bytes,
            channel,
            super::DIRECT_RFCOMM_BOOT_TIMEOUT,
            is_suppressed,
        ) {
            DirectRfcommOutcome::Connected(fd) => {
                if is_suppressed()
                    || active_rfcomm
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err()
                {
                    unsafe {
                        libc::close(fd);
                    }
                    return;
                }
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac: peer_mac.clone(),
                    channel,
                    outcome: "connected".into(),
                });
                // `peer_mac` was just read verbatim from `bt-last.txt` above: skip redundant disk I/O!
                spawn_rfcomm_worker(
                    fd,
                    peer_mac,
                    false,
                    &cfg,
                    &adapter_mac_state,
                    &last_connected_mac,
                    &acl_disconnected,
                    &mfi,
                    &stop,
                    &active_rfcomm,
                    &pager,
                    &on_status,
                );
            }
            DirectRfcommOutcome::ChannelRefused => {
                if let Ok(mut rc) = refused_rfcomm.lock() {
                    rc.record_refused(&peer_mac, channel);
                }
                if let Err(e) = remove_bt_rfcomm_channel(&channels_path, &peer_mac)
                    && !is_read_only_fs_err(&e)
                {
                    on_status(BtStatusEvent::Error(format!(
                        "remove stale bt-rfcomm-channels entry failed: {e}"
                    )));
                }
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome: "channel_refused_fallback".into(),
                });
            }
            DirectRfcommOutcome::TimedOut => {
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome: "timeout_fallback".into(),
                });
            }
            DirectRfcommOutcome::Aborted => {
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome: "aborted".into(),
                });
            }
            DirectRfcommOutcome::Unavailable(msg) => {
                on_status(BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome: format!("unavailable_fallback({msg})"),
                });
            }
        }
    }

    /// Starts the Direct-RFCOMM cold-boot fast path AND the BlueZ D-Bus manager thread
    /// (profile + EIR + SSP agent + bounded reconnect pager, tolerant of deferred D-Bus startup).
    pub fn spawn_bluez_manager<F>(
        cfg: BluezConfig,
        mfi: Arc<dyn MfiProvider>,
        stop: Arc<AtomicBool>,
        on_status: F,
    ) -> BluezControl
    where
        F: Fn(BtStatusEvent) + Send + Sync + 'static,
    {
        let wifi_carplay_active = Arc::new(AtomicBool::new(false));
        let bluez_online = Arc::new(AtomicBool::new(false));
        let explicit_pairing_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let pause_paging = Arc::new(Mutex::new(super::PagingPauseState::default()));
        let last_connected_mac: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let disconnect_hold = Arc::new(Mutex::new(super::DisconnectHoldState::default()));
        let disconnect_req: DisconnectReqSlot = Arc::new(Mutex::new(None));
        let acl_disconnected = Arc::new(Mutex::new(super::AclDisconnectTracker::default()));
        let disable_bt_for_session = Arc::new(AtomicBool::new(false));
        let pager = Arc::new(Mutex::new(super::BtPagerState::new(Instant::now())));
        let refused_rfcomm = Arc::new(Mutex::new(super::RefusedRfcommCache::default()));
        let active_rfcomm = Arc::new(AtomicBool::new(false));
        let page_in_flight = Arc::new(AtomicBool::new(false));
        let initial_adapter_mac = cfg
            .explicit_bt_mac
            .as_deref()
            .and_then(parse_mac)
            .map(|b| (format_mac(&b), b))
            .unwrap_or_else(|| (String::new(), [0u8; 6]));
        let adapter_mac_state = Arc::new(Mutex::new(initial_adapter_mac));
        let on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync> = Arc::new(on_status);

        let control = BluezControl {
            hci: cfg.hci.clone(),
            bt_cache_path: cfg.bt_cache_path.clone(),
            wifi_carplay_active: Arc::clone(&wifi_carplay_active),
            bluez_online: Arc::clone(&bluez_online),
            explicit_pairing_until: Arc::clone(&explicit_pairing_until),
            pause_paging: Arc::clone(&pause_paging),
            last_connected_mac: Arc::clone(&last_connected_mac),
            disconnect_hold: Arc::clone(&disconnect_hold),
            disconnect_req: Arc::clone(&disconnect_req),
            acl_disconnected: Arc::clone(&acl_disconnected),
            disable_bt_for_session: Arc::clone(&disable_bt_for_session),
            pager: Arc::clone(&pager),
            refused_rfcomm: Arc::clone(&refused_rfcomm),
            on_status: Arc::clone(&on_status),
        };

        // Kick off zero-D-Bus Direct-RFCOMM fast connect FIRST (fires within ~5–15 ms of DAEMON_START
        // when `bt-last.txt` + `bt-rfcomm-channels.txt` + BlueZ `[LinkKey]` are present!).
        #[cfg(target_os = "linux")]
        {
            let cfg_d = cfg.clone();
            let mfi_d = Arc::clone(&mfi);
            let stop_d = Arc::clone(&stop);
            let wifi_d = Arc::clone(&wifi_carplay_active);
            let exp_d = Arc::clone(&explicit_pairing_until);
            let pause_d = Arc::clone(&pause_paging);
            let last_d = Arc::clone(&last_connected_mac);
            let acl_d = Arc::clone(&acl_disconnected);
            let hold_d = Arc::clone(&disconnect_hold);
            let ad_d = Arc::clone(&adapter_mac_state);
            let rf_d = Arc::clone(&active_rfcomm);
            let pif_d = Arc::clone(&page_in_flight);
            let pg_d = Arc::clone(&pager);
            let ref_d = Arc::clone(&refused_rfcomm);
            let cb_d = Arc::clone(&on_status);
            if let Err(e) = thread::Builder::new()
                .name("cprx-bt-direct".into())
                .spawn(move || {
                    run_direct_rfcomm_boot_fast_path(
                        cfg_d, mfi_d, stop_d, wifi_d, exp_d, pause_d, last_d, acl_d, hold_d, ad_d,
                        rf_d, pif_d, pg_d, ref_d, cb_d,
                    );
                })
            {
                on_status(BtStatusEvent::Error(format!(
                    "spawn cprx-bt-direct thread failed: {e}"
                )));
            }
        }

        thread::Builder::new()
            .name("cprx-bluez".into())
            .spawn(move || {
                run_bluez_loop(
                    cfg,
                    mfi,
                    stop,
                    wifi_carplay_active,
                    bluez_online,
                    explicit_pairing_until,
                    pause_paging,
                    last_connected_mac,
                    disconnect_hold,
                    disconnect_req,
                    acl_disconnected,
                    disable_bt_for_session,
                    adapter_mac_state,
                    active_rfcomm,
                    page_in_flight,
                    pager,
                    refused_rfcomm,
                    on_status,
                );
            })
            .expect("spawn cprx-bluez thread");

        control
    }

    fn set_adapter_bool(
        proxy: &dbus::blocking::Proxy<'_, &Connection>,
        prop: &str,
        val: bool,
        on_status: &dyn Fn(BtStatusEvent),
    ) {
        if let Err(e) = proxy.set("org.bluez.Adapter1", prop, val) {
            on_status(BtStatusEvent::Error(format!(
                "Adapter1.Set({prop}={val}) failed: {e}"
            )));
        }
    }

    fn set_adapter_string(
        proxy: &dbus::blocking::Proxy<'_, &Connection>,
        prop: &str,
        val: &str,
        on_status: &dyn Fn(BtStatusEvent),
    ) {
        if let Err(e) = proxy.set("org.bluez.Adapter1", prop, val.to_string()) {
            on_status(BtStatusEvent::Error(format!(
                "Adapter1.Set({prop}={val:?}) failed: {e}"
            )));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_bluez_loop(
        cfg: BluezConfig,
        mfi: Arc<dyn MfiProvider>,
        stop: Arc<AtomicBool>,
        wifi_carplay_active: Arc<AtomicBool>,
        bluez_online_flag: Arc<AtomicBool>,
        explicit_pairing_until: Arc<Mutex<Option<Instant>>>,
        pause_paging: Arc<Mutex<super::PagingPauseState>>,
        last_connected_mac: Arc<Mutex<Option<String>>>,
        disconnect_hold: Arc<Mutex<super::DisconnectHoldState>>,
        disconnect_req: DisconnectReqSlot,
        acl_disconnected: Arc<Mutex<super::AclDisconnectTracker>>,
        disable_bt_for_session: Arc<AtomicBool>,
        adapter_mac_state: Arc<Mutex<(String, [u8; 6])>>,
        active_rfcomm: Arc<AtomicBool>,
        page_in_flight: Arc<AtomicBool>,
        pager: Arc<Mutex<super::BtPagerState>>,
        refused_rfcomm: Arc<Mutex<super::RefusedRfcommCache>>,
        on_status: Arc<dyn Fn(BtStatusEvent) + Send + Sync>,
    ) {
        // Gracefully tolerate deferred `dbus-daemon` startup (e.g., host starts D-Bus + BlueZ
        // asynchronously after early init): poll every 25 ms during the initial 10 s window, then
        // step down to calm 200 ms backoff with zero spam or crash.
        let dbus_wait_start = Instant::now();
        let conn = loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match Connection::new_system() {
                Ok(c) => break c,
                Err(_) => thread::sleep(super::dbus_connect_retry_interval(
                    dbus_wait_start.elapsed(),
                )),
            }
        };

        // Wait for `org.bluez` owner (checked via NameHasOwner before calling org.bluez) AND hci0,
        // emitting rate-limited `BT_WAITING_HCI` after 5 s if BlueZ or hci0 is absent (unless
        // CarPlay already connected via zero-D-Bus Direct-RFCOMM!).
        let adapter_path = format!("/org/bluez/{}", cfg.hci);
        let wait_start = Instant::now();
        let mut next_hci_warn_at = wait_start + super::HCI_WAIT_WARN_INITIAL;
        let (initial_mac, init_disc, init_pair) = loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let bluez_online = bluez_has_owner(&conn);
            if bluez_online
                && let Some(found) = probe_and_configure_adapter(
                    &conn,
                    &adapter_path,
                    &cfg,
                    wifi_carplay_active.load(Ordering::Relaxed),
                    on_status.as_ref(),
                )
            {
                break found;
            }
            let now = Instant::now();
            if now >= next_hci_warn_at {
                let paused = pause_paging
                    .lock()
                    .map(|p| p.is_paused(now))
                    .unwrap_or(false);
                if !super::late_bluez_suppress_wait_or_page(
                    wifi_carplay_active.load(Ordering::Relaxed),
                    paused,
                ) {
                    on_status(BtStatusEvent::WaitingHci {
                        hci: cfg.hci.clone(),
                        elapsed_s: wait_start.elapsed().as_secs(),
                        bluez_online,
                    });
                }
                next_hci_warn_at = now + super::HCI_WAIT_WARN_INTERVAL;
            }
            thread::sleep(super::dbus_connect_retry_interval(wait_start.elapsed()));
        };

        let pairing_tracker = Arc::new(Mutex::new(super::AdapterPairingTracker::new(
            init_disc, init_pair,
        )));
        // Only treat Adapter1.Discoverable as an external *Pair Phone* window when the host supervisor
        // owns discoverability (`!cfg.manage_discoverable`); standalone mode toggles it itself!
        if !cfg.manage_discoverable && init_disc {
            on_status(BtStatusEvent::AdapterPairingWindow { active: true });
        }

        if let Ok(mut g) = adapter_mac_state.lock() {
            *g = (
                initial_mac.clone(),
                parse_mac(&initial_mac).unwrap_or([0u8; 6]),
            );
        }
        bluez_online_flag.store(true, Ordering::SeqCst);
        let rereg_seq = Arc::new(AtomicU32::new(0));

        // Subscribe to `org.freedesktop.DBus.NameOwnerChanged` strictly BEFORE querying
        // `GetNameOwner("org.bluez")` so a `bluetoothd` restart during startup is never missed.
        let mut mr_owner = MatchRule::new_signal("org.freedesktop.DBus", "NameOwnerChanged");
        mr_owner.sender = Some("org.freedesktop.DBus".into());
        if let Err(e) = conn.add_match_no_cb(&mr_owner.match_str()) {
            on_status(BtStatusEvent::Error(format!(
                "D-Bus add_match(NameOwnerChanged) failed: {e}"
            )));
        }
        let owner_tracker = Arc::new(Mutex::new(super::BluezOwnerTracker::new(get_bluez_owner(
            &conn,
        ))));
        {
            let tracker_sig = Arc::clone(&owner_tracker);
            let online_sig = Arc::clone(&bluez_online_flag);
            let rereg_seq_sig = Arc::clone(&rereg_seq);
            let on_status_sig = Arc::clone(&on_status);
            conn.start_receive(
                mr_owner,
                Box::new(move |msg, _conn| {
                    let mut iter = msg.iter_init();
                    let name = iter.read::<&str>().unwrap_or("");
                    let _old_owner = iter.read::<&str>().unwrap_or("");
                    let new_owner = iter.read::<&str>().unwrap_or("");
                    let action = tracker_sig
                        .lock()
                        .map(|mut t| t.on_name_owner_changed(name, new_owner))
                        .unwrap_or(super::BluezOwnerAction::Noop);
                    match action {
                        super::BluezOwnerAction::Noop => {}
                        super::BluezOwnerAction::WentOffline => {
                            online_sig.store(false, Ordering::SeqCst);
                            on_status_sig(BtStatusEvent::Error(
                                "org.bluez owner lost (bluetoothd stopped/restarting)".into(),
                            ));
                        }
                        super::BluezOwnerAction::NeedsReregister => {
                            online_sig.store(true, Ordering::SeqCst);
                            rereg_seq_sig.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    true
                }),
            );
        }

        // Subscribe to BlueZ Device1 PropertiesChanged(Connected=true | ServicesResolved=true)
        // using lightweight `add_match_no_cb` + `Iter` (zero PropMap/ReadAll monomorphization bloat):
        // - `ServicesResolved=true`: SDP finished -> fire ConnectProfile immediately (0 ms).
        // - `Connected=true` only: settle 300 ms so SSP & inbound RFCOMM ch 19 win without glare.
        {
            let pager_sig = Arc::clone(&pager);
            let last_mac_sig = Arc::clone(&last_connected_mac);
            let acl_disc_sig = Arc::clone(&acl_disconnected);
            let active_rf_sig = Arc::clone(&active_rfcomm);
            let wifi_sig = Arc::clone(&wifi_carplay_active);
            let exp_pair_sig = Arc::clone(&explicit_pairing_until);
            let pause_sig = Arc::clone(&pause_paging);
            let hold_sig = Arc::clone(&disconnect_hold);
            let manage_disc = cfg.manage_discoverable;
            let adapter_path_sig = adapter_path.clone();
            let pairing_tr_sig = Arc::clone(&pairing_tracker);
            let on_status_sig = Arc::clone(&on_status);
            let mr = MatchRule::new_signal("org.freedesktop.DBus.Properties", "PropertiesChanged");
            if let Err(e) = conn.add_match_no_cb(&mr.match_str()) {
                on_status(BtStatusEvent::Error(format!(
                    "D-Bus add_match(PropertiesChanged) failed: {e}"
                )));
            }
            conn.start_receive(
                mr,
                Box::new(move |msg, _conn| {
                    let mut iter = msg.iter_init();
                    let iface_name = iter.read::<&str>().unwrap_or("");
                    if iface_name == "org.bluez.Device1"
                        && let Some(mut arr) = iter.recurse(ArgType::Array)
                    {
                        let mut saw_connected = false;
                        let mut saw_services_resolved = false;
                        while let Some(mut entry) = arr.recurse(ArgType::DictEntry) {
                            let key = entry.read::<&str>().unwrap_or("");
                            if (key == "Connected" || key == "ServicesResolved")
                                && let Some(mut var) = entry.recurse(ArgType::Variant)
                                && var.get::<bool>() == Some(true)
                            {
                                if key == "ServicesResolved" {
                                    saw_services_resolved = true;
                                } else {
                                    saw_connected = true;
                                }
                            }
                            if !arr.next() {
                                break;
                            }
                        }
                        if (saw_connected || saw_services_resolved)
                            && let Some(mac) = msg.path().and_then(|p| device_path_to_mac(&p))
                            && let Ok(mut ad) = acl_disc_sig.lock()
                        {
                            ad.on_acl_connected(&mac);
                        }
                        if (saw_connected || saw_services_resolved)
                            && !wifi_sig.load(Ordering::Relaxed)
                            && !active_rf_sig.load(Ordering::Relaxed)
                        {
                            let now = Instant::now();
                            let in_pairing = exp_pair_sig
                                .lock()
                                .ok()
                                .and_then(|g| *g)
                                .is_some_and(|u| now < u)
                                || (!manage_disc
                                    && pairing_tr_sig
                                        .lock()
                                        .map(|t| t.is_active())
                                        .unwrap_or(false));
                            let peer_mac = msg.path().and_then(|p| device_path_to_mac(&p));
                            let allowed = match peer_mac.as_deref() {
                                Some(mac) => hold_sig
                                    .lock()
                                    .map(|mut h| h.on_device_connected(mac, now, in_pairing))
                                    .unwrap_or(true),
                                None => hold_sig
                                    .lock()
                                    .map(|h| {
                                        !h.is_paging_suppressed(now)
                                            && (in_pairing
                                                || h.active_connect_target(now).is_none())
                                    })
                                    .unwrap_or(false),
                            };
                            if allowed {
                                let wake_pager = pause_sig
                                    .lock()
                                    .map(|mut p| {
                                        p.should_wake_on_device_connected(peer_mac.as_deref(), now)
                                    })
                                    .unwrap_or(true);
                                if wake_pager {
                                    if let Some(mac) = peer_mac
                                        && let Ok(mut g) = last_mac_sig.lock()
                                    {
                                        *g = Some(mac);
                                    }
                                    if let Ok(mut pg) = pager_sig.lock() {
                                        pg.on_device_connected_signal(now, saw_services_resolved);
                                    }
                                }
                            }
                        }
                    } else if !manage_disc
                        && iface_name == "org.bluez.Adapter1"
                        && msg.path().is_some_and(|p| *p == adapter_path_sig)
                        && let Some(mut arr) = iter.recurse(ArgType::Array)
                    {
                        let mut disc_upd = None;
                        let mut pair_upd = None;
                        while let Some(mut entry) = arr.recurse(ArgType::DictEntry) {
                            let key = entry.read::<&str>().unwrap_or("");
                            if (key == "Discoverable" || key == "Pairable")
                                && let Some(mut var) = entry.recurse(ArgType::Variant)
                                && let Some(val) = var.get::<bool>()
                            {
                                if key == "Discoverable" {
                                    disc_upd = Some(val);
                                } else {
                                    pair_upd = Some(val);
                                }
                            }
                            if !arr.next() {
                                break;
                            }
                        }
                        if (disc_upd.is_some() || pair_upd.is_some())
                            && let Ok(mut tr) = pairing_tr_sig.lock()
                            && let Some(active) = tr.update(disc_upd, pair_upd)
                        {
                            on_status_sig(BtStatusEvent::AdapterPairingWindow { active });
                        }
                    }
                    true
                }),
            );
        }

        // Register incoming method call handler for Profile1 and Agent1 BEFORE calling RegisterProfile.
        {
            let cfg_c = cfg.clone();
            let mfi_c = Arc::clone(&mfi);
            let stop_c = Arc::clone(&stop);
            let on_status_c = Arc::clone(&on_status);
            let active_rfcomm_c = Arc::clone(&active_rfcomm);
            let adapter_mac_c = Arc::clone(&adapter_mac_state);
            let wifi_nc = Arc::clone(&wifi_carplay_active);
            let exp_pair_nc = Arc::clone(&explicit_pairing_until);
            let pairing_tr_nc = Arc::clone(&pairing_tracker);
            let manage_disc_nc = cfg.manage_discoverable;
            let last_mac_c = Arc::clone(&last_connected_mac);
            let acl_disc_nc = Arc::clone(&acl_disconnected);
            let pager_c = Arc::clone(&pager);
            let hold_nc = Arc::clone(&disconnect_hold);
            let refused_nc = Arc::clone(&refused_rfcomm);
            let bt_cache_c = cfg.bt_cache_path.clone();

            conn.start_receive(
                MatchRule::new_method_call(),
                Box::new(move |msg, conn| {
                    let iface = msg.interface().map(|i| i.to_string()).unwrap_or_default();
                    let member = msg.member().map(|m| m.to_string()).unwrap_or_default();

                    if iface == "org.bluez.Agent1" {
                        let reply = match member.as_str() {
                            "RequestPinCode" => msg.method_return().append1("0000"),
                            "RequestPasskey" => msg.method_return().append1(0u32),
                            _ => msg.method_return(),
                        };
                        if conn.send(reply).is_err() {
                            on_status_c(BtStatusEvent::Error(format!(
                                "D-Bus Agent1.{member} reply send failed"
                            )));
                        }
                        return true;
                    }

                    if iface == "org.bluez.Profile1" {
                        if member == "NewConnection" {
                            let mut iter = msg.iter_init();
                            let dev_path = iter
                                .read::<dbus::Path<'_>>()
                                .map(|p| p.to_string())
                                .unwrap_or_default();
                            let owned_fd = iter.read::<OwnedFd>().ok();
                            let peer_mac = device_path_to_mac(&dev_path)
                                .unwrap_or_else(|| "00:00:00:00:00:00".into());

                            // Never run redundant BT iAP2 Wi-Fi bootstrap while Wi-Fi CarPlay is
                            // already live (prevents iOS BT ACL flaps from triggering a duplicate
                            // 0x5703 Wi-Fi re-association mid-session).
                            if wifi_nc.load(Ordering::Relaxed) {
                                if conn
                                    .send(msg.error(
                                        &dbus::strings::ErrorName::from("org.bluez.Error.Rejected"),
                                        c"wifi_carplay_active: ignoring redundant BT iAP2 bootstrap",
                                    ))
                                    .is_err()
                                {
                                    on_status_c(BtStatusEvent::Error(format!(
                                        "D-Bus Profile1.NewConnection reject send failed for {peer_mac}"
                                    )));
                                }
                                return true;
                            }

                            let now = Instant::now();
                            let in_pairing = exp_pair_nc
                                .lock()
                                .ok()
                                .and_then(|g| *g)
                                .is_some_and(|u| now < u)
                                || (!manage_disc_nc
                                    && pairing_tr_nc
                                        .lock()
                                        .map(|t| t.is_active())
                                        .unwrap_or(false));
                            let allowed = if parse_mac(&peer_mac).is_some()
                                && peer_mac != "00:00:00:00:00:00"
                            {
                                hold_nc
                                    .lock()
                                    .map(|mut h| {
                                        h.on_inbound_profile_connection(&peer_mac, now, in_pairing)
                                    })
                                    .unwrap_or(true)
                            } else {
                                in_pairing
                                    || hold_nc
                                        .lock()
                                        .map(|h| {
                                            h.active_connect_target(now).is_none()
                                                && (!h.is_user_disconnected()
                                                    || h.suppressed_mac().is_none())
                                        })
                                        .unwrap_or(true)
                            };
                            if !allowed {
                                if conn
                                    .send(msg.error(
                                        &dbus::strings::ErrorName::from("org.bluez.Error.Rejected"),
                                        c"reconnect_suppressed: suppressing held peer reconnect",
                                    ))
                                    .is_err()
                                {
                                    on_status_c(BtStatusEvent::Error(format!(
                                        "D-Bus Profile1.NewConnection suppress-reply send failed for {peer_mac}"
                                    )));
                                }
                                return true;
                            }

                            if conn.send(msg.method_return()).is_err() {
                                on_status_c(BtStatusEvent::Error(format!(
                                    "D-Bus Profile1.NewConnection ack send failed for {peer_mac}"
                                )));
                            }

                            if let Some(ofd) = owned_fd {
                                let is_client_profile =
                                    msg.path().is_some_and(|p| &*p == IAP2_CLIENT_PROFILE_PATH);
                                let dup_fd = unsafe {
                                    libc::fcntl(ofd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0)
                                };
                                if dup_fd >= 0 {
                                    // Learn iPhone's outbound `IAP2_PHONE_UUID` RFCOMM channel ONLY
                                    // on the outbound client profile (never pollute cache with our
                                    // own inbound server channel 19!).
                                    #[cfg(target_os = "linux")]
                                    if is_client_profile
                                        && parse_mac(&peer_mac).is_some()
                                        && peer_mac != "00:00:00:00:00:00"
                                        && let Some(ch) =
                                            crate::bt_mgmt::linux::get_rfcomm_peer_channel(dup_fd)
                                    {
                                        if let Ok(mut rc) = refused_nc.lock() {
                                            rc.clear_peer(&peer_mac);
                                        }
                                        let ch_path = bt_rfcomm_channels_path(&bt_cache_c);
                                        if let Err(e) =
                                            write_bt_rfcomm_channel(&ch_path, &peer_mac, ch)
                                            && !is_read_only_fs_err(&e)
                                        {
                                            on_status_c(BtStatusEvent::Error(format!(
                                                "write bt-rfcomm-channels cache failed: {e}"
                                            )));
                                        }
                                    }
                                    #[cfg(not(target_os = "linux"))]
                                    let _ = (is_client_profile, &refused_nc);

                                    if active_rfcomm_c
                                        .compare_exchange(
                                            false,
                                            true,
                                            Ordering::SeqCst,
                                            Ordering::SeqCst,
                                        )
                                        .is_err()
                                    {
                                        unsafe {
                                            libc::close(dup_fd);
                                        }
                                        return true;
                                    }
                                    spawn_rfcomm_worker(
                                        dup_fd,
                                        peer_mac,
                                        true,
                                        &cfg_c,
                                        &adapter_mac_c,
                                        &last_mac_c,
                                        &acl_disc_nc,
                                        &mfi_c,
                                        &stop_c,
                                        &active_rfcomm_c,
                                        &pager_c,
                                        &on_status_c,
                                    );
                                } else {
                                    on_status_c(BtStatusEvent::Error(format!(
                                        "Profile1.NewConnection F_DUPFD_CLOEXEC failed for {peer_mac}: {}",
                                        std::io::Error::last_os_error()
                                    )));
                                }
                            } else {
                                on_status_c(BtStatusEvent::Error(format!(
                                    "Profile1.NewConnection missing RFCOMM fd for {peer_mac}"
                                )));
                            }
                        } else if conn.send(msg.method_return()).is_err() {
                            on_status_c(BtStatusEvent::Error(format!(
                                "D-Bus Profile1.{member} reply send failed"
                            )));
                        }
                        return true;
                    }
                    true
                }),
            );
        }

        let mut completed_rereg_seq = rereg_seq.load(Ordering::Acquire);
        if register_bluez_profiles(&conn, &cfg, on_status.as_ref()) {
            on_status(BtStatusEvent::ProfilesReady);
            on_status(BtStatusEvent::HciReady {
                adapter_mac: initial_mac,
            });
        } else {
            // Transient failure during startup (e.g. bluetoothd restarting) -> retry in main loop.
            rereg_seq.fetch_add(1, Ordering::SeqCst);
        }

        // Main D-Bus dispatch + bounded, non-glaring active BT pager loop.
        // Initialize `prev_wifi_active` from live state so late-starting BlueZ (after direct-RFCOMM
        // already launched CarPlay!) never fires a spurious transition or disrupts active CarPlay!
        let mut prev_wifi_active = wifi_carplay_active.load(Ordering::Relaxed);
        let mut prev_explicit_pairing = false;
        let mut next_rereg_try = Instant::now();
        let mut rereg_wait_start: Option<Instant> = None;
        let mut next_rereg_warn_at: Option<Instant> = None;
        let mut first_loop_iter = true;

        while !stop.load(Ordering::Relaxed) {
            // Skip the initial 20 ms block on iteration #0 so cold-boot paging fires immediately
            // if direct-RFCOMM did not already connect.
            let process_timeout = if first_loop_iter {
                first_loop_iter = false;
                Duration::ZERO
            } else {
                Duration::from_millis(20)
            };
            let _ = conn.process(process_timeout);

            let now_loop = Instant::now();

            // Re-register all 3 profiles cleanly whenever `bluetoothd` restarts (`NameOwnerChanged`).
            let target_rereg_seq = rereg_seq.load(Ordering::Acquire);
            if target_rereg_seq != completed_rereg_seq && now_loop >= next_rereg_try {
                let online_now = bluez_has_owner(&conn);
                if online_now
                    && let Some((new_mac, new_disc, new_pair)) = probe_and_configure_adapter(
                        &conn,
                        &adapter_path,
                        &cfg,
                        wifi_carplay_active.load(Ordering::Relaxed),
                        on_status.as_ref(),
                    )
                {
                    if let Ok(mut g) = adapter_mac_state.lock() {
                        *g = (new_mac.clone(), parse_mac(&new_mac).unwrap_or([0u8; 6]));
                    }
                    if !cfg.manage_discoverable
                        && let Ok(mut tr) = pairing_tracker.lock()
                        && let Some(active) = tr.update(Some(new_disc), Some(new_pair))
                    {
                        on_status(BtStatusEvent::AdapterPairingWindow { active });
                    }
                    if register_bluez_profiles(&conn, &cfg, on_status.as_ref()) {
                        on_status(BtStatusEvent::ProfilesReady);
                        on_status(BtStatusEvent::HciReady {
                            adapter_mac: new_mac,
                        });
                        if let Ok(mut pg) = pager.lock() {
                            pg.reset_and_arm(now_loop, Duration::from_millis(300));
                        }
                        // Only advance to `target_rereg_seq`; if a newer restart fired mid-call,
                        // `rereg_seq.load() != completed_rereg_seq` stays true for immediate retry.
                        completed_rereg_seq = target_rereg_seq;
                        rereg_wait_start = None;
                        next_rereg_warn_at = None;
                    } else {
                        next_rereg_try = now_loop + Duration::from_millis(250);
                    }
                } else {
                    let started = *rereg_wait_start.get_or_insert(now_loop);
                    let warn_at =
                        *next_rereg_warn_at.get_or_insert(started + super::HCI_WAIT_WARN_INITIAL);
                    if now_loop >= warn_at {
                        on_status(BtStatusEvent::WaitingHci {
                            hci: cfg.hci.clone(),
                            elapsed_s: started.elapsed().as_secs(),
                            bluez_online: online_now,
                        });
                        next_rereg_warn_at = Some(now_loop + super::HCI_WAIT_WARN_INTERVAL);
                    }
                    next_rereg_try = now_loop + Duration::from_millis(200);
                }
            }

            let bluez_ready = bluez_online_flag.load(Ordering::Relaxed)
                && rereg_seq.load(Ordering::Acquire) == completed_rereg_seq;

            let pairing_now = explicit_pairing_until
                .lock()
                .ok()
                .and_then(|g| *g)
                .is_some_and(|until| now_loop < until);
            if pairing_now != prev_explicit_pairing {
                prev_explicit_pairing = pairing_now;
                if cfg.manage_discoverable && bluez_ready {
                    let adapter_proxy =
                        conn.with_proxy("org.bluez", &adapter_path, Duration::from_secs(1));
                    set_adapter_bool(&adapter_proxy, "Pairable", true, on_status.as_ref());
                    set_adapter_bool(
                        &adapter_proxy,
                        "Discoverable",
                        pairing_now || !wifi_carplay_active.load(Ordering::Relaxed),
                        on_status.as_ref(),
                    );
                }
            }

            let wifi_now = wifi_carplay_active.load(Ordering::Relaxed);
            let disable_bt_edge = disable_bt_for_session.swap(false, Ordering::SeqCst);
            if wifi_now != prev_wifi_active || disable_bt_edge {
                let wifi_changed = wifi_now != prev_wifi_active;
                prev_wifi_active = wifi_now;
                if cfg.manage_discoverable && bluez_ready {
                    let adapter_proxy =
                        conn.with_proxy("org.bluez", &adapter_path, Duration::from_secs(1));
                    // Drop BT inquiry/page scan while Wi-Fi CarPlay is live (and explicitly on
                    // iOS `disableBluetooth`) to preserve 2.4 GHz airtime; restore on session end.
                    set_adapter_bool(
                        &adapter_proxy,
                        "Discoverable",
                        !wifi_now,
                        on_status.as_ref(),
                    );
                    set_adapter_bool(&adapter_proxy, "Pairable", !wifi_now, on_status.as_ref());
                }
                if wifi_changed
                    && !wifi_now
                    && let Ok(mut pg) = pager.lock()
                {
                    pg.reset_and_arm(Instant::now(), Duration::from_millis(300));
                }
            }

            // Honor explicit Bluetooth disconnect requests (disableBluetooth / DisconnectSession / ForgetDevice / ClearPairings)
            let pending_disc = disconnect_req.lock().ok().and_then(|mut g| g.take());
            if let Some((target_mac_opt, clear_cache)) = pending_disc {
                let target_mac = target_mac_opt
                    .filter(|m| parse_mac(m).is_some())
                    .or_else(|| last_connected_mac.lock().ok().and_then(|g| g.clone()))
                    .or_else(|| read_bt_last(&cfg.bt_cache_path));
                if clear_cache {
                    // Clear in-memory last_connected_mac too so a forgotten phone is never re-paged!
                    if let Ok(mut g) = last_connected_mac.lock() {
                        *g = None;
                    }
                }
                if let Some(mac) = target_mac {
                    dispatch_async_disconnect(&cfg.hci, mac, &acl_disconnected, &on_status);
                }
            }

            // Bounded active BT paging via ConnectProfile(IAP2_PHONE_UUID) on a separate D-Bus conn.
            // Never invokes generic `Device1.Connect()`, and enters calm passive listen after
            // `PAGER_MAX_ATTEMPTS` (`1s -> 2s -> 4s -> 8s -> 15s`, `10-30s` on auth/refused).
            let now = Instant::now();
            let (ready_to_page, pager_event_triggered) = pager
                .lock()
                .map(|pg| (pg.is_due(now), pg.is_event_triggered()))
                .unwrap_or((false, false));
            let paging_paused = pause_paging
                .lock()
                .map(|p| p.is_paused(now))
                .unwrap_or(false);
            let hold_active = disconnect_hold
                .lock()
                .map(|h| h.is_paging_suppressed(now))
                .unwrap_or(false);
            let disc_suppress = pairing_now
                || (!cfg.manage_discoverable
                    && pairing_tracker
                        .lock()
                        .map(|t| t.is_discoverable())
                        .unwrap_or(false));
            // Suppress unprompted background paging while a DisconnectSession hold OR external
            // *Pair Phone* Discoverable window is active; allow event-driven wakes from a newly
            // paired peer or explicit `ConnectSession` (which already cleared hold & pause).
            let allow_page =
                !paging_paused && !hold_active && (pager_event_triggered || !disc_suppress);

            if bluez_ready
                && !wifi_now
                && allow_page
                && !active_rfcomm.load(Ordering::Relaxed)
                && !page_in_flight.load(Ordering::Relaxed)
                && ready_to_page
            {
                let adapter_mac = adapter_mac_state
                    .lock()
                    .map(|g| g.0.clone())
                    .unwrap_or_default();
                let last_conn_opt = last_connected_mac.lock().ok().and_then(|g| g.clone());
                let bt_last_opt = read_bt_last(&cfg.bt_cache_path);
                let bonded = list_bonded_peers(&cfg.bt_lib_dir, &adapter_mac);
                let raw_candidates = super::collect_paging_candidates(
                    &adapter_mac,
                    last_conn_opt.as_deref(),
                    bt_last_opt.as_deref(),
                    cfg.explicit_bt_mac.as_deref(),
                    &bonded,
                );
                let candidates = disconnect_hold
                    .lock()
                    .map(|h| h.filter_paging_candidates(raw_candidates, now))
                    .unwrap_or_default();

                let target_and_gen = pager.lock().ok().and_then(|mut pg| {
                    let picked = pg.pick_candidate(&candidates).map(str::to_string);
                    if let Some(mac) = picked {
                        let gen_id = pg.begin_attempt();
                        Some((mac, gen_id))
                    } else {
                        // Zero bonded candidates -> re-check calmly without consuming budget.
                        pg.defer_at_least(now, Duration::from_millis(500));
                        None
                    }
                });

                if let Some((peer_mac, launched_gen)) = target_and_gen {
                    if page_in_flight
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err()
                    {
                        continue;
                    }
                    let dev_path = mac_to_device_path(&cfg.hci, &peer_mac);
                    on_status(BtStatusEvent::PageSent {
                        peer_mac: peer_mac.clone(),
                    });

                    let page_guard = AtomicFlagResetGuard(Arc::clone(&page_in_flight));
                    let pager_w = Arc::clone(&pager);
                    let on_status_w = Arc::clone(&on_status);
                    let cfg_w = cfg.clone();
                    let mfi_w = Arc::clone(&mfi);
                    let stop_w = Arc::clone(&stop);
                    let wifi_w = Arc::clone(&wifi_carplay_active);
                    let active_rf_w = Arc::clone(&active_rfcomm);
                    let adapter_mac_w = Arc::clone(&adapter_mac_state);
                    let last_mac_w = Arc::clone(&last_connected_mac);
                    #[cfg(target_os = "linux")]
                    let acl_disc_w = Arc::clone(&acl_disconnected);
                    let hold_w = Arc::clone(&disconnect_hold);
                    let refused_w = Arc::clone(&refused_rfcomm);
                    if let Err(e) =
                        thread::Builder::new()
                            .name("cprx-bt-page".into())
                            .spawn(move || {
                                let _page_guard = page_guard;
                                let mut outcome: Option<super::PageAttemptOutcome> = None;

                                // Prefer direct `AF_BLUETOOTH` `BTPROTO_RFCOMM` when a cached channel
                                // exists (skips BlueZ `psm=1` SDP even on walk-ups / `ConnectSession`!),
                                // falling straight through to `Device1.ConnectProfile` on channel rotation.
                                #[cfg(target_os = "linux")]
                                {
                                    let channels_path = bt_rfcomm_channels_path(&cfg_w.bt_cache_path);
                                    if let Some(ch) = read_bt_rfcomm_channel(&channels_path, &peer_mac)
                                        && !refused_w
                                            .lock()
                                            .map(|rc| rc.is_refused(&peer_mac, ch))
                                            .unwrap_or(false)
                                        && let Some(peer_bytes) = parse_mac(&peer_mac)
                                    {
                                        let abort_fn = || {
                                            stop_w.load(Ordering::Relaxed)
                                                || wifi_w.load(Ordering::Relaxed)
                                                || active_rf_w.load(Ordering::Relaxed)
                                                || hold_w
                                                    .lock()
                                                    .map(|h| h.is_paging_suppressed(Instant::now()))
                                                    .unwrap_or(false)
                                        };
                                        let local_mac = adapter_mac_w
                                            .lock()
                                            .ok()
                                            .map(|g| g.1)
                                            .filter(|m| *m != [0u8; 6]);
                                        match crate::bt_mgmt::linux::connect_direct_rfcomm(
                                            local_mac,
                                            peer_bytes,
                                            ch,
                                            Duration::from_millis(2_000),
                                            abort_fn,
                                        ) {
                                            DirectRfcommOutcome::Connected(fd) => {
                                                if abort_fn()
                                                    || active_rf_w
                                                        .compare_exchange(
                                                            false,
                                                            true,
                                                            Ordering::SeqCst,
                                                            Ordering::SeqCst,
                                                        )
                                                        .is_err()
                                                {
                                                    unsafe {
                                                        libc::close(fd);
                                                    }
                                                } else {
                                                    on_status_w(BtStatusEvent::DirectRfcomm {
                                                        peer_mac: peer_mac.clone(),
                                                        channel: ch,
                                                        outcome: "connected".into(),
                                                    });
                                                    spawn_rfcomm_worker(
                                                        fd,
                                                        peer_mac.clone(),
                                                        true,
                                                        &cfg_w,
                                                        &adapter_mac_w,
                                                        &last_mac_w,
                                                        &acl_disc_w,
                                                        &mfi_w,
                                                        &stop_w,
                                                        &active_rf_w,
                                                        &pager_w,
                                                        &on_status_w,
                                                    );
                                                }
                                                outcome = Some(super::PageAttemptOutcome::Ok);
                                            }
                                            DirectRfcommOutcome::ChannelRefused => {
                                                if let Ok(mut rc) = refused_w.lock() {
                                                    rc.record_refused(&peer_mac, ch);
                                                }
                                                if let Err(err) = remove_bt_rfcomm_channel(
                                                    &channels_path,
                                                    &peer_mac,
                                                ) && !is_read_only_fs_err(&err)
                                                {
                                                    on_status_w(BtStatusEvent::Error(format!(
                                                        "remove stale bt-rfcomm-channels entry failed: {err}"
                                                    )));
                                                }
                                                on_status_w(BtStatusEvent::DirectRfcomm {
                                                    peer_mac: peer_mac.clone(),
                                                    channel: ch,
                                                    outcome: "channel_refused_fallback".into(),
                                                });
                                            }
                                            DirectRfcommOutcome::TimedOut => {
                                                outcome = Some(super::PageAttemptOutcome::OtherError);
                                            }
                                            DirectRfcommOutcome::Aborted => {
                                                outcome = Some(super::PageAttemptOutcome::Ok);
                                            }
                                            DirectRfcommOutcome::Unavailable(_) => {
                                                // Fall through to BlueZ ConnectProfile
                                            }
                                        }
                                    }
                                }

                                let final_outcome = outcome.unwrap_or_else(|| {
                                    match Connection::new_system() {
                                        Ok(c) => {
                                            let dev_proxy = c.with_proxy(
                                                "org.bluez",
                                                &dev_path,
                                                Duration::from_millis(2500),
                                            );
                                            let res: Result<(), dbus::Error> = dev_proxy
                                                .method_call(
                                                    "org.bluez.Device1",
                                                    "ConnectProfile",
                                                    (IAP2_PHONE_UUID,),
                                                );
                                            match res {
                                                Ok(()) => super::PageAttemptOutcome::Ok,
                                                Err(err) => {
                                                    super::classify_page_error(&err.to_string())
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            on_status_w(BtStatusEvent::Error(format!(
                                                "cprx-bt-page dbus connect failed: {err}"
                                            )));
                                            super::PageAttemptOutcome::OtherError
                                        }
                                    }
                                });
                                if let Ok(mut pg) = pager_w.lock() {
                                    pg.record_outcome(launched_gen, Instant::now(), final_outcome);
                                }
                            })
                    {
                        // `_page_guard` was moved into `spawn` failure path & dropped automatically!
                        if let Ok(mut pg) = pager.lock() {
                            pg.defer_at_least(Instant::now(), Duration::from_secs(2));
                        }
                        on_status(BtStatusEvent::Error(format!(
                            "spawn cprx-bt-page thread failed: {e}"
                        )));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_paging_candidates_excludes_local_adapter_and_deduplicates() {
        let adapter = "0C:D9:C1:8D:89:37";
        let bonded = vec![
            "0c:d9:c1:8d:89:37".to_string(), // local adapter lowercase -> must be filtered
            "AA:BB:CC:DD:EE:02".to_string(),
            "aa:bb:cc:dd:ee:01".to_string(), // duplicate of bt_last -> must be deduplicated
            "not-a-mac".to_string(),         // invalid -> must be filtered
        ];
        // explicit_bt_mac matches local adapter (e.g. CPRX_BT_MAC) -> must be filtered!
        let got = collect_paging_candidates(
            adapter,
            None,
            Some("AA:BB:CC:DD:EE:01"),
            Some("0c:d9:c1:8d:89:37"),
            &bonded,
        );
        assert_eq!(got, vec!["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]);

        // When ONLY local adapter MAC is present, candidate list must be empty (never self-page!)
        let empty = collect_paging_candidates(adapter, Some(adapter), None, Some(adapter), &[]);
        assert!(empty.is_empty());
    }

    #[test]
    fn adapter_pairing_tracker_handles_ssp_grace_and_stock_bluez_defaults() {
        // Stock BlueZ boot (Discoverable=false, Pairable=true) MUST NOT trigger pairing window!
        let mut tr = AdapterPairingTracker::new(false, true);
        assert!(!tr.is_active());
        assert_eq!(tr.update(None, Some(true)), None);
        assert!(!tr.is_active());

        // Host supervisor *Pair Phone*: Discoverable=true enters pairing window
        assert_eq!(tr.update(Some(true), Some(true)), Some(true));
        assert!(tr.is_active());

        // SSP Accept: Discoverable=false while Pairable stays true during POST_SSP_HANDOFF_GRACE_MS
        assert_eq!(tr.update(Some(false), None), None);
        assert!(tr.is_active());

        // Grace ends / Pairable=false exits pairing window
        assert_eq!(tr.update(None, Some(false)), Some(false));
        assert!(!tr.is_active());

        // Cancel sets both false in one signal -> exits immediately
        assert_eq!(tr.update(Some(true), Some(true)), Some(true));
        assert_eq!(tr.update(Some(false), Some(false)), Some(false));
        assert!(!tr.is_active());
    }

    #[test]
    fn disconnect_hold_distinguishes_bounded_pairing_from_indefinite_user_disconnect() {
        let mut hold = DisconnectHoldState::default();
        let t0 = std::time::Instant::now();
        let pair_dur = std::time::Duration::from_secs(180);

        // 1) Bounded pairing mode hold (`SetPairingMode { active: true }`):
        assert!(!hold.is_paging_suppressed(t0));
        hold.arm_pairing(Some("aa:bb:cc:dd:ee:01"), t0, pair_dur);
        assert!(hold.is_pairing_hold_active(t0 + std::time::Duration::from_secs(1)));
        assert!(!hold.is_user_disconnected());
        assert!(hold.is_paging_suppressed(t0 + std::time::Duration::from_secs(1)));

        // Disconnected Phone A bouncing Connected/ServicesResolved MUST be suppressed (case-insensitive)
        assert!(!hold.on_device_connected(
            "AA:BB:CC:DD:EE:01",
            t0 + std::time::Duration::from_secs(2),
            true
        ));
        assert!(hold.is_paging_suppressed(t0 + std::time::Duration::from_secs(2)));

        // Newly paired Phone B connecting MUST immediately clear hold and return true!
        assert!(hold.on_device_connected(
            "AA:BB:CC:DD:EE:02",
            t0 + std::time::Duration::from_secs(3),
            true
        ));
        assert!(!hold.is_paging_suppressed(t0 + std::time::Duration::from_secs(3)));

        // After bounded pairing timeout expires, Phone A is allowed again
        hold.arm_pairing(Some("AA:BB:CC:DD:EE:01"), t0, pair_dur);
        assert!(!hold.is_paging_suppressed(t0 + pair_dur));
        assert!(hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + pair_dur, false));

        // 2) Pair New Phone sequence (`SetPairingMode(true)` followed by `DisconnectSession(Phone A)`):
        //    MUST stay bounded by pairing timeout and clear cleanly on `clear_pairing()`.
        hold.arm_pairing(None, t0, pair_dur);
        hold.arm_user_disconnect(
            Some("AA:BB:CC:DD:EE:01"),
            t0 + std::time::Duration::from_millis(10),
            true,
            true,
        );
        assert!(!hold.is_user_disconnected());
        assert_eq!(hold.suppressed_mac(), Some("AA:BB:CC:DD:EE:01"));
        assert!(!hold.on_device_connected(
            "AA:BB:CC:DD:EE:01",
            t0 + std::time::Duration::from_secs(120),
            true
        ));
        hold.clear_pairing();
        assert!(!hold.is_paging_suppressed(t0 + std::time::Duration::from_secs(121)));

        // 3) Standalone explicit user `DisconnectSession(Phone A)`:
        //    MUST NOT expire after 25 s (or even 1 hour!), suppressing both paging and Phone A
        //    re-triggers indefinitely while still allowing a distinct Phone B or explicit `clear()`.
        hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, true, true);
        assert!(hold.is_user_disconnected());
        let after_25s = t0 + std::time::Duration::from_secs(26);
        let after_1h = t0 + std::time::Duration::from_secs(3600);
        assert!(hold.is_paging_suppressed(after_25s));
        assert!(hold.is_paging_suppressed(after_1h));
        assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_25s, false));
        assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_1h, false));

        // Opening and canceling pairing mode after an explicit user disconnect MUST NOT drop
        // Phone A's indefinite user-disconnect hold!
        hold.arm_pairing(None, after_25s, pair_dur);
        assert_eq!(hold.suppressed_mac(), Some("AA:BB:CC:DD:EE:01"));
        hold.clear_pairing();
        assert!(hold.is_user_disconnected());
        assert!(hold.is_paging_suppressed(after_1h));
        assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", after_1h, false));

        // Distinct Phone B connecting MUST immediately clear suppression and allow Phone B!
        assert!(hold.on_device_connected("AA:BB:CC:DD:EE:02", after_1h, false));
        assert!(!hold.is_user_disconnected());
        assert!(!hold.is_paging_suppressed(after_1h));

        // Explicit `clear()` (`ConnectSession`) re-allows Phone A immediately!
        hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, true, true);
        hold.clear();
        assert!(!hold.is_paging_suppressed(t0 + std::time::Duration::from_secs(1)));
        assert!(hold.on_device_connected(
            "AA:BB:CC:DD:EE:01",
            t0 + std::time::Duration::from_secs(1),
            false
        ));

        // 4) Zero-bond / `ClearPairings` (`suppressed_mac = None`):
        //    Outside pairing mode, unsolicited reconnects remain suppressed; inside a pairing
        //    window, a newly paired phone immediately clears the hold and connects!
        hold.arm_user_disconnect(None, t0, false, false);
        assert!(hold.is_paging_suppressed(after_25s));
        assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:03", after_25s, false));
        assert!(hold.on_device_connected("AA:BB:CC:DD:EE:03", after_25s, true));
        assert!(!hold.is_paging_suppressed(after_25s));
    }

    #[test]
    fn wait_for_bt_disconnect_handles_immediate_delayed_and_timeout_paths() {
        assert!(is_already_disconnected_dbus_err(
            "org.bluez.Error.NotConnected: Device is not connected"
        ));
        assert!(is_already_disconnected_dbus_err(
            "org.freedesktop.DBus.Error.UnknownObject"
        ));
        assert!(!is_already_disconnected_dbus_err(
            "org.freedesktop.DBus.Error.NoReply"
        ));

        // 1) Already disconnected -> returns true immediately without sleeping
        let (ok, elapsed) = wait_for_bt_disconnect(
            Duration::from_millis(200),
            Duration::from_millis(10),
            || false,
        );
        assert!(ok);
        assert!(elapsed < Duration::from_millis(50));

        // 2) Transitions Connected: true -> false on 3rd poll
        let mut polls = 0u32;
        let (ok2, _) =
            wait_for_bt_disconnect(Duration::from_millis(200), Duration::from_millis(5), || {
                polls += 1;
                polls < 3
            });
        assert!(ok2);
        assert_eq!(polls, 3);

        // 3) Remains connected past timeout -> returns false bounded cleanly by timeout
        let (ok3, elapsed3) =
            wait_for_bt_disconnect(Duration::from_millis(25), Duration::from_millis(5), || true);
        assert!(!ok3);
        assert!(elapsed3 >= Duration::from_millis(20));
        assert!(elapsed3 < Duration::from_millis(200));
    }

    #[test]
    fn inbound_profile_connection_allows_same_phone_repairing_and_post_clear_pairings() {
        let mut hold = DisconnectHoldState::default();
        let t0 = Instant::now();
        let pair_dur = Duration::from_secs(180);

        // 1) User previously disconnected/forgot Phone A, then enters pairing mode (`SetPairingMode(true)`):
        //    - Outbound paging trigger (`on_device_connected`) stays suppressed for Phone A so
        //      we don't hammer Phone A in the background.
        //    - Inbound `Profile1.NewConnection` (user tapped head unit on Phone A during pairing!)
        //      MUST be accepted and clear the hold (no "Connection Unsuccessful"!).
        hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
        hold.arm_pairing(None, t0 + Duration::from_secs(1), pair_dur);
        assert!(!hold.on_device_connected("AA:BB:CC:DD:EE:01", t0 + Duration::from_secs(2), true));
        assert!(hold.on_inbound_profile_connection(
            "aa:bb:cc:dd:ee:01",
            t0 + Duration::from_secs(3),
            true
        ));
        assert!(!hold.is_user_disconnected());
        assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(3)));

        // 2) Outside pairing mode, explicit user disconnect on Phone A STILL rejects Phone A
        //    inbound reconnects indefinitely, while accepting distinct Phone B.
        hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
        assert!(!hold.on_inbound_profile_connection(
            "AA:BB:CC:DD:EE:01",
            t0 + Duration::from_secs(3600),
            false
        ));
        assert!(hold.on_inbound_profile_connection(
            "AA:BB:CC:DD:EE:02",
            t0 + Duration::from_secs(3600),
            false
        ));

        // 3) `ClearPairings` (`clear_all_pairings`) MUST NOT arm a blank rejection trap!
        hold.arm_user_disconnect(Some("AA:BB:CC:DD:EE:01"), t0, false, true);
        hold.clear_all_pairings();
        assert!(!hold.is_user_disconnected());
        assert!(!hold.is_paging_suppressed(t0 + Duration::from_secs(1)));
        assert!(hold.on_inbound_profile_connection(
            "AA:BB:CC:DD:EE:01",
            t0 + Duration::from_secs(2),
            false
        ));

        // Even if `user_disconnected=true` somehow had `suppressed_mac=None`, inbound
        // `Profile1.NewConnection` never traps future pairings/connections on blank MAC.
        hold.arm_user_disconnect(None, t0, false, false);
        assert!(hold.on_inbound_profile_connection(
            "AA:BB:CC:DD:EE:03",
            t0 + Duration::from_secs(5),
            false
        ));
    }

    #[test]
    fn bt_pager_state_enforces_bounded_exponential_backoff_and_calm_passive_listen() {
        let t0 = Instant::now();
        let mut pg = BtPagerState::new(t0);
        let peers = vec![
            "AA:BB:CC:DD:EE:01".to_string(),
            "AA:BB:CC:DD:EE:02".to_string(),
        ];

        // Attempt 1 fires immediately on boot (fast ~6 s cold bring-up).
        assert!(pg.is_due(t0));
        assert!(!pg.is_exhausted());

        // 6 consecutive generic failures step through 1s -> 2s -> 4s -> 8s -> 15s -> 15s and stop!
        let expected_secs = [1u64, 2, 4, 8, 15, 15];
        let mut now = t0;
        for (idx, &sec) in expected_secs.iter().enumerate() {
            assert!(pg.is_due(now), "attempt {} should be due", idx + 1);
            let picked = pg.pick_candidate(&peers).expect("candidate");
            if idx < 2 {
                assert_eq!(picked, "AA:BB:CC:DD:EE:01");
            }
            let gen_id = pg.begin_attempt();
            let delay = pg
                .record_outcome(gen_id, now, PageAttemptOutcome::OtherError)
                .expect("outcome applied");
            assert_eq!(delay, Duration::from_secs(sec));
            now += delay;
        }
        assert!(pg.is_exhausted());
        assert!(!pg.is_due(now + Duration::from_secs(3600)));
        assert!(pg.pick_candidate(&peers).is_none());

        // `Connected=true` sets 300 ms settle window; `ServicesResolved=true` fires immediately (0 ms)
        // AND invalidates stale in-flight outcomes via `gen_id`.
        let t_conn = now + Duration::from_secs(10);
        pg.on_device_connected_signal(t_conn, false);
        assert!(!pg.is_exhausted());
        assert!(pg.is_event_triggered());
        assert!(!pg.is_due(t_conn + Duration::from_millis(299)));
        assert!(pg.is_due(t_conn + CONNECTED_SETTLE_DELAY));

        let stale_gen = pg.gen_id();
        let t_sdp = t_conn + Duration::from_millis(80);
        pg.on_device_connected_signal(t_sdp, true);
        assert!(pg.is_due(t_sdp));
        assert_eq!(
            pg.record_outcome(stale_gen, t_sdp, PageAttemptOutcome::AuthFailed),
            None
        );
        assert!(pg.is_due(t_sdp));

        // Classification & long backoff on Authentication (15s/30s) and Connection refused/DoesNotExist (10s/20s/30s).
        assert_eq!(
            classify_page_error("org.bluez.Error.AuthenticationFailed"),
            PageAttemptOutcome::AuthFailed
        );
        assert_eq!(
            classify_page_error("org.bluez.Error.Failed: Connection refused (111)"),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported
        );
        assert_eq!(
            classify_page_error("org.bluez.Error.DoesNotExist"),
            PageAttemptOutcome::ConnectionRefusedOrUnsupported
        );
        assert_eq!(
            classify_page_error("org.bluez.Error.InProgress"),
            PageAttemptOutcome::InProgress
        );

        pg.reset_and_arm(t_sdp, Duration::ZERO);
        let g = pg.begin_attempt();
        assert_eq!(
            pg.record_outcome(g, t_sdp, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
            Some(Duration::from_secs(10))
        );
        let g = pg.begin_attempt();
        assert_eq!(
            pg.record_outcome(g, t_sdp, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
            Some(Duration::from_secs(20))
        );
        let g = pg.begin_attempt();
        assert_eq!(
            pg.record_outcome(g, t_sdp, PageAttemptOutcome::AuthFailed),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn bluez_owner_tracker_detects_bluetoothd_restarts_without_duplicates() {
        let mut tr = BluezOwnerTracker::new(Some(":1.10".into()));
        assert_eq!(tr.current_owner(), Some(":1.10"));
        assert_eq!(
            tr.on_name_owner_changed("org.freedesktop.Other", ":1.99"),
            BluezOwnerAction::Noop
        );
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ":1.10"),
            BluezOwnerAction::Noop
        );
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ""),
            BluezOwnerAction::WentOffline
        );
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ""),
            BluezOwnerAction::Noop
        );
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ":1.42"),
            BluezOwnerAction::NeedsReregister
        );
        assert_eq!(tr.current_owner(), Some(":1.42"));
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ":1.42"),
            BluezOwnerAction::Noop
        );
        // Direct unique-name jump (without intermediate empty owner) also triggers re-registration.
        assert_eq!(
            tr.on_name_owner_changed("org.bluez", ":1.43"),
            BluezOwnerAction::NeedsReregister
        );
    }

    #[test]
    fn is_bluez_already_exists_err_makes_profile_reregistration_idempotent() {
        assert!(is_bluez_already_exists_err(
            Some("org.bluez.Error.AlreadyExists"),
            "Already Exists"
        ));
        assert!(is_bluez_already_exists_err(
            None,
            "D-Bus error: org.bluez.Error.AlreadyExists: Already Exists"
        ));
        assert!(!is_bluez_already_exists_err(
            Some("org.freedesktop.DBus.Error.NoReply"),
            "Did not receive a reply"
        ));
        assert!(!is_bluez_already_exists_err(
            Some("org.freedesktop.DBus.Error.ServiceUnknown"),
            "The name org.bluez was not provided"
        ));
        assert!(!is_bluez_already_exists_err(
            Some("org.bluez.Error.Failed"),
            "Operation failed"
        ));
    }

    #[test]
    fn post_wifi_disconnect_wait_and_device_removed_dbus_error_classification() {
        assert_eq!(POST_WIFI_DISCONNECT_WAIT, Duration::from_millis(3_000));
        assert_eq!(
            disconnect_dbus_timeout(Duration::from_millis(400)),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            disconnect_dbus_timeout(Duration::from_millis(3_250)),
            Duration::from_millis(3_250)
        );
        assert_eq!(
            disconnect_dbus_timeout(Duration::from_secs(10)),
            Duration::from_millis(3_500)
        );
        assert!(is_already_disconnected_dbus_err(
            "Method \"Disconnect\" with signature \"\" on interface \"org.bluez.Device1\" doesn't exist"
        ));
        assert!(is_already_disconnected_dbus_err(
            "No such interface 'org.bluez.Device1' on object at path /org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"
        ));
        assert!(is_already_disconnected_dbus_err(
            "org.bluez.Error.NotConnected"
        ));
        assert!(!is_already_disconnected_dbus_err(
            "Did not receive a reply. Possible causes include: the reply timeout expired"
        ));
    }

    #[test]
    fn connect_target_pins_bt_paging_and_rejects_displaced_peer_inbound_and_post_pairing_exit() {
        let mut hold = DisconnectHoldState::default();
        let t0 = std::time::Instant::now();
        let mac_a = "02:AA:BB:CC:DD:01";
        let mac_b = "02:AA:BB:CC:DD:02";

        // 1) Disconnect Phone A -> ConnectSession(Phone B):
        //    Paging MUST be pinned strictly to [mac_b] (never round-robin to mac_a!) and stray
        //    Device1.Connected / Profile1.NewConnection from Phone A MUST be rejected!
        hold.arm_user_disconnect(Some(mac_a), t0, true, true);
        hold.arm_connect_target(mac_b, t0 + Duration::from_secs(1), BT_CONNECT_TARGET_WINDOW);
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(hold.active_connect_target(t1), Some(mac_b));
        let filtered = hold.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], t1);
        assert_eq!(filtered, vec![mac_b.to_string()]);
        assert!(!hold.on_device_connected(mac_a, t1, false));
        assert!(!hold.on_inbound_profile_connection(mac_a, t1, false));
        // Target Phone B itself IS accepted on both Device1 and Profile1.NewConnection!
        assert!(hold.on_device_connected(mac_b, t1, false));
        assert!(hold.on_inbound_profile_connection(mac_b, t1, false));

        // Target stays pinned past the old 30 s mark (`120 s` window) and refreshes cleanly,
        // expiring only after `BT_CONNECT_TARGET_WINDOW` (`120 s`) while keeping outbound paging
        // pinned strictly to `[mac_b]` (NEVER round-robins back onto displaced `mac_a`!).
        let after_30s = t0 + Duration::from_secs(32);
        assert_eq!(hold.active_connect_target(after_30s), Some(mac_b));
        let after_120s = t0 + Duration::from_secs(122);
        assert_eq!(hold.active_connect_target(after_120s), None);
        assert_eq!(
            hold.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], after_120s),
            vec![mac_b.to_string()]
        );

        // 2) P2-1: Pairing mode displaces Phone A -> premature exit_pairing_mode() (`clear_pairing`)
        //    keeps Phone A out of background paging & unsolicited reconnects while allowing Phone B!
        let mut hold2 = DisconnectHoldState::default();
        hold2.arm_pairing(Some(mac_a), t0, Duration::from_secs(180));
        hold2.clear_pairing();
        assert!(!hold2.is_paging_suppressed(t1));
        assert_eq!(
            hold2.filter_paging_candidates(vec![mac_a.into(), mac_b.into()], t1),
            vec![mac_b.to_string()]
        );
        assert!(!hold2.on_device_connected(mac_a, t1, false));
        assert!(!hold2.on_inbound_profile_connection(mac_a, t1, false));
        // Newly paired Phone B emitting bare Device1.Connected is allowed WITHOUT wiping Phone A's
        // displaced hold (only live Wi-Fi CarPlay `clear()` or explicit `ConnectSession(Phone A)`
        // clears it!).
        assert!(hold2.on_device_connected(mac_b, t1, false));
        assert!(!hold2.on_device_connected(mac_a, t1, false));
        assert_eq!(
            hold2.filter_paging_candidates(vec![mac_b.into(), mac_a.into()], t1),
            vec![mac_b.to_string()]
        );
        hold2.clear();
        assert!(hold2.on_device_connected(mac_a, t1, false));
    }

    #[test]
    fn walkup8_pairing_hijack_regression_phone_a_never_paged_or_released() {
        let mut hold = DisconnectHoldState::default();
        let t0 = Instant::now();
        let phone_a = "02:AA:BB:CC:DD:01";
        let phone_b = "02:AA:BB:CC:DD:02";

        // 1) User taps Pair New Phone while Phone A is active -> pairing mode displaces Phone A.
        hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));
        // 2) Phone B completes SSP at +47 s -> ConnectSession(Phone B).
        let t_conn = t0 + Duration::from_secs(47);
        hold.arm_connect_target(phone_b, t_conn, BT_CONNECT_TARGET_WINDOW);
        assert_eq!(hold.active_connect_target(t_conn), Some(phone_b));
        assert_eq!(hold.suppressed_mac(), Some(phone_a));

        // 3) Phone B runs iAP2 and receives WifiCredentialsSent at +13 s -> refreshes target pin
        //    to t_creds + 120 s and preserves Phone A's displaced suppression.
        let t_creds = t_conn + Duration::from_secs(13);
        hold.clear_for_handoff(Some(phone_b), t_creds, BT_CONNECT_TARGET_WINDOW);
        assert_eq!(
            hold.active_connect_target(t_creds + Duration::from_secs(119)),
            Some(phone_b)
        );
        assert_eq!(hold.suppressed_mac(), Some(phone_a));

        // 4) User pauses on iOS "Use CarPlay?" past the old 30 s mark AND even past 120 s.
        //    Phone B emits Device1.Connected: MUST allow Phone B WITHOUT clearing Phone A's
        //    suppression, and BtPagerState MUST NEVER round-robin onto Phone A across all 6 attempts!
        for dt_s in [45u64, 130u64] {
            let t_probe = t_creds + Duration::from_secs(dt_s);
            assert!(hold.on_device_connected(phone_b, t_probe, false));
            assert!(!hold.on_device_connected(phone_a, t_probe, false));
            assert!(!hold.on_inbound_profile_connection(phone_a, t_probe, false));

            let candidates =
                hold.filter_paging_candidates(vec![phone_b.into(), phone_a.into()], t_probe);
            assert_eq!(candidates, vec![phone_b.to_string()]);

            let mut pg = BtPagerState::new(t_probe);
            let mut now = t_probe;
            for _ in 0..PAGER_MAX_ATTEMPTS {
                let picked = pg.pick_candidate(&candidates).expect("target candidate");
                assert_eq!(
                    picked, phone_b,
                    "displaced Phone A MUST NEVER be paged while Phone B is targeted"
                );
                let g = pg.begin_attempt();
                let d = pg
                    .record_outcome(g, now, PageAttemptOutcome::OtherError)
                    .unwrap();
                now += d;
            }
        }

        // 5) Only when Wi-Fi CarPlay goes live (`clear()`) or explicit `ConnectSession(Phone A)`
        //    does Phone A become eligible again.
        hold.clear();
        let t_live = t_creds + Duration::from_secs(140);
        assert!(hold.on_device_connected(phone_a, t_live, false));
        assert!(hold.on_inbound_profile_connection(phone_a, t_live, false));
    }

    #[test]
    fn real_hardware_pairing_device_connected_then_inbound_rfcomm_preserves_displaced_phone_and_pins_target()
     {
        let mut hold = DisconnectHoldState::default();
        let t0 = Instant::now();
        let phone_a = "02:AA:BB:CC:DD:01";
        let phone_b = "02:AA:BB:CC:DD:02";

        // 1) Pair New Phone while Phone A is active -> arm_pairing(Phone A).
        hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));

        // 2) Phone B emits Device1.Connected while in_pairing_window == true:
        //    MUST allow Phone B while moving Phone A into `displaced_after_pairing_exit`.
        let t1 = t0 + Duration::from_secs(10);
        assert!(hold.on_device_connected(phone_b, t1, true));
        assert_eq!(hold.suppressed_mac(), Some(phone_a));

        // 3) Stray Device1.Connected from displaced Phone A while in_pairing_window is STILL true:
        //    MUST be rejected (P1-1 Gap A)!
        assert!(!hold.on_device_connected(phone_a, t1 + Duration::from_millis(50), true));

        // 4) Phone B opens inbound RFCOMM ch 19 (`Profile1.NewConnection`) while in_pairing_window
        //    is STILL true: MUST accept Phone B AND preserve Phone A in displaced suppression (P1-1 Gap B)!
        let t2 = t1 + Duration::from_millis(200);
        assert!(hold.on_inbound_profile_connection(phone_b, t2, true));
        assert_eq!(hold.suppressed_mac(), Some(phone_a));
        assert!(!hold.on_device_connected(phone_a, t2, false));
        assert!(!hold.on_inbound_profile_connection(phone_a, t2, false));

        // 5) Phone B finishes iAP2 WifiCredentialsSent -> clear_for_handoff(Some(Phone B))
        //    MUST keep Phone A suppressed AND pin Phone B as target!
        let t3 = t2 + Duration::from_secs(1);
        hold.clear_for_handoff(Some(phone_b), t3, BT_CONNECT_TARGET_WINDOW);
        assert_eq!(hold.suppressed_mac(), Some(phone_a));
        assert_eq!(hold.pinned_paging_target(), Some(phone_b));
        assert_eq!(hold.active_connect_target(t3), Some(phone_b));
        assert_eq!(
            hold.filter_paging_candidates(vec![phone_a.into(), phone_b.into()], t3),
            vec![phone_b.to_string()]
        );

        // 6) Same-phone re-pairing inside pairing window STILL clears Phone A cleanly!
        let mut same_hold = DisconnectHoldState::default();
        same_hold.arm_pairing(Some(phone_a), t0, Duration::from_secs(180));
        same_hold.clear_pairing();
        assert_eq!(same_hold.suppressed_mac(), Some(phone_a));
        assert!(same_hold.on_inbound_profile_connection(phone_a, t1, true));
        assert_eq!(same_hold.suppressed_mac(), None);
    }

    #[test]
    fn post_creds_paging_pause_survives_same_mac_device_connected_and_short_generic_pause() {
        let mut pause = PagingPauseState::default();
        let t0 = Instant::now();
        let phone_b = "02:AA:BB:CC:DD:02";
        let phone_c = "02:AA:BB:CC:DD:03";

        // 1) Unpaired first-time phone: 45 s post-creds pause protects iOS "Use CarPlay?" modal.
        pause.pause_for_post_creds(Some(phone_b), t0, Duration::from_secs(45));
        assert!(pause.is_paused(t0 + Duration::from_secs(44)));
        assert!(!pause.is_paused(t0 + Duration::from_secs(46)));
        assert_eq!(
            pause.handoff_mac(t0 + Duration::from_secs(10)),
            Some(phone_b)
        );

        // 2) Shorter generic pause (e.g. rtsp_accept 12 s) MUST NOT shorten the 45 s pause or
        //    strip handoff_mac!
        pause.pause_generic(t0 + Duration::from_secs(5), Duration::from_secs(12));
        assert!(pause.is_paused(t0 + Duration::from_secs(40)));
        assert_eq!(
            pause.handoff_mac(t0 + Duration::from_secs(40)),
            Some(phone_b)
        );

        // 3) `clear_generic()` (used by `exit_pairing_mode()` and displaced-peer RTSP rejection)
        //    MUST preserve an active post-creds pause and return `false` (P1-2)!
        assert!(!pause.clear_generic(t0 + Duration::from_secs(8)));
        assert!(pause.is_paused(t0 + Duration::from_secs(44)));
        assert_eq!(
            pause.handoff_mac(t0 + Duration::from_secs(44)),
            Some(phone_b)
        );

        // 4) Same-MAC Device1.Connected / ServicesResolved (and unparseable None path) MUST NOT
        //    wipe the post-creds pause or wake the pager!
        assert!(!pause.should_wake_on_device_connected(
            Some("02:aa:bb:cc:dd:02"),
            t0 + Duration::from_secs(10)
        ));
        assert!(!pause.should_wake_on_device_connected(None, t0 + Duration::from_secs(12)));
        assert!(pause.is_paused(t0 + Duration::from_secs(44)));

        // 5) Distinct allowed phone wakes cleanly and clears the pause.
        assert!(pause.should_wake_on_device_connected(Some(phone_c), t0 + Duration::from_secs(15)));
        assert!(!pause.is_paused(t0 + Duration::from_secs(15)));

        // 6) Generic non-handoff pause IS cleared by `clear_generic()`, returning `true`.
        let t_gen = t0 + Duration::from_secs(50);
        pause.pause_generic(t_gen, Duration::from_secs(12));
        assert!(pause.is_paused(t_gen + Duration::from_secs(5)));
        assert!(pause.clear_generic(t_gen + Duration::from_secs(5)));
        assert!(!pause.is_paused(t_gen + Duration::from_secs(5)));

        // 7) Paired 20 s pause: preserved across same-MAC signal & clear_generic until expiry,
        //    cleared immediately on explicit `clear()` (`ConnectSession` / Wi-Fi live).
        let t1 = t0 + Duration::from_secs(60);
        pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
        assert!(!pause.clear_generic(t1 + Duration::from_secs(5)));
        assert!(!pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(8)));
        assert!(pause.is_paused(t1 + Duration::from_secs(19)));
        assert!(pause.clear_generic(t1 + Duration::from_secs(20)));
        assert!(pause.should_wake_on_device_connected(Some(phone_b), t1 + Duration::from_secs(20)));
        pause.pause_for_post_creds(Some(phone_b), t1, Duration::from_secs(20));
        pause.clear();
        assert!(!pause.is_paused(t1 + Duration::from_secs(1)));
    }

    #[test]
    fn late_bluez_attach_policy_and_dbus_retry_interval_are_calm_and_non_disruptive() {
        assert_eq!(DBUS_CONNECT_FAST_RETRY_INTERVAL, Duration::from_millis(25));
        assert_eq!(DBUS_CONNECT_FAST_WINDOW, Duration::from_secs(10));
        assert_eq!(DBUS_CONNECT_RETRY_INTERVAL, Duration::from_millis(200));
        assert_eq!(
            dbus_connect_retry_interval(Duration::ZERO),
            DBUS_CONNECT_FAST_RETRY_INTERVAL
        );
        assert_eq!(
            dbus_connect_retry_interval(Duration::from_millis(9_999)),
            DBUS_CONNECT_FAST_RETRY_INTERVAL
        );
        assert_eq!(
            dbus_connect_retry_interval(Duration::from_secs(10)),
            DBUS_CONNECT_RETRY_INTERVAL
        );
        assert_eq!(
            dbus_connect_retry_interval(Duration::from_secs(60)),
            DBUS_CONNECT_RETRY_INTERVAL
        );
        // Active Wi-Fi CarPlay or post-creds handoff pause MUST suppress spurious
        // `BT_WAITING_HCI` warnings & unsolicited pages when D-Bus/BlueZ boot late.
        assert!(late_bluez_suppress_wait_or_page(true, false));
        assert!(late_bluez_suppress_wait_or_page(false, true));
        assert!(late_bluez_suppress_wait_or_page(true, true));
        assert!(!late_bluez_suppress_wait_or_page(false, false));

        // Direct-RFCOMM boot fast path skips redundant bt-last.txt disk write while BlueZ
        // connects persist valid non-zero peer MACs after spawning `cprx-iap2-bt`.
        assert!(!should_persist_bt_last(false, "58:E2:8F:45:90:A9"));
        assert!(!should_persist_bt_last(true, "00:00:00:00:00:00"));
        assert!(!should_persist_bt_last(true, "not-a-mac"));
        assert!(should_persist_bt_last(true, "58:E2:8F:45:90:A9"));
    }

    #[test]
    fn refused_rfcomm_cache_blocks_stale_channel_until_fresh_channel_or_clear() {
        let mut cache = RefusedRfcommCache::default();
        assert!(!cache.is_refused("58:e2:8f:45:90:a9", 1));
        cache.record_refused("58:e2:8f:45:90:a9", 1);
        assert!(cache.is_refused("58:E2:8F:45:90:A9", 1));
        assert!(!cache.is_refused("58:E2:8F:45:90:A9", 2));
        assert!(!cache.is_refused("E4:53:41:B8:C2:05", 1));

        // Dedup does not duplicate entries; other peer unaffected when clearing first peer
        cache.record_refused("58:E2:8F:45:90:A9", 1);
        cache.record_refused("E4:53:41:B8:C2:05", 7);
        cache.clear_peer("58:e2:8f:45:90:a9");
        assert!(!cache.is_refused("58:E2:8F:45:90:A9", 1));
        assert!(cache.is_refused("E4:53:41:B8:C2:05", 7));

        cache.clear_all();
        assert!(!cache.is_refused("E4:53:41:B8:C2:05", 7));
    }

    #[test]
    fn direct_rfcomm_boot_timeout_covers_bredr_page_scan_within_hci_page_timeout() {
        const HCI_STANDARD_PAGE_TIMEOUT: Duration = Duration::from_millis(5_120);
        assert_eq!(DIRECT_RFCOMM_BOOT_TIMEOUT, Duration::from_millis(4_500));
        assert!(DIRECT_RFCOMM_BOOT_TIMEOUT >= Duration::from_millis(4_000));
        assert!(DIRECT_RFCOMM_BOOT_TIMEOUT <= HCI_STANDARD_PAGE_TIMEOUT);
    }

    #[test]
    fn bt_disconnect_resolution_prefers_mgmt_0x0e_and_surfaces_mgmt_err_without_dbus_socket() {
        use crate::bt_mgmt::{
            MGMT_STATUS_DISCONNECTED, MGMT_STATUS_SUCCESS, MgmtDisconnectOutcome,
            is_mgmt_disconnect_confirmed,
        };

        let mac = "58:E2:8F:45:90:A9";

        // 1) MGMT confirms disconnect via 0x00 SUCCESS -> completes via="mgmt", D-Bus never called
        let r1 = resolve_bt_disconnect_with(
            mac,
            Some(Ok(MgmtDisconnectOutcome {
                confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS),
                elapsed_ms: 16,
                status: MGMT_STATUS_SUCCESS,
            })),
            16,
            false,
            || panic!("D-Bus fallback must not run when MGMT confirms disconnect"),
        );
        assert_eq!(r1.via, "mgmt");
        assert!(r1.confirmed);
        assert_eq!(r1.error, None);
        assert_eq!(r1.elapsed_ms, 16);

        // 2) Early-boot already-disconnected peer (Linux 6.x/7.x `MGMT_STATUS_DISCONNECTED 0x0E`)
        //    before `/run/dbus/system_bus_socket` exists -> confirmed=true, 0 spurious D-Bus ERROR!
        let r2 = resolve_bt_disconnect_with(
            mac,
            Some(Ok(MgmtDisconnectOutcome {
                confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_DISCONNECTED),
                elapsed_ms: 1,
                status: MGMT_STATUS_DISCONNECTED,
            })),
            1,
            false,
            || panic!("D-Bus fallback must not run on MGMT_STATUS_DISCONNECTED (0x0E)"),
        );
        assert_eq!(r2.via, "mgmt");
        assert!(r2.confirmed);
        assert_eq!(r2.error, None);

        // 3) Real MGMT non-confirmed status (0x03 FAILED) when D-Bus socket is absent -> fails
        //    loudly with the true MGMT status instead of misleading missing-D-Bus error!
        let r3 = resolve_bt_disconnect_with(
            mac,
            Some(Ok(MgmtDisconnectOutcome {
                confirmed: is_mgmt_disconnect_confirmed(0x03),
                elapsed_ms: 2,
                status: 0x03,
            })),
            2,
            false,
            || panic!("D-Bus fallback must not run when system D-Bus socket is absent"),
        );
        assert_eq!(r3.via, "mgmt");
        assert!(!r3.confirmed);
        assert_eq!(r3.error.as_deref(), Some("MGMT DISCONNECT status=0x03"));

        // 4) Real MGMT socket error (e.g. EPERM) when D-Bus socket is absent -> surfaces MGMT error
        let r4 = resolve_bt_disconnect_with(
            mac,
            Some(Err("open MGMT socket failed: EPERM".into())),
            3,
            false,
            || panic!("D-Bus fallback must not run when system D-Bus socket is absent"),
        );
        assert_eq!(r4.via, "mgmt");
        assert!(!r4.confirmed);
        assert_eq!(r4.error.as_deref(), Some("open MGMT socket failed: EPERM"));

        // 5) Real MGMT error when D-Bus socket IS ready -> falls back cleanly to BlueZ D-Bus!
        let r5 = resolve_bt_disconnect_with(
            mac,
            Some(Err("open MGMT socket failed: EPERM".into())),
            3,
            true,
            || BtAclDisconnectResult {
                peer_mac: Some(mac.to_string()),
                confirmed: true,
                elapsed_ms: 14,
                via: "dbus",
                error: None,
            },
        );
        assert_eq!(r5.via, "dbus");
        assert!(r5.confirmed);
        assert_eq!(r5.error, None);
    }

    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    #[test]
    fn spawn_rfcomm_worker_sends_iap2_detect_before_acl_connected_callback_finishes() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};

        let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
        peer_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let peer_sock_slot = Arc::new(Mutex::new(Some(peer_sock)));
        let peer_sock_cb = Arc::clone(&peer_sock_slot);

        let dir =
            std::env::temp_dir().join(format!("cprx-spawn-rfcomm-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bt_cache_path = dir.join("bt-last.txt");

        let cfg = dbus_impl::BluezConfig {
            hci: "hci0".into(),
            alias: "cprxd-test".into(),
            bt_cache_path: bt_cache_path.clone(),
            bt_lib_dir: PathBuf::from("/nonexistent"),
            explicit_bt_mac: None,
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_ssid: "TestAP".into(),
            wifi_passphrase: "test-passphrase".into(),
            wifi_channel: 11,
            firmware_version: "0.1.0".into(),
            manage_agent: false,
            manage_discoverable: false,
            audio_output_ready: Arc::new(AtomicBool::new(true)),
        };
        let adapter_mac_state = Arc::new(Mutex::new((
            "02:11:22:33:44:56".to_string(),
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        )));
        let last_connected_mac = Arc::new(Mutex::new(None));
        let acl_disconnected = Arc::new(Mutex::new(AclDisconnectTracker::default()));
        let mfi: Arc<dyn cprx_mfi::MfiProvider> = Arc::new(cprx_mfi::MockMfiProvider::new(
            vec![0x30; 128],
            vec![0xAA; 128],
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_cb = Arc::clone(&stop);
        let active_rfcomm = Arc::new(AtomicBool::new(true));
        let pager = Arc::new(Mutex::new(BtPagerState::new(Instant::now())));

        let acl_seen = Arc::new(AtomicBool::new(false));
        let acl_seen_cb = Arc::clone(&acl_seen);
        let detect_bytes = Arc::new(Mutex::new(Vec::new()));
        let detect_bytes_cb = Arc::clone(&detect_bytes);
        let (closed_tx, closed_rx) = mpsc::channel::<String>();

        let peer_mac = "58:E2:8F:45:90:A9";
        let on_status: Arc<dyn Fn(dbus_impl::BtStatusEvent) + Send + Sync> =
            Arc::new(move |ev| match ev {
                dbus_impl::BtStatusEvent::AclConnected { peer_mac: mac } => {
                    assert_eq!(mac, peer_mac);
                    acl_seen_cb.store(true, Ordering::SeqCst);
                    // Reading `iAP2_DETECT #1` directly INSIDE `AclConnected` proves
                    // `cprx-iap2-bt` was already spawned BEFORE `on_status(AclConnected)` ran;
                    // otherwise this read would time out waiting for a not-yet-spawned thread!
                    if let Some(mut sock) = peer_sock_cb.lock().unwrap().take() {
                        let mut buf = [0u8; 6];
                        sock.read_exact(&mut buf).expect(
                            "cprx-iap2-bt must write iAP2_DETECT #1 before AclConnected finishes",
                        );
                        *detect_bytes_cb.lock().unwrap() = buf.to_vec();
                        stop_cb.store(true, Ordering::SeqCst);
                        drop(sock);
                    }
                }
                dbus_impl::BtStatusEvent::RfcommClosed {
                    peer_mac: mac,
                    close_reason,
                    ..
                } => {
                    assert!(matches!(
                        close_reason,
                        crate::rfcomm_runner::RfcommCloseReason::Stop
                            | crate::rfcomm_runner::RfcommCloseReason::PeerEof
                    ));
                    let _ = closed_tx.send(mac);
                }
                _ => {}
            });

        dbus_impl::spawn_rfcomm_worker(
            worker_sock.into_raw_fd(),
            peer_mac.to_string(),
            false,
            &cfg,
            &adapter_mac_state,
            &last_connected_mac,
            &acl_disconnected,
            &mfi,
            &stop,
            &active_rfcomm,
            &pager,
            &on_status,
        );

        assert!(acl_seen.load(Ordering::SeqCst));
        assert_eq!(
            *detect_bytes.lock().unwrap(),
            vec![0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10]
        );
        assert_eq!(
            last_connected_mac.lock().unwrap().as_deref(),
            Some(peer_mac)
        );
        assert!(!bt_cache_path.exists());
        let closed_mac = closed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cprx-iap2-bt worker should exit cleanly after peer close");
        assert_eq!(closed_mac, peer_mac);
        assert!(!active_rfcomm.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acl_disconnect_tracker_skips_redundant_disconnect_case_insensitively_until_reconnected() {
        let mut tracker = AclDisconnectTracker::default();
        // (a) First disconnect executes MGMT disconnect
        assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
        // Unconfirmed or errored disconnects must NOT latch
        tracker.record_disconnect_result("58:E2:8F:45:90:A9", false, false);
        tracker.record_disconnect_result("58:E2:8F:45:90:A9", true, true);
        assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));

        // Confirmed clean disconnect latches the MAC
        tracker.record_disconnect_result("58:E2:8F:45:90:A9", true, false);
        // (b) Second request for same MAC (case-insensitive!) without AclConnected skips MGMT
        assert!(!tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
        assert!(!tracker.should_execute_disconnect("58:e2:8f:45:90:a9"));
        // Different peer MAC is unaffected
        assert!(tracker.should_execute_disconnect("AA:BB:CC:DD:EE:01"));

        // (c) Fresh AclConnected clears the latch so subsequent disconnect executes!
        tracker.on_acl_connected("58:e2:8f:45:90:a9");
        assert!(tracker.should_execute_disconnect("58:E2:8F:45:90:A9"));
    }
}
