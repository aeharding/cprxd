// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ page error classification, paging candidate ordering, and refused RFCOMM channel cache.

use crate::bt_cache::parse_mac;

/// Classification of one outbound `Device1.ConnectProfile(IAP2_PHONE_UUID)` or direct RFCOMM attempt.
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
    } else if msg.contains("Authentication")
        || msg.contains("Permission denied")
        || msg.contains("Operation not permitted")
        || msg.contains("Invalid exchange")
        || msg.contains("EBADE")
        || msg.contains("NotPermitted")
        || msg.contains("NotAuthorized")
        || msg.contains("Key rejected")
        || msg.contains("br-connection-key-missing")
    {
        PageAttemptOutcome::AuthFailed
    } else if msg.contains("DoesNotExist")
        || msg.contains("NotSupported")
        || msg.contains("Connection refused")
        || msg.contains("ECONNREFUSED")
        || msg.contains("refused")
        || msg.contains("Protocol not available")
        || msg.contains("br-connection-profile-unavailable")
        || msg.contains("Cannot allocate memory")
        || msg.contains("ENOMEM")
    {
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    } else if msg.contains("UnknownObject") {
        PageAttemptOutcome::UnknownObject
    } else {
        PageAttemptOutcome::OtherError
    }
}

/// Classifies a BlueZ `ConnectProfile` D-Bus error using both the D-Bus error name
/// (e.g. `org.bluez.Error.NotPermitted`) and the message body, since `dbus::Error`'s
/// `Display` implementation prints only `message()` and omits `name()`.
pub fn classify_dbus_page_error(name: Option<&str>, message: Option<&str>) -> PageAttemptOutcome {
    match (name, message) {
        (Some(n), Some(m)) => classify_page_error(&format!("{n}: {m}")),
        (Some(n), None) => classify_page_error(n),
        (None, Some(m)) => classify_page_error(m),
        (None, None) => PageAttemptOutcome::OtherError,
    }
}

/// Returns `true` when a BlueZ `ConnectProfile` error string specifically represents an L2CAP or
/// RFCOMM `ECONNREFUSED` refusal (`Connection refused`, `br-connection-refused`, `ECONNREFUSED`),
/// excluding unsupported-profile, missing-object, auth, and `ENOMEM` errors.
pub fn is_connection_refused_error(msg: &str) -> bool {
    msg.contains("Connection refused")
        || msg.contains("br-connection-refused")
        || msg.contains("ECONNREFUSED")
        || (msg.contains("refused")
            && !msg.contains("NotSupported")
            && !msg.contains("DoesNotExist")
            && !msg.contains("Authentication")
            && !msg.contains("NotAuthorized")
            && !msg.contains("NotPermitted"))
}

/// Peer-error-name-aware variant of [`is_connection_refused_error`] combining `err.name()` and
/// `err.message()`.
pub fn is_connection_refused_dbus_error(name: Option<&str>, message: Option<&str>) -> bool {
    match (name, message) {
        (Some(n), Some(m)) => is_connection_refused_error(&format!("{n}: {m}")),
        (Some(n), None) => is_connection_refused_error(n),
        (None, Some(m)) => is_connection_refused_error(m),
        (None, None) => false,
    }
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

/// Bounded in-memory guard recording `(peer_mac, rfcomm_channel)` pairs that returned
/// `ECONNREFUSED` (`ChannelRefused`) during direct `BTPROTO_RFCOMM` dial.
/// Prevents re-dialing a stale cached channel if `PairingStore` could not be pruned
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
