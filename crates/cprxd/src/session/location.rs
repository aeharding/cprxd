// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-kind (`GGA`/`RMC`/`HDT`) rate-limiting, coalescing, and fail-loudly log throttling for
//! CarPlay Wi-Fi iAP2 `LocationInformation` (`0xFFFB`) forwarding.

use cprx_iap2::nmea::{NmeaSentenceKind, NormalizedNmea};
use std::time::{Duration, Instant};

/// Minimum interval between forwarded `0xFFFB` sentences of the SAME NMEA kind (`<= 2 Hz`).
/// Independent per-kind slots (`GGA`, `RMC`, `HDT`) ensure line-by-line feeders sending `$GPGGA`
/// followed milliseconds later by `$GPRMC` deliver both sentences in the same 1 Hz GPS epoch
/// while still strictly bounding bursts to `<= 2 Hz` per kind.
pub const LOCATION_MIN_TX_INTERVAL: Duration = Duration::from_millis(500);

/// Rate-limit interval for `LOCATION_TX_ERR` logs so persistent invalid input or link pressure
/// fails loudly without flooding stderr or the 64 KiB flight recorder.
pub const LOCATION_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct LocationForwarder {
    last_sent: [Option<Instant>; 3],
    first_tx_logged: bool,
    last_tx_err_log: Option<Instant>,
    suppressed_tx_errs: u32,
    last_parse_err_log: Option<Instant>,
    suppressed_parse_errs: u32,
}

impl LocationForwarder {
    pub fn reset_session(&mut self) {
        self.last_sent = [None; 3];
        self.first_tx_logged = false;
        self.last_tx_err_log = None;
        self.suppressed_tx_errs = 0;
        self.last_parse_err_log = None;
        self.suppressed_parse_errs = 0;
    }

    /// Selects sentences whose per-kind `500 ms` (`<= 2 Hz`) TX window is open at `now`.
    /// Does NOT advance `last_sent` until `mark_sent` confirms the iAP2 CSM actually queued,
    /// so transient `iap2_window_full` rejections never waste a 500 ms slot.
    pub fn select_due(&self, now: Instant, items: Vec<NormalizedNmea>) -> Vec<NormalizedNmea> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(slot) = item.kind.iap2_slot() else {
                continue;
            };
            let due = self.last_sent[slot]
                .is_none_or(|prev| now.saturating_duration_since(prev) >= LOCATION_MIN_TX_INTERVAL);
            if due {
                out.push(item);
            }
        }
        out
    }

    /// Records a successful `0xFFFB` TX at `now`. Returns `true` iff this is the first successful
    /// location transmission of the current CarPlay session (to emit one-shot `LOCATION_TX_ACTIVE`).
    pub fn mark_sent(&mut self, now: Instant, items: &[NormalizedNmea]) -> bool {
        for item in items {
            if let Some(slot) = item.kind.iap2_slot() {
                self.last_sent[slot] = Some(now);
            }
        }
        !std::mem::replace(&mut self.first_tx_logged, true)
    }

    pub fn take_tx_err_log(&mut self, now: Instant) -> Option<u32> {
        if self
            .last_tx_err_log
            .is_some_and(|t| now.saturating_duration_since(t) < LOCATION_ERR_LOG_INTERVAL)
        {
            self.suppressed_tx_errs = self.suppressed_tx_errs.saturating_add(1);
            return None;
        }
        self.last_tx_err_log = Some(now);
        Some(std::mem::take(&mut self.suppressed_tx_errs))
    }

    pub fn take_parse_err_log(&mut self, now: Instant) -> Option<u32> {
        if self
            .last_parse_err_log
            .is_some_and(|t| now.saturating_duration_since(t) < LOCATION_ERR_LOG_INTERVAL)
        {
            self.suppressed_parse_errs = self.suppressed_parse_errs.saturating_add(1);
            return None;
        }
        self.last_parse_err_log = Some(now);
        Some(std::mem::take(&mut self.suppressed_parse_errs))
    }
}

pub(super) fn format_nmea_kinds(items: &[NormalizedNmea]) -> String {
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let name = match item.kind {
            NmeaSentenceKind::Gpgga => "GPGGA",
            NmeaSentenceKind::Gprmc => "GPRMC",
            NmeaSentenceKind::Gphdt => "GPHDT",
            NmeaSentenceKind::Gpvtg => "GPVTG",
        };
        parts.push(name);
    }
    parts.join(",")
}
