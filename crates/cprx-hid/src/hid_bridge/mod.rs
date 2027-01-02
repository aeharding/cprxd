// SPDX-License-Identifier: GPL-3.0-or-later
//! Unix `SOCK_DGRAM` (`/run/cprxd/hid.sock`, mode `0660`) HID bridge parser and
//! event-driven touch, knob, and synthetic pulse worker (`docs/IPC_V1.md` §§4–6).

#[cfg(test)]
mod tests;
mod worker;

pub use worker::spawn_hid_bridge;

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};
use crate::knob::KnobButtons;
use crate::pulse::HidPulseStep;
use crate::touch::{MAX_SLOTS, TouchContact, TouchReport};

pub const MAX_HID_DATAGRAM_BYTES: usize = 128;
const MAX_HID_TOKENS: usize = 2 + MAX_SLOTS * 4;

/// Stack-allocated contact list (up to 4 simultaneous contacts, zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContacts {
    contacts: [TouchContact; MAX_SLOTS],
    len: u8,
}

impl TouchContacts {
    pub fn from_slice(items: &[TouchContact]) -> Self {
        let mut contacts = [TouchContact::default(); MAX_SLOTS];
        let len = items.len().min(MAX_SLOTS);
        contacts[..len].copy_from_slice(&items[..len]);
        Self {
            contacts,
            len: len as u8,
        }
    }

    pub fn as_slice(&self) -> &[TouchContact] {
        &self.contacts[..usize::from(self.len)]
    }
}

impl std::ops::Deref for TouchContacts {
    type Target = [TouchContact];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidDatagram {
    Touch(TouchContacts),
    Knob { buttons: KnobButtons, wheel: i8 },
}

fn parse_01(tok: &str) -> Option<bool> {
    match tok {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to `(max_x, max_y)` (fail-closed on oversized/control chars).
pub fn parse_hid_datagram_bounds(raw: &str, max_x: u16, max_y: u16) -> Option<HidDatagram> {
    if raw.len() > MAX_HID_DATAGRAM_BYTES {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let mut tok_buf = [""; MAX_HID_TOKENS];
    let mut tok_len = 0usize;
    for tok in trimmed.split_whitespace() {
        if tok_len >= tok_buf.len() {
            return None;
        }
        tok_buf[tok_len] = tok;
        tok_len += 1;
    }
    let parts = &tok_buf[..tok_len];
    match *parts.first()? {
        "T" => {
            if parts.len() != 4 {
                return None;
            }
            let down = parse_01(parts[1])?;
            let x = parts[2].parse::<u16>().ok()?;
            let y = parts[3].parse::<u16>().ok()?;
            if x > max_x || y > max_y {
                return None;
            }
            Some(HidDatagram::Touch(TouchContacts::from_slice(&[
                TouchContact {
                    slot: 0,
                    down,
                    x,
                    y,
                },
            ])))
        }
        "MT" => {
            if parts.len() < 6 {
                return None;
            }
            let count = parts[1].parse::<usize>().ok()?;
            if !(1..=MAX_SLOTS).contains(&count) || parts.len() != 2 + count * 4 {
                return None;
            }
            let mut contacts = [TouchContact::default(); MAX_SLOTS];
            for (i, dst) in contacts.iter_mut().take(count).enumerate() {
                let base = 2 + i * 4;
                let slot = parts[base].parse::<u8>().ok()?;
                let down = parse_01(parts[base + 1])?;
                let x = parts[base + 2].parse::<u16>().ok()?;
                let y = parts[base + 3].parse::<u16>().ok()?;
                if usize::from(slot) >= MAX_SLOTS || x > max_x || y > max_y {
                    return None;
                }
                *dst = TouchContact { slot, down, x, y };
            }
            Some(HidDatagram::Touch(TouchContacts {
                contacts,
                len: count as u8,
            }))
        }
        "K" => {
            if parts.len() != 7 {
                return None;
            }
            let select = parse_01(parts[1])?;
            let back = parse_01(parts[2])?;
            let home = parse_01(parts[3])?;
            let dpad_x = parts[4].parse::<i8>().ok()?;
            let dpad_y = parts[5].parse::<i8>().ok()?;
            let wheel = parts[6].parse::<i8>().ok()?;
            Some(HidDatagram::Knob {
                buttons: KnobButtons {
                    select,
                    home,
                    back,
                    dpad_x,
                    dpad_y,
                },
                wheel,
            })
        }
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to the default `800x480` geometry.
pub fn parse_hid_datagram(raw: &str) -> Option<HidDatagram> {
    parse_hid_datagram_bounds(raw, DISPLAY_WIDTH, DISPLAY_HEIGHT)
}

/// Sink trait delivering touch, knob, and synthetic pulse reports to the AirPlay session.
pub trait HidOutputSink: Send + 'static {
    /// Queues a classified [`TouchReport`] (carrying mid-drag vs edge metadata) onto an active
    /// session channel. Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_touch_report(&self, report: &TouchReport) -> bool;
    /// Queues a 4-byte rotary knob HID report onto an active session channel.
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_knob_report(&self, report: &[u8; 4]) -> bool;
    /// Dispatches one synthetic pulse edge (`down` or `up`) from [`crate::pulse::HidPulseQueue`].
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_pulse_step(
        &self,
        _step: &HidPulseStep,
        _label: &'static str,
        _edge: &'static str,
    ) -> bool {
        false
    }
    /// Returns true if the session was reset since last check (resets worker-local touch and knob
    /// state; callers reset [`crate::pulse::HidPulseQueue`] synchronously at the reset boundary).
    fn take_session_reset(&self) -> bool;
    /// Called when an incoming HID datagram fails UTF-8 or grammar/bounds validation.
    fn on_parse_error(&self, _raw: &[u8]) {}
}

#[cfg(test)]
pub(super) fn next_test_id() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}
