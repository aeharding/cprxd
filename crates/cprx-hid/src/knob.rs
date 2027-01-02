// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-allocation rotary knob HID encoder preserving strict spin-before-button ordering
//! (`docs/IPC_V1.md` §6.1).

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KnobButtons {
    pub select: bool,
    pub home: bool,
    pub back: bool,
    pub dpad_x: i8,
    pub dpad_y: i8,
}

impl KnobButtons {
    /// Encodes buttons, clamped D-pad axes (`[-127, +127]`), and clamped rotary wheel delta
    /// (`[-127, +127]`), matching USB HID descriptor Logical Minimum `0x81` (`-127`).
    pub const fn encode_with_wheel(self, wheel: i8) -> [u8; 4] {
        let b0 = (self.select as u8) | ((self.home as u8) << 1) | ((self.back as u8) << 2);
        let dx = if self.dpad_x == i8::MIN {
            -127
        } else {
            self.dpad_x
        };
        let dy = if self.dpad_y == i8::MIN {
            -127
        } else {
            self.dpad_y
        };
        let w = if wheel == i8::MIN { -127 } else { wheel };
        [b0, dx as u8, dy as u8, w as u8]
    }
}

/// Stack-allocated batch of 0..=2 rotary knob HID reports emitted by [`KnobCoalescer::feed`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KnobReports {
    items: [[u8; 4]; 2],
    len: usize,
}

impl KnobReports {
    pub fn as_slice(&self) -> &[[u8; 4]] {
        &self.items[..self.len]
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, report: [u8; 4]) {
        self.items[self.len] = report;
        self.len += 1;
    }
}

impl IntoIterator for KnobReports {
    type Item = [u8; 4];
    type IntoIter = std::iter::Take<std::array::IntoIter<[u8; 4], 2>>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter().take(self.len)
    }
}

/// Rotary knob HID state tracker.
///
/// - Drops no-op `K` datagrams (`!buttons_changed && wheel == 0`) so neutral/duplicate reports
///   never waste a Reverse Event TCP RTT.
/// - Emits a single clamped signed wheel delta (`[-127, +127]`, matching the USB HID wheel
///   descriptor's Logical Min/Max) carrying the *previous* button state strictly before any
///   button/D-pad edge, avoiding both per-tick heap/lock churn and idle-channel 1-in-flight RTT
///   splits while preserving spin-before-button TCP byte order.
#[derive(Debug, Clone, Default)]
pub struct KnobCoalescer {
    active_buttons: KnobButtons,
}

impl KnobCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears tracked button state (on session reset or failed send) so stale button edges never
    /// suppress a subsequent press.
    pub fn reset(&mut self) {
        self.active_buttons = KnobButtons::default();
    }

    /// Feeds one `K` report and returns 0..=2 stack-allocated 4-byte HID reports:
    /// - Drops neutral/duplicate no-op datagrams (`!buttons_changed && wheel == 0`).
    /// - Emits one signed wheel delta report (clamped to `-127..=127`) carrying the *previous*
    ///   button state FIRST when `wheel != 0`.
    /// - Emits any button/D-pad edge strictly AFTER the wheel delta.
    pub fn feed(&mut self, buttons: KnobButtons, wheel: i8) -> KnobReports {
        let buttons_changed = buttons != self.active_buttons;
        let mut out = KnobReports::default();
        if !buttons_changed && wheel == 0 {
            return out;
        }
        if wheel != 0 {
            // Clamp `i8::MIN` (-128) to `-127` to match USB HID descriptor Logical Minimum `0x81`.
            let clamped = wheel.max(-127);
            out.push(self.active_buttons.encode_with_wheel(clamped));
        }
        if buttons_changed {
            self.active_buttons = buttons;
            out.push(buttons.encode_with_wheel(0));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neutral_noop_is_dropped_and_signed_wheel_delta_precedes_buttons() {
        let mut kc = KnobCoalescer::new();
        let neutral = KnobButtons::default();
        let select_down = KnobButtons {
            select: true,
            ..Default::default()
        };

        assert!(kc.feed(neutral, 0).is_empty());

        // Multi-click delta emits one signed report instead of exploding into ±1 ticks.
        assert_eq!(kc.feed(neutral, 4).as_slice(), &[[0, 0, 0, 4]]);

        // Spin + Select edge preserves strict wheel-before-button order with previous buttons.
        assert_eq!(
            kc.feed(select_down, -3).as_slice(),
            &[[0, 0, 0, (-3i8) as u8], [1, 0, 0, 0]]
        );
        // Duplicate Select hold with wheel=0 is a no-op; releasing Select emits neutral once.
        assert!(kc.feed(select_down, 0).is_empty());
        assert_eq!(kc.feed(neutral, 0).as_slice(), &[[0, 0, 0, 0]]);
        assert!(kc.feed(neutral, 0).is_empty());

        // Valid ±127 bounds pass through; i8::MIN (-128) clamps cleanly to -127 (0x81) on
        // wheel and D-pad axes alike.
        assert_eq!(kc.feed(neutral, i8::MAX).as_slice(), &[[0, 0, 0, 127]]);
        assert_eq!(
            kc.feed(neutral, i8::MIN).as_slice(),
            &[[0, 0, 0, (-127i8) as u8]]
        );
        let min_dpad = KnobButtons {
            dpad_x: i8::MIN,
            dpad_y: i8::MIN,
            ..Default::default()
        };
        assert_eq!(
            min_dpad.encode_with_wheel(i8::MIN),
            [0, (-127i8) as u8, (-127i8) as u8, (-127i8) as u8]
        );

        // Reset clears tracked button state so subsequent press re-emits cleanly.
        assert_eq!(kc.feed(select_down, 0).as_slice(), &[[1, 0, 0, 0]]);
        kc.reset();
        assert_eq!(kc.feed(select_down, 0).as_slice(), &[[1, 0, 0, 0]]);
    }
}
