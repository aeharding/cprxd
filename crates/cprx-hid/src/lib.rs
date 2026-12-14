// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room CarPlay HID descriptors, 50->60 Hz PWL-EMA multi-touch resampler,
//! 32-bit seqlock Video-Frame PLL, rotary knob coalescer, and Unix `SOCK_DGRAM` HID bridge.

pub mod descriptors;
pub mod hid_bridge;
pub mod knob;
pub mod pll;
pub mod resampler;
pub mod wake;
