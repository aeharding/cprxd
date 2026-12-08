// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room USB HID 1.11 descriptors, 50->60 Hz PWL-EMA touch resampler, wait-free ARMv7
//! 32-bit seqlock Video-Frame PLL, Commander Knob coalescer, and UDP `127.0.0.1:49876` bridge.

pub mod descriptors;
pub mod knob;
pub mod pll;
pub mod resampler;
pub mod udp_bridge;
