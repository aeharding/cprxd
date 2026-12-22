// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-alloc ARMv7 NEON Screen H.264 pipeline, RTP audio streams, spoken-nav mixer, and direct
//! Linux kernel ALSA PCM driver (`docs/WIRE_SPEC.md` §§10–11).

pub mod aec;
pub mod alsa;
pub mod codecs;
pub mod mixer;
pub mod rtp_audio;
pub mod rtp_reorder;
pub mod screen;
