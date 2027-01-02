// SPDX-License-Identifier: GPL-3.0-or-later
//! `GET /info` binary plist capability builder (`docs/WIRE_SPEC.md` §8.2).

mod plist_builder;
#[cfg(test)]
mod tests;

#[cfg(any(target_os = "linux", test))]
pub(crate) use plist_builder::AirPlayTxtFields;
#[cfg(test)]
pub(crate) use plist_builder::format_airplay_features;
pub use plist_builder::{build_info_plist, encode_airplay_txt_record};

// AudioFormat bit indices (docs/WIRE_SPEC.md §8.2)
pub const FMT_PCM_8000_MONO: u64 = 1 << 2;
pub const FMT_PCM_16000_MONO: u64 = 1 << 4;
pub const FMT_PCM_24000_MONO: u64 = 1 << 6;
pub const FMT_PCM_32000_MONO: u64 = 1 << 8;
pub const FMT_PCM_44100_STEREO: u64 = 1 << 11;
pub const FMT_PCM_48000_STEREO: u64 = 1 << 15;
pub const FMT_AAC_LC_44100_STEREO: u64 = 1 << 22;
pub const FMT_AAC_LC_48000_STEREO: u64 = 1 << 23;
pub const FMT_OPUS_16000_MONO: u64 = 1 << 28;
pub const FMT_OPUS_24000_MONO: u64 = 1 << 29;
pub const FMT_OPUS_48000_MONO: u64 = 1 << 30;

// Display capability bitmask (`displays[0].features`, docs/WIRE_SPEC.md §8.2)
pub const DISPLAY_FEATURE_KNOBS: u32 = 1 << 1; // 0x02
pub const DISPLAY_FEATURE_LOWFI_TOUCH: u32 = 1 << 2; // 0x04
pub const DISPLAY_FEATURE_HIGHFI_TOUCH: u32 = 1 << 3; // 0x08
/// Default `displays[0].features` bitmask: `KNOBS (0x02) | HIGHFI_TOUCH (0x08) = 0x0A` (10).
/// Omits conflicting `LOWFI_TOUCH (0x04)` so iOS classifies touch input strictly as high-fidelity.
pub const DISPLAY_FEATURES_DEFAULT: u32 = DISPLAY_FEATURE_KNOBS | DISPLAY_FEATURE_HIGHFI_TOUCH;

#[derive(Debug, Clone)]
pub struct OemIconInfo {
    pub width_px: u16,
    pub height_px: u16,
    pub prerendered: bool,
    pub png_bytes: Vec<u8>,
}

/// Initial `MainAudio` (`resourceID = 2`) ownership policy advertised in `GET /info` `modes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InitialMainAudioPolicy {
    /// Host audio sink is ready: advertise Controller ownership with `Anytime` (`100`) constraints.
    #[default]
    ControllerAnytime,
    /// Host audio sink is unready: advertise Accessory `Borrow` (`3`) with
    /// `unborrowConstraint = Never` (`1000`) while keeping `initialPermanentEntity = 1` (Controller),
    /// so releasing via `Unborrow` (`4`) immediately restores Controller `MainAudio`.
    AccessoryBorrowNever,
}

impl InitialMainAudioPolicy {
    pub const fn from_audio_output_ready(audio_output_ready: bool) -> Self {
        if audio_output_ready {
            Self::ControllerAnytime
        } else {
            Self::AccessoryBorrowNever
        }
    }
}

#[derive(Debug, Clone)]
pub struct AccessoryInfoConfig {
    pub device_id_mac: String,
    pub bt_mac: String,
    pub features: u64,
    pub status_flags: u32,
    pub model: String,
    pub name: String,
    pub source_version: String,
    pub protocol_version: String,
    pub pi_uuid: String,
    pub pk_bytes: [u8; 32],
    pub night_mode: bool,
    /// Initial `MainAudio` (`resourceID = 2`) ownership and constraints advertised in `GET /info`.
    pub initial_main_audio: InitialMainAudioPolicy,
    pub right_hand_drive: bool,
    pub display_width: u16,
    pub display_height: u16,
    pub display_width_mm: Option<u16>,
    pub display_height_mm: Option<u16>,
    pub display_features: u32,
    pub max_fps: u8,
    pub primary_input_device: u8,
    pub hid_multitouch: bool,
    pub oem_icon_label: String,
    pub oem_icons: Vec<OemIconInfo>,
}
