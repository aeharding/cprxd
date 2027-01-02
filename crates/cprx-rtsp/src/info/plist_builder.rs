// SPDX-License-Identifier: GPL-3.0-or-later
//! `GET /info` binary plist section builders and DNS-SD `_airplay._tcp` TXT encoder.

use super::{
    AccessoryInfoConfig, DISPLAY_FEATURES_DEFAULT, FMT_AAC_LC_44100_STEREO,
    FMT_AAC_LC_48000_STEREO, FMT_OPUS_16000_MONO, FMT_OPUS_24000_MONO, FMT_OPUS_48000_MONO,
    FMT_PCM_8000_MONO, FMT_PCM_16000_MONO, FMT_PCM_24000_MONO, FMT_PCM_32000_MONO,
    FMT_PCM_44100_STEREO, FMT_PCM_48000_STEREO, InitialMainAudioPolicy,
};
use crate::bplist::Plist;
use cprx_hid::descriptors::{
    AC_HOME_DESCRIPTOR, DISPLAY_HEIGHT, DISPLAY_MAIN_UUID, DISPLAY_WIDTH, HID_AC_HOME_UUID,
    HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID, HID_TOUCH_UUID, MEDIA_DESCRIPTOR,
    TELEPHONY_DESCRIPTOR, knob_descriptor, multitouch_descriptor_sized,
    single_touch_descriptor_sized,
};

fn build_audio_tables() -> (Vec<Plist>, Vec<Plist>) {
    let pcm_stereo = FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO; // 0x8800
    let pcm_compat_in = FMT_PCM_8000_MONO | FMT_PCM_16000_MONO | FMT_PCM_24000_MONO; // 0x54
    let pcm_compat_out = pcm_stereo | pcm_compat_in; // 0x8854
    let pcm_16_24 = FMT_PCM_16000_MONO | FMT_PCM_24000_MONO; // 0x50
    let pcm_tel = pcm_16_24 | FMT_PCM_32000_MONO; // 0x150
    let opus_16_24 = FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO;
    let opus_48 = FMT_OPUS_48000_MONO;
    let aac_lc = FMT_AAC_LC_48000_STEREO | FMT_AAC_LC_44100_STEREO;

    // Exact 9-entry per-(type, audioType) audioFormats table:
    // - At most ONE compressed codec family per entry (prevents "Multiple compression formats")
    // - Omit "audioInputFormats" completely on output-only entries (never emit 0!)
    let audio_formats = vec![
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("compatibility".into())),
            ("audioInputFormats", Plist::UInt(pcm_compat_in)),
            ("audioOutputFormats", Plist::UInt(pcm_compat_out)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(101)),
            ("audioType", Plist::String("compatibility".into())),
            ("audioOutputFormats", Plist::UInt(pcm_stereo)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("alert".into())),
            ("audioOutputFormats", Plist::UInt(pcm_stereo | opus_48)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("default".into())),
            ("audioInputFormats", Plist::UInt(pcm_16_24 | opus_16_24)),
            ("audioOutputFormats", Plist::UInt(pcm_16_24 | opus_16_24)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("media".into())),
            ("audioOutputFormats", Plist::UInt(pcm_stereo)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("telephony".into())),
            ("audioInputFormats", Plist::UInt(pcm_tel | opus_16_24)),
            ("audioOutputFormats", Plist::UInt(pcm_tel | opus_16_24)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioType", Plist::String("speechRecognition".into())),
            ("audioInputFormats", Plist::UInt(pcm_16_24 | opus_16_24)),
            ("audioOutputFormats", Plist::UInt(pcm_16_24 | opus_16_24)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(101)),
            ("audioType", Plist::String("default".into())),
            ("audioOutputFormats", Plist::UInt(pcm_stereo | opus_48)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(102)),
            ("audioType", Plist::String("media".into())),
            ("audioOutputFormats", Plist::UInt(aac_lc)),
        ]),
    ];

    // Exact 9-entry audioLatencies table (omit "inputLatencyMicros" on output-only entries!)
    let audio_latencies = vec![
        latency_entry(100, None, Some(0), 0),
        latency_entry(100, Some("default"), Some(0), 0),
        latency_entry(100, Some("media"), None, 0),
        latency_entry(100, Some("telephony"), Some(0), 0),
        latency_entry(100, Some("speechRecognition"), Some(0), 0),
        latency_entry(100, Some("alert"), None, 0),
        latency_entry(101, None, None, 0),
        latency_entry(101, Some("default"), None, 0),
        latency_entry(102, Some("media"), None, 0),
    ];

    (audio_formats, audio_latencies)
}

fn hid_entry(uuid: &str, name: &str, product_id: u64, descriptor: Vec<u8>) -> Plist {
    Plist::dict(vec![
        ("uuid", Plist::String(uuid.into())),
        ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
        ("name", Plist::String(name.into())),
        ("hidCountryCode", Plist::UInt(0)),
        ("hidVendorID", Plist::UInt(0x1209)),
        ("hidProductID", Plist::UInt(product_id)),
        ("hidDescriptor", Plist::Data(descriptor)),
    ])
}

fn build_hid_devices(cfg: &AccessoryInfoConfig, disp_w: u16, disp_h: u16) -> Vec<Plist> {
    let touch_desc = if cfg.hid_multitouch {
        multitouch_descriptor_sized(disp_w, disp_h)
    } else {
        single_touch_descriptor_sized(disp_w, disp_h)
    };
    let knob_desc = knob_descriptor();
    vec![
        hid_entry(HID_TOUCH_UUID, "Touchscreen", 0x1001, touch_desc),
        hid_entry(HID_KNOB_UUID, "Knob", 0x1002, knob_desc.to_vec()),
        hid_entry(HID_MEDIA_UUID, "Media", 0x1003, MEDIA_DESCRIPTOR.to_vec()),
        hid_entry(
            HID_TELEPHONY_UUID,
            "Telephony",
            0x1004,
            TELEPHONY_DESCRIPTOR.to_vec(),
        ),
        hid_entry(
            HID_AC_HOME_UUID,
            "ACHome",
            0x1005,
            AC_HOME_DESCRIPTOR.to_vec(),
        ),
    ]
}

fn build_initial_modes(main_audio_policy: InitialMainAudioPolicy) -> Plist {
    let audio_resource = match main_audio_policy {
        InitialMainAudioPolicy::AccessoryBorrowNever => Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),            // MainAudio
            ("transferType", Plist::UInt(3)),          // Borrow
            ("transferPriority", Plist::UInt(500)),    // UserInitiated
            ("unborrowConstraint", Plist::UInt(1000)), // Never
        ]),
        InitialMainAudioPolicy::ControllerAnytime => Plist::dict(vec![
            ("resourceID", Plist::UInt(2)),         // MainAudio
            ("transferType", Plist::UInt(1)),       // Take
            ("transferPriority", Plist::UInt(100)), // NiceToHave
            ("takeConstraint", Plist::UInt(100)),   // Anytime
            ("borrowConstraint", Plist::UInt(100)), // Anytime
        ]),
    };
    Plist::dict(vec![
        (
            "appStates",
            Plist::Array(vec![
                Plist::dict(vec![
                    ("appStateID", Plist::UInt(2)), // PhoneCall
                    ("state", Plist::Bool(false)),
                ]),
                Plist::dict(vec![
                    ("appStateID", Plist::UInt(3)), // TurnByTurn
                    ("state", Plist::Bool(false)),
                ]),
                Plist::dict(vec![
                    ("appStateID", Plist::UInt(1)), // Speech
                    ("speechMode", Plist::Int(-1)),
                ]),
            ]),
        ),
        (
            "resources",
            Plist::Array(vec![
                Plist::dict(vec![
                    ("resourceID", Plist::UInt(1)),         // MainScreen
                    ("transferType", Plist::UInt(1)),       // Take
                    ("transferPriority", Plist::UInt(100)), // NiceToHave
                    ("takeConstraint", Plist::UInt(100)),   // Anytime
                    ("borrowConstraint", Plist::UInt(100)), // Anytime
                ]),
                audio_resource,
            ]),
        ),
        ("reasonStr", Plist::String("initial".into())),
        (
            "initialPermanentEntity",
            Plist::Array(vec![
                Plist::dict(vec![
                    ("resourceID", Plist::UInt(2)),
                    ("permanentEntity", Plist::UInt(1)), // Controller
                ]),
                Plist::dict(vec![
                    ("resourceID", Plist::UInt(1)),
                    ("permanentEntity", Plist::UInt(1)), // Controller
                ]),
            ]),
        ),
    ])
}

fn build_display_entry(cfg: &AccessoryInfoConfig, disp_w: u16, disp_h: u16) -> Plist {
    let (phys_w, phys_h) = match (
        cfg.display_width_mm.filter(|&v| v > 0),
        cfg.display_height_mm.filter(|&v| v > 0),
    ) {
        (Some(w), Some(h)) => (u64::from(w).clamp(50, 600), u64::from(h).clamp(50, 600)),
        (Some(w), None) => {
            let pw = u64::from(w).clamp(50, 600);
            let ph = ((pw * u64::from(disp_h)) / u64::from(disp_w.max(1))).clamp(50, 600);
            (pw, ph)
        }
        (None, Some(h)) => {
            let ph = u64::from(h).clamp(50, 600);
            let pw = ((ph * u64::from(disp_w)) / u64::from(disp_h.max(1))).clamp(50, 600);
            (pw, ph)
        }
        (None, None) => {
            // Default ~130 DPI physical dimensions scaled proportionally from pixel resolution
            // when physical panel dimensions are not explicitly configured.
            let pw = ((u64::from(disp_w) * 254 + 650) / 1300).clamp(50, 600);
            let ph = ((u64::from(disp_h) * 254 + 650) / 1300).clamp(50, 600);
            (pw, ph)
        }
    };
    let disp_features = if cfg.display_features == 0 {
        DISPLAY_FEATURES_DEFAULT
    } else {
        cfg.display_features
    };
    Plist::dict(vec![
        ("uuid", Plist::String(DISPLAY_MAIN_UUID.into())),
        ("widthPixels", Plist::UInt(u64::from(disp_w))),
        ("heightPixels", Plist::UInt(u64::from(disp_h))),
        ("widthPhysical", Plist::UInt(phys_w)),
        ("heightPhysical", Plist::UInt(phys_h)),
        ("maxFPS", Plist::UInt(u64::from(cfg.max_fps))),
        ("features", Plist::UInt(u64::from(disp_features))),
        (
            "primaryInputDevice",
            Plist::UInt(u64::from(cfg.primary_input_device)),
        ),
    ])
}

pub fn build_info_plist(cfg: &AccessoryInfoConfig) -> Plist {
    let (audio_formats, audio_latencies) = build_audio_tables();
    let disp_w = if cfg.display_width > 0 {
        cfg.display_width
    } else {
        DISPLAY_WIDTH
    };
    let disp_h = if cfg.display_height > 0 {
        cfg.display_height
    } else {
        DISPLAY_HEIGHT
    };
    let hid_devices = build_hid_devices(cfg, disp_w, disp_h);
    let oem_icons_arr: Vec<Plist> = cfg
        .oem_icons
        .iter()
        .map(|ic| {
            Plist::dict(vec![
                ("widthPixels", Plist::UInt(u64::from(ic.width_px))),
                ("heightPixels", Plist::UInt(u64::from(ic.height_px))),
                ("prerendered", Plist::Bool(ic.prerendered)),
                ("imageData", Plist::Data(ic.png_bytes.clone())),
            ])
        })
        .collect();

    let mut top = vec![
        ("deviceID", Plist::String(cfg.device_id_mac.clone())),
        ("macAddress", Plist::String(cfg.device_id_mac.clone())),
        ("features", Plist::UInt(cfg.features)),
        ("statusFlags", Plist::UInt(u64::from(cfg.status_flags))),
        ("manufacturer", Plist::String("cprxd".into())),
        ("firmwareRevision", Plist::String("1.0".into())),
        ("hardwareRevision", Plist::String("1.0".into())),
        ("model", Plist::String(cfg.model.clone())),
        ("name", Plist::String(cfg.name.clone())),
        ("sourceVersion", Plist::String(cfg.source_version.clone())),
        (
            "protocolVersion",
            Plist::String(cfg.protocol_version.clone()),
        ),
        ("pi", Plist::String(cfg.pi_uuid.clone())),
        ("pk", Plist::Data(cfg.pk_bytes.to_vec())),
        (
            "bluetoothIDs",
            Plist::Array(vec![Plist::String(cfg.bt_mac.clone())]),
        ),
        ("nightMode", Plist::Bool(cfg.night_mode)),
        ("limitedUI", Plist::Bool(false)),
        (
            "limitedUIElements",
            Plist::Array(vec![
                Plist::String("softKeyboard".into()),
                Plist::String("softPhoneKeypad".into()),
                Plist::String("nonMusicLists".into()),
                Plist::String("musicLists".into()),
                Plist::String("japanMaps".into()),
            ]),
        ),
        ("rightHandDrive", Plist::Bool(cfg.right_hand_drive)),
        // `keepAliveLowPower = false` + `keepAlivePort` in Initial SETUP activates iOS
        // `carplay-kplv` (`keepAliveType = 4 LowPowerOnIdle`).
        ("keepAliveLowPower", Plist::Bool(false)),
        ("keepAliveSendStatsAsBody", Plist::Bool(true)),
        (
            "extendedFeatures",
            Plist::Array(vec![
                Plist::String("vocoderInfo".into()),
                Plist::String("enhancedRequestCarUI".into()),
            ]),
        ),
        ("oemIconLabel", Plist::String(cfg.oem_icon_label.clone())),
        ("oemIconVisible", Plist::Bool(true)),
        (
            "displays",
            Plist::Array(vec![build_display_entry(cfg, disp_w, disp_h)]),
        ),
        ("audioFormats", Plist::Array(audio_formats)),
        ("audioLatencies", Plist::Array(audio_latencies)),
        ("hidDevices", Plist::Array(hid_devices)),
        ("modes", build_initial_modes(cfg.initial_main_audio)),
    ];

    if !oem_icons_arr.is_empty() {
        top.push(("oemIcons", Plist::Array(oem_icons_arr)));
    }

    Plist::dict(top)
}

/// Formats the 64-bit AirPlay features mask as `0x<LOW>,0x<HIGH>` for `_airplay._tcp` TXT records.
pub(crate) fn format_airplay_features(features: u64) -> String {
    let low = (features & 0xFFFF_FFFF) as u32;
    let high = (features >> 32) as u32;
    format!("0x{low:X},0x{high:X}")
}

/// Shared fields for the canonical 8-key Wireless CarPlay `_airplay._tcp` DNS-SD TXT record
/// (omitting AppleTV `vv`/`pw` keys).
pub(crate) struct AirPlayTxtFields<'a> {
    pub(crate) device_id_mac: &'a str,
    pub(crate) features: u64,
    pub(crate) status_flags: u32,
    pub(crate) model: &'a str,
    pub(crate) pi_uuid: &'a str,
    pub(crate) pk_hex: &'a str,
    pub(crate) protocol_version: &'a str,
    pub(crate) source_version: &'a str,
}

impl AirPlayTxtFields<'_> {
    pub(crate) fn entries(&self) -> [String; 8] {
        [
            format!("deviceid={}", self.device_id_mac),
            format!("features={}", format_airplay_features(self.features)),
            format!("flags=0x{:02x}", self.status_flags),
            format!("model={}", self.model),
            format!("pi={}", self.pi_uuid),
            format!("pk={}", self.pk_hex),
            format!("protovers={}", self.protocol_version),
            format!("srcvers={}", self.source_version),
        ]
    }

    pub(crate) fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        for e in self.entries() {
            let b = e.as_bytes();
            let len = b.len().min(255);
            out.push(len as u8);
            out.extend_from_slice(&b[..len]);
        }
        out
    }
}

/// Encodes the DNS-SD `_airplay._tcp` TXT record wire bytes (`[len][key=val]...`) returned for
/// iOS 17–26 `GET|POST /info` requests containing `qualifier: ["txtAirPlay"]`.
pub fn encode_airplay_txt_record(cfg: &AccessoryInfoConfig) -> Vec<u8> {
    let mut pk_hex = String::with_capacity(64);
    for b in cfg.pk_bytes {
        use std::fmt::Write as _;
        let _ = write!(pk_hex, "{b:02x}");
    }
    AirPlayTxtFields {
        device_id_mac: &cfg.device_id_mac,
        features: cfg.features,
        status_flags: cfg.status_flags,
        model: &cfg.model,
        pi_uuid: &cfg.pi_uuid,
        pk_hex: &pk_hex,
        protocol_version: &cfg.protocol_version,
        source_version: &cfg.source_version,
    }
    .encode_wire()
}

fn latency_entry(
    stream_type: u8,
    audio_type: Option<&str>,
    in_us: Option<u64>,
    out_us: u64,
) -> Plist {
    let mut entries = vec![("type", Plist::UInt(u64::from(stream_type)))];
    if let Some(at) = audio_type {
        entries.push(("audioType", Plist::String(at.into())));
    }
    if let Some(in_v) = in_us {
        entries.push(("inputLatencyMicros", Plist::UInt(in_v)));
    }
    entries.push(("outputLatencyMicros", Plist::UInt(out_us)));
    Plist::dict(entries)
}
