// SPDX-License-Identifier: GPL-3.0-or-later
//! `GET /info` binary plist capability builder (`docs/WIRE_SPEC.md` §8.2).

use crate::bplist::Plist;
use cprx_hid::descriptors::{
    AC_HOME_DESCRIPTOR, DISPLAY_HEIGHT, DISPLAY_MAIN_UUID, DISPLAY_WIDTH, HID_AC_HOME_UUID,
    HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID, HID_TOUCH_UUID, KnobProfile,
    MEDIA_DESCRIPTOR, TELEPHONY_DESCRIPTOR, knob_descriptor, multitouch_descriptor_sized,
    single_touch_descriptor_sized,
};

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
    pub right_hand_drive: bool,
    pub display_width: u16,
    pub display_height: u16,
    pub display_features: u32,
    pub max_fps: u8,
    pub primary_input_device: u8,
    pub hid_multitouch: bool,
    pub knob_profile: KnobProfile,
    pub oem_icon_label: String,
    pub oem_icons: Vec<OemIconInfo>,
    pub advertise_aac_lc: bool,
    pub advertise_opus: bool,
}

pub fn build_info_plist(cfg: &AccessoryInfoConfig) -> Plist {
    let pcm_stereo = FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO; // 0x8800
    let pcm_compat_in = FMT_PCM_8000_MONO | FMT_PCM_16000_MONO | FMT_PCM_24000_MONO; // 0x54
    let pcm_compat_out = pcm_stereo | pcm_compat_in; // 0x8854
    let pcm_16_24 = FMT_PCM_16000_MONO | FMT_PCM_24000_MONO; // 0x50
    let pcm_tel = pcm_16_24 | FMT_PCM_32000_MONO; // 0x150

    let opus_16_24 = if cfg.advertise_opus {
        FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO
    } else {
        0
    };
    let opus_48 = if cfg.advertise_opus {
        FMT_OPUS_48000_MONO
    } else {
        0
    };
    let aac_lc = if cfg.advertise_aac_lc {
        FMT_AAC_LC_48000_STEREO | FMT_AAC_LC_44100_STEREO
    } else {
        0
    };

    // Exact 9-entry per-(type, audioType) audioFormats table:
    // - At most ONE compressed codec family per entry (prevents iOS "Multiple compression formats")
    // - Omit "audioInputFormats" completely on output-only entries (never emit 0!)
    let mut audio_formats = vec![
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
    ];

    // Exact 9-entry audioLatencies table (omit "inputLatencyMicros" on output-only entries!)
    let mut audio_latencies = vec![
        latency_entry(100, None, Some(0), 0),
        latency_entry(100, Some("default"), Some(0), 0),
        latency_entry(100, Some("media"), None, 0),
        latency_entry(100, Some("telephony"), Some(0), 0),
        latency_entry(100, Some("speechRecognition"), Some(0), 0),
        latency_entry(100, Some("alert"), None, 0),
        latency_entry(101, None, None, 0),
        latency_entry(101, Some("default"), None, 0),
    ];

    if cfg.advertise_aac_lc {
        audio_formats.push(Plist::dict(vec![
            ("type", Plist::UInt(102)),
            ("audioType", Plist::String("media".into())),
            ("audioOutputFormats", Plist::UInt(aac_lc)),
        ]));
        audio_latencies.push(latency_entry(102, Some("media"), None, 0));
    }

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
    let (phys_w, phys_h) = if (disp_w, disp_h) == (DISPLAY_WIDTH, DISPLAY_HEIGHT) {
        (156u64, 93u64)
    } else {
        let ph = 93u64;
        let pw = ((u64::from(disp_w) * ph) / u64::from(disp_h.max(1))).clamp(50, 400);
        (pw, ph)
    };

    let touch_desc = if cfg.hid_multitouch {
        multitouch_descriptor_sized(disp_w, disp_h)
    } else {
        single_touch_descriptor_sized(disp_w, disp_h)
    };
    let knob_desc = knob_descriptor(cfg.knob_profile);

    let hid_devices = vec![
        Plist::dict(vec![
            ("uuid", Plist::String(HID_TOUCH_UUID.into())),
            ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
            ("name", Plist::String("Touchscreen".into())),
            ("hidCountryCode", Plist::UInt(0)),
            ("hidVendorID", Plist::UInt(0x1209)),
            ("hidProductID", Plist::UInt(0x1001)),
            ("hidDescriptor", Plist::Data(touch_desc)),
        ]),
        Plist::dict(vec![
            ("uuid", Plist::String(HID_KNOB_UUID.into())),
            ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
            ("name", Plist::String("Knob".into())),
            ("hidCountryCode", Plist::UInt(0)),
            ("hidVendorID", Plist::UInt(0x1209)),
            ("hidProductID", Plist::UInt(0x1002)),
            ("hidDescriptor", Plist::Data(knob_desc.to_vec())),
        ]),
        Plist::dict(vec![
            ("uuid", Plist::String(HID_MEDIA_UUID.into())),
            ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
            ("name", Plist::String("Media".into())),
            ("hidCountryCode", Plist::UInt(0)),
            ("hidVendorID", Plist::UInt(0x1209)),
            ("hidProductID", Plist::UInt(0x1003)),
            ("hidDescriptor", Plist::Data(MEDIA_DESCRIPTOR.to_vec())),
        ]),
        Plist::dict(vec![
            ("uuid", Plist::String(HID_TELEPHONY_UUID.into())),
            ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
            ("name", Plist::String("Telephony".into())),
            ("hidCountryCode", Plist::UInt(0)),
            ("hidVendorID", Plist::UInt(0x1209)),
            ("hidProductID", Plist::UInt(0x1004)),
            ("hidDescriptor", Plist::Data(TELEPHONY_DESCRIPTOR.to_vec())),
        ]),
        Plist::dict(vec![
            ("uuid", Plist::String(HID_AC_HOME_UUID.into())),
            ("displayUUID", Plist::String(DISPLAY_MAIN_UUID.into())),
            ("name", Plist::String("ACHome".into())),
            ("hidCountryCode", Plist::UInt(0)),
            ("hidVendorID", Plist::UInt(0x1209)),
            ("hidProductID", Plist::UInt(0x1005)),
            ("hidDescriptor", Plist::Data(AC_HOME_DESCRIPTOR.to_vec())),
        ]),
    ];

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

    let modes = Plist::dict(vec![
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
                Plist::dict(vec![
                    ("resourceID", Plist::UInt(2)),         // MainAudio
                    ("transferType", Plist::UInt(1)),       // Take
                    ("transferPriority", Plist::UInt(100)), // NiceToHave
                    ("takeConstraint", Plist::UInt(100)),   // Anytime
                    ("borrowConstraint", Plist::UInt(100)), // Anytime
                ]),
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
    ]);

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
            Plist::Array(vec![Plist::dict(vec![
                ("uuid", Plist::String(DISPLAY_MAIN_UUID.into())),
                ("widthPixels", Plist::UInt(u64::from(disp_w))),
                ("heightPixels", Plist::UInt(u64::from(disp_h))),
                ("widthPhysical", Plist::UInt(phys_w)),
                ("heightPhysical", Plist::UInt(phys_h)),
                ("maxFPS", Plist::UInt(u64::from(cfg.max_fps))),
                (
                    "features",
                    Plist::UInt(u64::from(if cfg.display_features == 0 {
                        DISPLAY_FEATURES_DEFAULT
                    } else {
                        cfg.display_features
                    })),
                ), // Default 0x0A (10): KNOBS | HIGHFI_TOUCH
                (
                    "primaryInputDevice",
                    Plist::UInt(u64::from(cfg.primary_input_device)),
                ),
            ])]),
        ),
        ("audioFormats", Plist::Array(audio_formats)),
        ("audioLatencies", Plist::Array(audio_latencies)),
        ("hidDevices", Plist::Array(hid_devices)),
        ("modes", modes),
    ];

    if !oem_icons_arr.is_empty() {
        top.push(("oemIcons", Plist::Array(oem_icons_arr)));
    }

    Plist::dict(top)
}

/// Encodes the DNS-SD `_airplay._tcp` TXT record wire bytes (`[len][key=val]...`) returned for
/// iOS 17–26 `GET|POST /info` requests containing `qualifier: ["txtAirPlay"]`.
pub fn encode_airplay_txt_record(cfg: &AccessoryInfoConfig) -> Vec<u8> {
    let low = (cfg.features & 0xFFFF_FFFF) as u32;
    let high = (cfg.features >> 32) as u32;
    let mut pk_hex = String::with_capacity(64);
    for b in cfg.pk_bytes {
        use std::fmt::Write as _;
        let _ = write!(pk_hex, "{b:02x}");
    }
    let entries = [
        format!("deviceid={}", cfg.device_id_mac),
        format!("features=0x{low:X},0x{high:X}"),
        format!("flags=0x{:02x}", cfg.status_flags),
        format!("model={}", cfg.model),
        format!("pi={}", cfg.pi_uuid),
        format!("pk={pk_hex}"),
        format!("protovers={}", cfg.protocol_version),
        format!("srcvers={}", cfg.source_version),
    ];
    let mut out = Vec::with_capacity(256);
    for e in &entries {
        let b = e.as_bytes();
        let len = b.len().min(255);
        out.push(len as u8);
        out.extend_from_slice(&b[..len]);
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bplist;

    #[test]
    fn info_bplist_encodes_all_required_carplay_keys_and_decodes_cleanly() {
        let cfg = AccessoryInfoConfig {
            device_id_mac: "02:11:22:33:44:56".into(),
            bt_mac: "02:11:22:33:44:55".into(),
            features: 0x0000_C061_6817_8280,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: "CarPlay".into(),
            source_version: "366.0".into(),
            protocol_version: "1.1".into(),
            pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
            pk_bytes: [0xAB; 32],
            night_mode: true,
            right_hand_drive: false,
            display_width: 800,
            display_height: 480,
            display_features: DISPLAY_FEATURES_DEFAULT,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            knob_profile: KnobProfile::Full,
            oem_icon_label: "Car".into(),
            oem_icons: Vec::new(),
            advertise_aac_lc: true,
            advertise_opus: true,
        };
        let pl = build_info_plist(&cfg);
        let raw = bplist::encode(&pl).expect("encode /info bplist00");
        let dec = bplist::decode(&raw).expect("decode /info bplist00");
        assert_eq!(
            dec.get("hidDevices")
                .and_then(Plist::as_array)
                .unwrap()
                .len(),
            5
        );
        let fmts = dec.get("audioFormats").and_then(Plist::as_array).unwrap();
        assert_eq!(fmts.len(), 9);
        for f in fmts {
            let out_mask = f
                .get("audioOutputFormats")
                .and_then(Plist::as_u64)
                .unwrap_or(0);
            let has_aac = (out_mask & (FMT_AAC_LC_44100_STEREO | FMT_AAC_LC_48000_STEREO)) != 0;
            let has_opus =
                (out_mask & (FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO | FMT_OPUS_48000_MONO)) != 0;
            assert!(
                !(has_aac && has_opus),
                "never mix AAC-LC and Opus in one audioFormat entry"
            );
            if let Some(in_mask) = f.get("audioInputFormats").and_then(Plist::as_u64) {
                assert!(
                    in_mask != 0,
                    "omit audioInputFormats on output-only entries"
                );
            }
        }
        let sr = fmts
            .iter()
            .find(|f| {
                f.get("type").and_then(Plist::as_u64) == Some(100)
                    && f.get("audioType").and_then(Plist::as_str) == Some("speechRecognition")
            })
            .expect("speechRecognition entry must be present");
        let expected_sr =
            FMT_PCM_16000_MONO | FMT_PCM_24000_MONO | FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO;
        assert_eq!(
            sr.get("audioInputFormats").and_then(Plist::as_u64),
            Some(expected_sr)
        );
        assert_eq!(
            sr.get("audioOutputFormats").and_then(Plist::as_u64),
            Some(expected_sr)
        );
        let alt_101 = fmts
            .iter()
            .find(|f| {
                f.get("type").and_then(Plist::as_u64) == Some(101)
                    && f.get("audioType").and_then(Plist::as_str) == Some("default")
            })
            .expect("AltAudio 101 default entry must be present");
        let expected_alt = FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO | FMT_OPUS_48000_MONO;
        assert_eq!(
            alt_101.get("audioOutputFormats").and_then(Plist::as_u64),
            Some(expected_alt),
            "AltAudio 101 must advertise full-band 48 kHz Opus alongside 44.1/48 kHz PCM (matching 100/alert)"
        );
        assert_eq!(
            alt_101
                .get("audioOutputFormats")
                .and_then(Plist::as_u64)
                .unwrap()
                & (FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO),
            0,
            "AltAudio 101 must omit narrowband 16/24 kHz Opus so peers negotiate full-band 48 kHz"
        );
        let default_100 = fmts
            .iter()
            .find(|f| {
                f.get("type").and_then(Plist::as_u64) == Some(100)
                    && f.get("audioType").and_then(Plist::as_str) == Some("default")
            })
            .expect("MainAudio 100 default entry must be present");
        assert_eq!(
            default_100.get("audioInputFormats").and_then(Plist::as_u64),
            Some(expected_sr)
        );
        assert_eq!(
            default_100
                .get("audioOutputFormats")
                .and_then(Plist::as_u64),
            Some(expected_sr)
        );
        assert_eq!(
            dec.get("audioLatencies")
                .and_then(Plist::as_array)
                .unwrap()
                .len(),
            9
        );
        assert_eq!(dec.get("nightMode").and_then(Plist::as_bool), Some(true));
        let disp = &dec.get("displays").and_then(Plist::as_array).unwrap()[0];
        assert_eq!(disp.get("widthPixels").and_then(Plist::as_u64), Some(800));
        assert_eq!(disp.get("heightPixels").and_then(Plist::as_u64), Some(480));
        assert_eq!(
            disp.get("primaryInputDevice").and_then(Plist::as_u64),
            Some(3)
        );
        assert_eq!(
            disp.get("features").and_then(Plist::as_u64),
            Some(u64::from(DISPLAY_FEATURES_DEFAULT))
        );
        assert_eq!(disp.get("features").and_then(Plist::as_u64), Some(10));
    }

    #[test]
    fn info_bplist_respects_display_features_override_and_falls_back_from_zero() {
        let mut cfg = AccessoryInfoConfig {
            device_id_mac: "02:11:22:33:44:56".into(),
            bt_mac: "02:11:22:33:44:55".into(),
            features: 0x0000_0061_4444_0380,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: "CarPlay".into(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
            pk_bytes: [0xAB; 32],
            night_mode: false,
            right_hand_drive: false,
            display_width: 800,
            display_height: 480,
            display_features: DISPLAY_FEATURE_HIGHFI_TOUCH,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            knob_profile: KnobProfile::Full,
            oem_icon_label: "Car".into(),
            oem_icons: Vec::new(),
            advertise_aac_lc: false,
            advertise_opus: true,
        };
        let pl = build_info_plist(&cfg);
        let disp = &pl.get("displays").and_then(Plist::as_array).unwrap()[0];
        assert_eq!(disp.get("features").and_then(Plist::as_u64), Some(8));

        cfg.display_features = 0;
        let pl_default = build_info_plist(&cfg);
        let disp_default = &pl_default
            .get("displays")
            .and_then(Plist::as_array)
            .unwrap()[0];
        assert_eq!(
            disp_default.get("features").and_then(Plist::as_u64),
            Some(10)
        );
    }

    #[test]
    fn info_bplist_omits_stream_102_when_aac_lc_disabled_and_keeps_pcm_100_media() {
        let cfg = AccessoryInfoConfig {
            device_id_mac: "02:11:22:33:44:56".into(),
            bt_mac: "02:11:22:33:44:55".into(),
            features: 0x0000_0061_4444_0380,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: "CarPlay".into(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
            pk_bytes: [0xAB; 32],
            night_mode: false,
            right_hand_drive: false,
            display_width: 800,
            display_height: 480,
            display_features: DISPLAY_FEATURES_DEFAULT,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            knob_profile: KnobProfile::Full,
            oem_icon_label: "Car".into(),
            oem_icons: Vec::new(),
            advertise_aac_lc: false,
            advertise_opus: true,
        };
        let dec = build_info_plist(&cfg);
        let fmts = dec.get("audioFormats").and_then(Plist::as_array).unwrap();
        let lats = dec.get("audioLatencies").and_then(Plist::as_array).unwrap();
        assert_eq!(fmts.len(), 8);
        assert_eq!(lats.len(), 8);
        assert!(
            fmts.iter()
                .all(|f| f.get("type").and_then(Plist::as_u64) != Some(102)),
            "stream_type=102 must not appear in audioFormats when advertise_aac_lc=false"
        );
        assert!(
            lats.iter()
                .all(|f| f.get("type").and_then(Plist::as_u64) != Some(102)),
            "stream_type=102 must not appear in audioLatencies when advertise_aac_lc=false"
        );
        let media_100 = fmts
            .iter()
            .find(|f| {
                f.get("type").and_then(Plist::as_u64) == Some(100)
                    && f.get("audioType").and_then(Plist::as_str) == Some("media")
            })
            .expect("must preserve stream_type=100 media L16 PCM fallback");
        assert_eq!(
            media_100.get("audioOutputFormats").and_then(Plist::as_u64),
            Some(FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO)
        );
    }
}
