// SPDX-License-Identifier: GPL-3.0-or-later
//! `GET /info` binary plist capability builder (`docs/WIRE_SPEC.md` §8.2).

use crate::bplist::Plist;
use cprx_hid::descriptors::{
    AC_HOME_DESCRIPTOR, DISPLAY_HEIGHT, DISPLAY_MAIN_UUID, DISPLAY_WIDTH, HID_AC_HOME_UUID,
    HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID, HID_TOUCH_UUID, KnobProfile,
    MEDIA_DESCRIPTOR, TELEPHONY_DESCRIPTOR, knob_descriptor, multitouch_descriptor,
    single_touch_descriptor,
};

// AudioFormat bit indices (docs/WIRE_SPEC.md §8.2)
pub const FMT_PCM_16000_MONO: u64 = 1 << 4;
pub const FMT_PCM_24000_MONO: u64 = 1 << 6;
pub const FMT_PCM_44100_STEREO: u64 = 1 << 11;
pub const FMT_PCM_48000_STEREO: u64 = 1 << 15;
pub const FMT_AAC_LC_44100_STEREO: u64 = 1 << 22;
pub const FMT_AAC_LC_48000_STEREO: u64 = 1 << 23;
pub const FMT_OPUS_16000_MONO: u64 = 1 << 28;
pub const FMT_OPUS_24000_MONO: u64 = 1 << 29;
pub const FMT_OPUS_48000_MONO: u64 = 1 << 30;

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
    let pcm_out =
        FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO | FMT_PCM_24000_MONO | FMT_PCM_16000_MONO;
    let pcm_in = FMT_PCM_24000_MONO | FMT_PCM_16000_MONO;
    let aac_lc = if cfg.advertise_aac_lc {
        FMT_AAC_LC_48000_STEREO | FMT_AAC_LC_44100_STEREO
    } else {
        0
    };
    let opus_out = if cfg.advertise_opus {
        FMT_OPUS_48000_MONO | FMT_OPUS_24000_MONO | FMT_OPUS_16000_MONO
    } else {
        0
    };
    let opus_in = if cfg.advertise_opus {
        FMT_OPUS_24000_MONO | FMT_OPUS_16000_MONO
    } else {
        0
    };

    let mut audio_formats = vec![
        Plist::dict(vec![
            ("type", Plist::UInt(100)),
            ("audioOutputFormats", Plist::UInt(pcm_out | aac_lc | opus_out)),
            ("audioInputFormats", Plist::UInt(pcm_in | opus_in)),
        ]),
        Plist::dict(vec![
            ("type", Plist::UInt(101)),
            ("audioOutputFormats", Plist::UInt(pcm_out | opus_out)),
            ("audioInputFormats", Plist::UInt(0)),
        ]),
    ];

    let mut audio_latencies = vec![
        latency_entry(100, "default", 0, 50_000),
        latency_entry(100, "media", 0, 50_000),
        latency_entry(100, "alert", 0, 50_000),
        latency_entry(100, "telephony", 25_000, 50_000),
        latency_entry(100, "speechRecognition", 25_000, 50_000),
        latency_entry(101, "default", 0, 50_000),
    ];

    if cfg.advertise_aac_lc {
        audio_formats.push(Plist::dict(vec![
            ("type", Plist::UInt(102)),
            (
                "audioOutputFormats",
                Plist::UInt(FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO | aac_lc),
            ),
            ("audioInputFormats", Plist::UInt(0)),
        ]));
        audio_latencies.push(latency_entry(102, "media", 0, 50_000));
    }

    let touch_desc = if cfg.hid_multitouch {
        multitouch_descriptor()
    } else {
        single_touch_descriptor()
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
                    ("resourceID", Plist::UInt(1)), // MainScreen
                    ("transferType", Plist::UInt(1)), // Take
                    ("transferPriority", Plist::UInt(100)), // NiceToHave
                    ("takeConstraint", Plist::UInt(100)), // Anytime
                    ("borrowConstraint", Plist::UInt(100)), // Anytime
                ]),
                Plist::dict(vec![
                    ("resourceID", Plist::UInt(2)), // MainAudio
                    ("transferType", Plist::UInt(1)), // Take
                    ("transferPriority", Plist::UInt(100)), // NiceToHave
                    ("takeConstraint", Plist::UInt(100)), // Anytime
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
        ("model", Plist::String(cfg.model.clone())),
        ("name", Plist::String(cfg.name.clone())),
        ("sourceVersion", Plist::String(cfg.source_version.clone())),
        ("protocolVersion", Plist::String(cfg.protocol_version.clone())),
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
        ("keepAliveLowPower", Plist::Bool(true)),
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
                ("widthPixels", Plist::UInt(u64::from(DISPLAY_WIDTH))),
                ("heightPixels", Plist::UInt(u64::from(DISPLAY_HEIGHT))),
                ("widthPhysical", Plist::UInt(156)),
                ("heightPhysical", Plist::UInt(93)),
                ("maxFPS", Plist::UInt(u64::from(cfg.max_fps))),
                ("features", Plist::UInt(14)), // KNOBS | LOWFI_TOUCH | HIGHFI_TOUCH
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

fn latency_entry(stream_type: u8, audio_type: &str, in_us: u64, out_us: u64) -> Plist {
    Plist::dict(vec![
        ("type", Plist::UInt(u64::from(stream_type))),
        ("audioType", Plist::String(audio_type.into())),
        ("inputLatencyMicros", Plist::UInt(in_us)),
        ("outputLatencyMicros", Plist::UInt(out_us)),
    ])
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
            model: "Greenlight,1".into(),
            name: "Greenlight".into(),
            source_version: "366.0".into(),
            protocol_version: "1.1".into(),
            pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
            pk_bytes: [0xAB; 32],
            night_mode: true,
            right_hand_drive: false,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            knob_profile: KnobProfile::MazdaFull,
            oem_icon_label: "Mazda".into(),
            oem_icons: Vec::new(),
            advertise_aac_lc: true,
            advertise_opus: true,
        };
        let pl = build_info_plist(&cfg);
        let raw = bplist::encode(&pl).expect("encode /info bplist00");
        let dec = bplist::decode(&raw).expect("decode /info bplist00");
        assert_eq!(dec.get("hidDevices").and_then(Plist::as_array).unwrap().len(), 5);
        assert_eq!(dec.get("audioFormats").and_then(Plist::as_array).unwrap().len(), 3);
        assert_eq!(dec.get("audioLatencies").and_then(Plist::as_array).unwrap().len(), 7);
        assert_eq!(dec.get("nightMode").and_then(Plist::as_bool), Some(true));
        let disp = &dec.get("displays").and_then(Plist::as_array).unwrap()[0];
        assert_eq!(disp.get("widthPixels").and_then(Plist::as_u64), Some(800));
        assert_eq!(disp.get("heightPixels").and_then(Plist::as_u64), Some(480));
        assert_eq!(disp.get("primaryInputDevice").and_then(Plist::as_u64), Some(3));
        assert_eq!(disp.get("features").and_then(Plist::as_u64), Some(14));
    }
}
