// SPDX-License-Identifier: GPL-3.0-or-later
//! 100% GPL-3.0-compatible CarPlay Audio Codecs (`L16 BE PCM`, `AAC-LC`, `Opus`) & Resamplers
//! (`docs/WIRE_SPEC.md` §§8.2 & 11.1 — ZERO `fdk-aac`).

use opus_pure::{Application, OpusDecoder, OpusEncoder};
use symphonia_codec_aac::AacDecoder;
use symphonia_core::audio::SampleBuffer;
use symphonia_core::codecs::{CODEC_TYPE_AAC, CodecParameters, Decoder, DecoderOptions};
use symphonia_core::formats::Packet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecKind {
    L16Be,
    AacLc,
    Opus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormatSpec {
    pub codec: AudioCodecKind,
    pub sample_rate: u32,
    pub channels: u8,
}

impl AudioFormatSpec {
    /// Decodes an AirPlay `SETUP` `audioFormat` single-bit mask (`docs/WIRE_SPEC.md` §8.2).
    pub fn from_airplay_mask(mask: u64) -> Option<Self> {
        // Check Opus first, then AAC-LC, then L16 PCM
        if (mask & (1 << 30)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 29)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 28)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 23)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 22)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 15)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 14)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 11)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 10)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 1,
            });
        }
        if (mask & (1 << 8)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 32_000,
                channels: 1,
            });
        }
        if (mask & (1 << 6)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 4)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 2)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 8_000,
                channels: 1,
            });
        }
        None
    }
}

/// Converts raw RFC 3551 Big-Endian signed 16-bit PCM bytes into native little-endian `i16`
/// samples, using ARMv7 NEON `vrev16.8` (8 samples/cycle) when compiled with `arm-neon`.
pub fn decode_l16_be_to_i16(src: &[u8], out: &mut Vec<i16>) {
    let n_samples = src.len() / 2;
    out.clear();
    if n_samples == 0 {
        return;
    }
    out.resize(n_samples, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = n_samples / 8;
        if blocks8 > 0 {
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.8 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.16 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..n_samples {
            out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
        }
        return;
    }

    for i in 0..n_samples {
        out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
    }
}

/// Encodes native `i16` PCM samples into RFC 3551 Big-Endian bytes (ARMv7 NEON `vrev16.8` fast path).
pub fn encode_i16_to_l16_be(src: &[i16], out: &mut Vec<u8>) {
    out.clear();
    if src.is_empty() {
        return;
    }
    out.resize(src.len() * 2, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = src.len() / 8;
        if blocks8 > 0 {
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.16 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.8 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..src.len() {
            let b = src[i].to_be_bytes();
            out[i * 2] = b[0];
            out[i * 2 + 1] = b[1];
        }
        return;
    }

    for (i, &s) in src.iter().enumerate() {
        let b = s.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
}

/// Unified stateful downlink RTP audio decoder (L16 BE PCM, AAC-LC raw AU, or Opus RFC 6716).
pub enum DownlinkDecoder {
    L16Be,
    AacLc {
        dec: Box<AacDecoder>,
        sample_buf: Option<SampleBuffer<i16>>,
    },
    Opus {
        dec: Box<OpusDecoder>,
        spf: usize,
        max_frame_size: usize,
    },
}

impl DownlinkDecoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::L16Be => Ok(Self::L16Be),
            AudioCodecKind::AacLc => {
                // Out-of-band 2-byte ISO 14496-3 AudioSpecificConfig (no ADTS on wire!)
                let asc: [u8; 2] = match spec.sample_rate {
                    44_100 => [0x12, 0x10],
                    _ => [0x11, 0x90], // 48 kHz stereo AAC-LC
                };
                let mut params = CodecParameters::new();
                params
                    .for_codec(CODEC_TYPE_AAC)
                    .with_sample_rate(spec.sample_rate)
                    .with_extra_data(Box::from(asc));
                let dec = AacDecoder::try_new(&params, &DecoderOptions::default())
                    .map_err(|e| format!("AAC-LC init failed: {e}"))?;
                Ok(Self::AacLc {
                    dec: Box::new(dec),
                    sample_buf: None,
                })
            }
            AudioCodecKind::Opus => {
                let sr = match spec.sample_rate {
                    16_000 | 24_000 | 48_000 => spec.sample_rate as i32,
                    _ => 48_000,
                };
                let ch = usize::from(spec.channels.clamp(1, 2));
                let dec = OpusDecoder::new(sr, ch).map_err(|e| format!("Opus dec init: {e:?}"))?;
                let default_spf = (sr as usize) / 50; // 20 ms
                let frame_spf = if spf > 0 { spf as usize } else { default_spf }.clamp(120, 2880);
                // Always size Opus decode capacity for up to max RFC 6716 60 ms packets
                // so 48 kHz (960/1920/2880) or omitted `spf` never triggers `BufferTooSmall`.
                let max_frame_size = ((sr as usize * 60) / 1000).max(frame_spf);
                Ok(Self::Opus {
                    dec: Box::new(dec),
                    spf: frame_spf,
                    max_frame_size,
                })
            }
        }
    }

    /// Decodes one decrypted RTP payload into native `i16` interleaved samples.
    pub fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                decode_l16_be_to_i16(payload, out);
                Ok(())
            }
            Self::AacLc { dec, sample_buf } => {
                out.clear();
                if payload.is_empty() {
                    return Ok(());
                }
                let pkt = Packet::new_from_slice(0, 0, 1024, payload);
                let decoded = dec
                    .decode(&pkt)
                    .map_err(|e| format!("AAC-LC decode error: {e}"))?;
                let frames = decoded.frames();
                if frames == 0 {
                    return Ok(());
                }
                let spec = *decoded.spec();
                let sbuf = sample_buf.get_or_insert_with(|| SampleBuffer::new(frames as u64, spec));
                if sbuf.capacity() < frames * spec.channels.count() {
                    *sbuf = SampleBuffer::new(frames as u64, spec);
                }
                sbuf.copy_interleaved_ref(decoded);
                out.extend_from_slice(sbuf.samples());
                Ok(())
            }
            Self::Opus {
                dec,
                max_frame_size,
                ..
            } => {
                out.clear();
                out.resize((*max_frame_size) * 2, 0);
                let n = dec
                    .decode_s16(payload, *max_frame_size, out)
                    .map_err(|e| format!("Opus decode error: {e:?}"))?;
                out.truncate(n);
                Ok(())
            }
        }
    }

    /// Generates one packet-loss concealment frame (supported natively on Opus).
    pub fn decode_plc(&mut self, out: &mut Vec<i16>) -> bool {
        if let Self::Opus { dec, spf, .. } = self {
            out.clear();
            out.resize((*spf).max(960) * 2, 0);
            if let Ok(n) = dec.decode_s16(&[], *spf, out) {
                out.truncate(n);
                return true;
            }
        }
        false
    }
}

/// Uplink microphone encoder (Opus VoIP preferred or L16 BE PCM).
pub enum UplinkEncoder {
    L16Be,
    Opus { enc: Box<OpusEncoder>, spf: usize },
}

impl UplinkEncoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::Opus => {
                let sr = match spec.sample_rate {
                    16_000 | 24_000 | 48_000 => spec.sample_rate as i32,
                    _ => 48_000,
                };
                let mut enc = OpusEncoder::new(sr, 1, Application::Voip)
                    .map_err(|e| format!("Opus enc init: {e:?}"))?;
                enc.bitrate_bps = if spec.sample_rate <= 16_000 {
                    24_000
                } else {
                    32_000
                };
                enc.complexity = 4;
                let default_spf = (spec.sample_rate / 50) as usize;
                let frame_spf = if spf > 0 { spf as usize } else { default_spf };
                Ok(Self::Opus {
                    enc: Box::new(enc),
                    spf: frame_spf.clamp(160, 960),
                })
            }
            _ => Ok(Self::L16Be),
        }
    }

    pub fn encode(&mut self, mono_pcm: &[i16], out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                encode_i16_to_l16_be(mono_pcm, out);
                Ok(())
            }
            Self::Opus { enc, spf } => {
                out.clear();
                out.resize(512, 0);
                let n = enc
                    .encode_s16(mono_pcm, *spf, out)
                    .map_err(|e| format!("Opus encode error: {e:?}"))?;
                out.truncate(n);
                Ok(())
            }
        }
    }
}

/// Phase-continuous linear resampler converting any `(src_rate, 1|2 ch)` PCM to `48,000 Hz` stereo.
pub struct Stereo48kResampler {
    src_rate: u32,
    channels: u8,
    phase: f64,
    prev_l: f32,
    prev_r: f32,
    has_prev: bool,
}

impl Stereo48kResampler {
    pub fn new(src_rate: u32, channels: u8) -> Self {
        Self {
            src_rate: src_rate.max(8_000),
            channels: channels.clamp(1, 2),
            phase: 0.0,
            prev_l: 0.0,
            prev_r: 0.0,
            has_prev: false,
        }
    }

    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.prev_l = 0.0;
        self.prev_r = 0.0;
        self.has_prev = false;
    }

    /// Resamples `input` (`channels`-interleaved `i16`) into `out_48k_stereo` (interleaved `[L, R]`).
    pub fn process(&mut self, input: &[i16], out_48k_stereo: &mut Vec<i16>) {
        out_48k_stereo.clear();
        let ch = usize::from(self.channels);
        let in_frames = input.len() / ch;
        if in_frames == 0 {
            return;
        }

        // Fast path: 48 kHz stereo passthrough (0 math!)
        if self.src_rate == 48_000 && ch == 2 {
            out_48k_stereo.extend_from_slice(&input[..in_frames * 2]);
            return;
        }
        // Fast path: 48 kHz mono -> stereo duplicate
        if self.src_rate == 48_000 && ch == 1 {
            out_48k_stereo.reserve(in_frames * 2);
            for &s in &input[..in_frames] {
                out_48k_stereo.push(s);
                out_48k_stereo.push(s);
            }
            return;
        }

        let step = (self.src_rate as f64) / 48_000.0;
        let est = ((in_frames as f64) / step).ceil() as usize + 4;
        out_48k_stereo.reserve(est * 2);

        let get_lr = |idx: usize| -> (f32, f32) {
            if ch == 2 {
                (f32::from(input[idx * 2]), f32::from(input[idx * 2 + 1]))
            } else {
                let s = f32::from(input[idx]);
                (s, s)
            }
        };

        if !self.has_prev {
            let (l0, r0) = get_lr(0);
            self.prev_l = l0;
            self.prev_r = r0;
            self.has_prev = true;
        }

        // Index 0 represents `prev`, indices 1..=in_frames represent `input[0..in_frames]`
        let limit = in_frames as f64;
        while self.phase < limit {
            let i0 = self.phase.floor() as usize;
            let frac = (self.phase - (i0 as f64)) as f32;
            let (l0, r0) = if i0 == 0 {
                (self.prev_l, self.prev_r)
            } else {
                get_lr(i0 - 1)
            };
            let (l1, r1) = get_lr(i0.min(in_frames - 1));
            let l = (l0 + (l1 - l0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            let r = (r0 + (r1 - r0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            out_48k_stereo.push(l);
            out_48k_stereo.push(r);
            self.phase += step;
        }

        self.phase -= limit;
        let (last_l, last_r) = get_lr(in_frames - 1);
        self.prev_l = last_l;
        self.prev_r = last_r;
    }
}

/// Anti-aliased decimator converting 48 kHz stereo/mono ALSA capture to 8/16/24/32/48 kHz mono.
pub fn downsample_48k_to_mono(
    in_48k: &[i16],
    in_channels: u16,
    target_rate: u32,
    out_mono: &mut Vec<i16>,
) {
    let ch = usize::from(in_channels.clamp(1, 2));
    let frames = in_48k.len() / ch;
    let mono_at = |idx: usize| -> i32 {
        let base = idx * ch;
        if ch == 2 {
            (i32::from(in_48k[base]) + i32::from(in_48k[base + 1])) / 2
        } else {
            i32::from(in_48k[base])
        }
    };

    if target_rate == 32_000 {
        // Exact 3:2 rational downsample (48 kHz -> 32 kHz): every 3 input frames -> 2 output samples
        let groups = frames / 3;
        out_mono.reserve(groups * 2);
        for g in 0..groups {
            let s0 = mono_at(g * 3);
            let s1 = mono_at(g * 3 + 1);
            let s2 = mono_at(g * 3 + 2);
            let y0 = (2 * s0 + s1) / 3;
            let y1 = (s1 + 2 * s2) / 3;
            out_mono.push(y0.clamp(-32768, 32767) as i16);
            out_mono.push(y1.clamp(-32768, 32767) as i16);
        }
        return;
    }

    let factor = match target_rate {
        8_000 => 6usize,
        16_000 => 3usize,
        24_000 => 2usize,
        _ => 1usize,
    };
    let out_n = frames / factor;
    out_mono.reserve(out_n);
    for i in 0..out_n {
        let mut acc: i32 = 0;
        for k in 0..factor {
            acc += mono_at(i * factor + k);
        }
        out_mono.push((acc / (factor as i32)).clamp(-32768, 32767) as i16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_7_l16_big_endian_roundtrip() {
        // Vector 7: stereo L = +0x1234, R = -1 (0xFFFF) -> 12 34 FF FF
        let wire = [0x12, 0x34, 0xFF, 0xFF, 0x80, 0x00, 0x7F, 0xFF];
        let mut pcm = Vec::new();
        decode_l16_be_to_i16(&wire, &mut pcm);
        assert_eq!(pcm, vec![0x1234i16, -1i16, i16::MIN, i16::MAX]);

        let mut re = Vec::new();
        encode_i16_to_l16_be(&pcm, &mut re);
        assert_eq!(re, wire);
    }

    #[test]
    fn opus_20ms_mono_encode_decode_and_plc_roundtrip() {
        let spec = AudioFormatSpec::from_airplay_mask(1 << 29).unwrap();
        assert_eq!(spec.codec, AudioCodecKind::Opus);
        assert_eq!(spec.sample_rate, 24_000);
        assert_eq!(spec.channels, 1);

        let mut enc = UplinkEncoder::new(spec, 480).unwrap();
        let mut dec = DownlinkDecoder::new(spec, 480).unwrap();

        let pcm: Vec<i16> = (0..480)
            .map(|i| ((i as f32 * 0.15).sin() * 12000.0) as i16)
            .collect();
        let mut pkt = Vec::new();
        enc.encode(&pcm, &mut pkt).unwrap();
        assert!(!pkt.is_empty() && pkt.len() < 200);

        let mut out = Vec::new();
        dec.decode(&pkt, &mut out).unwrap();
        assert_eq!(out.len(), 480);

        // Native Opus PLC on lost packet
        assert!(dec.decode_plc(&mut out));
        assert_eq!(out.len(), 480);
    }

    #[test]
    fn opus_48khz_omitted_spf_and_long_frames_decode_without_buffer_too_small() {
        let spec = AudioFormatSpec::from_airplay_mask(1 << 30).unwrap();
        assert_eq!(spec.codec, AudioCodecKind::Opus);
        assert_eq!(spec.sample_rate, 48_000);

        // Omitted spf (0) must derive 960 (20 ms @ 48 kHz) — NOT 480!
        let mut enc20 = UplinkEncoder::new(spec, 0).unwrap();
        let mut dec = DownlinkDecoder::new(spec, 0).unwrap();

        let pcm20: Vec<i16> = (0..960)
            .map(|i| ((i as f32 * 0.1).sin() * 10_000.0) as i16)
            .collect();
        let mut pkt20 = Vec::new();
        enc20.encode(&pcm20, &mut pkt20).unwrap();
        let mut out = Vec::new();
        dec.decode(&pkt20, &mut out).unwrap();
        assert_eq!(out.len(), 960);

        // Even a 40 ms (1920-sample) Opus frame must decode without BufferTooSmall (matches ios_wire_15_18_26.json)
        let fixture = include_str!("../../../fixtures/ios_wire_15_18_26.json");
        assert!(fixture.contains("\"ios26_alert_40ms_omitted_spf\""));
        assert!(fixture.contains("\"encode_frame_samples\": 1920"));
        let mut enc40 = OpusEncoder::new(48_000, 1, Application::Voip).unwrap();
        let pcm40 = vec![1200i16; 1920];
        let mut pkt40 = vec![0u8; 512];
        let n40 = enc40.encode_s16(&pcm40, 1920, &mut pkt40).unwrap();
        dec.decode(&pkt40[..n40], &mut out).unwrap();
        assert_eq!(out.len(), 1920);
    }

    #[test]
    fn aac_lc_initializes_from_2_byte_asc_and_resampler_preserves_rate_ratio() {
        let spec = AudioFormatSpec::from_airplay_mask(1 << 23).unwrap();
        assert_eq!(spec.codec, AudioCodecKind::AacLc);
        let _dec = DownlinkDecoder::new(spec, 1024).unwrap();

        let mut rs = Stereo48kResampler::new(24_000, 1);
        let in_24k: Vec<i16> = (0..480).map(|i| (i * 20) as i16).collect();
        let mut out_48k = Vec::new();
        rs.process(&in_24k, &mut out_48k);
        // 480 mono frames @ 24k -> 960 stereo frames @ 48k (1920 i16 samples)
        assert_eq!(out_48k.len(), 960 * 2);

        let mut mono16 = Vec::new();
        downsample_48k_to_mono(&out_48k, 2, 16_000, &mut mono16);
        assert_eq!(mono16.len(), 320);

        // Exact 3:2 rational downsample for 32 kHz telephony (960 stereo frames @ 48k -> 640 @ 32k)
        let mut mono32 = Vec::new();
        let dc_48k = vec![10_000i16; 960 * 2];
        downsample_48k_to_mono(&dc_48k, 2, 32_000, &mut mono32);
        assert_eq!(mono32.len(), 640);
        assert!(mono32.iter().all(|&s| s == 10_000));
    }
}
