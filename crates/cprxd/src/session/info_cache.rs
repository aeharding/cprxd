// SPDX-License-Identifier: GPL-3.0-or-later
//! `/info` binary plist cache and validated OEM return icon loading (`--oem-icon-dir` / IPC).

use super::SharedRuntimeState;
use crate::airplay_features_for_config;
use crate::config::KnobMode;
use crate::ipc::OemIconDescriptor;
use crate::oem_icons::{load_oem_icon_file, load_oem_icons_from_dir_with_errors};
use crate::{cprx_err, cprx_life};
use cprx_hid::descriptors::KnobProfile;
use cprx_rtsp::bplist;
use cprx_rtsp::info::{AccessoryInfoConfig, OemIconInfo, build_info_plist};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;

impl SharedRuntimeState {
    pub fn build_info_config(&self) -> AccessoryInfoConfig {
        let st = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let pi_uuid = st.device_id().to_string();
        let pk_bytes = st.public_key_bytes();
        drop(st);

        let wifi_mac = self
            .wifi_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let bt_mac = self
            .bt_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| wifi_mac.clone());
        let oem_label = self
            .oem_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
        let oem_icons = self
            .oem_icons
            .lock()
            .map(|g| {
                g.iter()
                    .map(|ic| OemIconInfo {
                        width_px: ic.width_px,
                        height_px: ic.height_px,
                        prerendered: ic.prerendered,
                        png_bytes: ic.png_bytes.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        AccessoryInfoConfig {
            device_id_mac: wifi_mac,
            bt_mac,
            features: airplay_features_for_config(
                self.cfg.advertise_aac_lc,
                self.cfg.mfi_sap_bit26,
            ),
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: self.cfg.bt_alias.clone(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid,
            pk_bytes,
            night_mode: self.night_mode.load(Ordering::Relaxed),
            right_hand_drive: self.cfg.right_hand_drive,
            display_width: self.cfg.display_width,
            display_height: self.cfg.display_height,
            display_features: self.cfg.display_features,
            max_fps: self.cfg.max_fps,
            primary_input_device: self.cfg.primary_input as u8,
            hid_multitouch: self.cfg.hid_mt,
            knob_profile: match self.cfg.knob_mode {
                KnobMode::Full => KnobProfile::Full,
                KnobMode::AppleDial => KnobProfile::AppleSpecDial,
            },
            oem_icon_label: oem_label,
            oem_icons,
            // 100% GPL-3.0 codec stack: L16 BE PCM + Opus (BSD-3-Clause) + opt-in AAC-LC (MPL-2.0)
            advertise_aac_lc: self.cfg.advertise_aac_lc,
            advertise_opus: true,
        }
    }

    pub fn cached_info_bplist_bytes(&self) -> Arc<[u8]> {
        let night = self.night_mode.load(Ordering::Relaxed);
        let wifi_mac = self
            .wifi_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let bt_mac = self
            .bt_mac_upper
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| wifi_mac.clone());
        let oem_label = self
            .oem_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
        let oem_gen = self.oem_icons_gen.load(Ordering::Acquire);
        let key = (night, wifi_mac, bt_mac, oem_label, oem_gen);

        if let Ok(g) = self.info_cache.lock()
            && let Some((ref cached_key, ref bytes)) = *g
            && *cached_key == key
        {
            return Arc::clone(bytes);
        }
        let encoded: Arc<[u8]> = bplist::encode(&build_info_plist(&self.build_info_config()))
            .unwrap_or_default()
            .into();
        if let Ok(mut g) = self.info_cache.lock() {
            *g = Some((key, Arc::clone(&encoded)));
        }
        encoded
    }

    /// Applies an IPC `SetOemIcons` command, validating every PNG path fail-closed, bumping
    /// `oem_icons_gen`, and invalidating `info_cache`.
    pub(super) fn apply_oem_icons_from_ipc(&self, label: String, icons: Vec<OemIconDescriptor>) {
        if let Ok(mut g) = self.oem_label.lock() {
            *g = label.clone();
        }
        let mut loaded = Vec::new();
        for desc in icons {
            match desc.path.as_deref() {
                Some(p) => match load_oem_icon_file(Path::new(p), desc.prerendered) {
                    Ok(ic) => loaded.push(ic),
                    Err(err) => {
                        cprx_err!("OEM_ICON_ERR: source=ipc path={p:?} err={err}");
                    }
                },
                None => {
                    cprx_err!("OEM_ICON_ERR: source=ipc path=None err=\"missing icon path\"");
                }
            }
        }
        if !loaded.is_empty() {
            let count = loaded.len();
            let total_bytes: usize = loaded.iter().map(|ic| ic.png_bytes.len()).sum();
            if let Ok(mut g) = self.oem_icons.lock() {
                *g = loaded;
            }
            self.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
            cprx_life!(
                "OEM_ICONS_READY",
                "source=ipc label={label:?} count={count} total_bytes={total_bytes}"
            );
        } else {
            cprx_err!("OEM_ICON_ERR: source=ipc label={label:?} err=\"no valid OEM icons loaded\"");
        }
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
        // Immediately pre-serialize the updated `/info` bplist off the RTSP hot path
        // (on the `control.sock` IPC thread) so the first `GET /info` serves in 0.0 ms!
        let _ = self.cached_info_bplist_bytes();
    }

    fn load_oem_icons_if_empty(&self) {
        let (icons, errs) = load_oem_icons_from_dir_with_errors(&self.cfg.oem_icon_dir);
        for (path, err) in errs {
            cprx_err!("OEM_ICON_ERR: source=dir path={:?} err={err}", path);
        }
        if !icons.is_empty()
            && let Ok(mut g) = self.oem_icons.lock()
            && g.is_empty()
        {
            let count = icons.len();
            let total_bytes: usize = icons.iter().map(|ic| ic.png_bytes.len()).sum();
            *g = icons;
            drop(g);
            self.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut c) = self.info_cache.lock() {
                *c = None;
            }
            let label = self
                .oem_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| self.cfg.oem_icon_label.clone());
            cprx_life!(
                "OEM_ICONS_READY",
                "source=dir label={label:?} count={count} total_bytes={total_bytes}"
            );
        }
    }

    pub fn prewarm_info_cache(self: &Arc<Self>) {
        let st = Arc::clone(self);
        if let Err(e) = thread::Builder::new()
            .name("cprx-info-warm".into())
            .spawn(move || {
                st.load_oem_icons_if_empty();
                let _ = st.cached_info_bplist_bytes();
            })
        {
            cprx_err!("spawn cprx-info-warm failed (warming synchronously): {e}");
            self.load_oem_icons_if_empty();
            let _ = self.cached_info_bplist_bytes();
        }
    }
}
