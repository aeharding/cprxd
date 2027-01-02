// SPDX-License-Identifier: GPL-3.0-or-later
//! Unified `PairingStore`-backed implementation of `cprx_iap2::bluez::BtPeerCache`.
//!
//! Eliminates fragmented `bt-last.txt` and `bt-rfcomm-channels.txt` writes by storing
//! `last_bt_mac` and learned outbound RFCOMM channels atomically inside `PairingStore`.

use crate::{cprx_err, cprx_life};
use cprx_hap::HapError;
use cprx_hap::store::{PairingStore, is_read_only_fs_error};
use cprx_iap2::bluez::BtPeerCache;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Loads or initializes the persistent JSON [`PairingStore`] and logs lifecycle readiness.
pub fn load_pairing_store(homekit_path: &Path) -> Result<Arc<Mutex<PairingStore>>, HapError> {
    let store = PairingStore::load_or_init(homekit_path)?;
    cprx_life!(
        "PAIRING_STORE_READY",
        "device_id={} paired_controllers={} bt_peers={}",
        store.device_id(),
        store.paired_count(),
        store.bt_peers().len()
    );
    Ok(Arc::new(Mutex::new(store)))
}

/// Adapter exposing `Arc<Mutex<PairingStore>>` as [`BtPeerCache`] for `cprx-iap2::bluez`.
pub struct PairingStoreBtPeerCache {
    store: Arc<Mutex<PairingStore>>,
}

impl PairingStoreBtPeerCache {
    #[allow(dead_code)]
    pub fn new(store: Arc<Mutex<PairingStore>>) -> Self {
        Self { store }
    }
}

impl BtPeerCache for PairingStoreBtPeerCache {
    fn last_bt_mac(&self) -> Option<String> {
        self.store
            .lock()
            .ok()
            .and_then(|s| s.last_bt_mac().map(ToOwned::to_owned))
    }

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.set_last_bt_mac(peer_mac) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_last_bt_mac(&self) {
        if let Ok(mut s) = self.store.lock()
            && let Err(e) = s.clear_last_bt_mac()
            && !is_read_only_fs_error(&e)
        {
            cprx_err!("PairingStore clear_last_bt_mac failed: {e}");
        }
    }

    fn clear_last_bt_mac_if_matches(&self, target_mac: Option<&str>) {
        if let Ok(mut s) = self.store.lock()
            && let Err(e) = s.clear_last_bt_mac_if_matches(target_mac)
            && !is_read_only_fs_error(&e)
        {
            cprx_err!("PairingStore clear_last_bt_mac_if_matches failed: {e}");
        }
    }

    fn rfcomm_channel(&self, peer_mac: &str) -> Option<u8> {
        self.store.lock().ok()?.rfcomm_channel(peer_mac)
    }

    fn set_rfcomm_channel(&self, peer_mac: &str, channel: u8) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.set_rfcomm_channel(peer_mac, channel) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn remove_rfcomm_channel(&self, peer_mac: &str) -> Result<(), String> {
        let mut s = self
            .store
            .lock()
            .map_err(|_| "PairingStore lock poisoned".to_string())?;
        match s.remove_rfcomm_channel(peer_mac) {
            Ok(_) => Ok(()),
            Err(e) if is_read_only_fs_error(&e) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn clear_rfcomm_channels(&self) {
        if let Ok(mut s) = self.store.lock()
            && let Err(e) = s.clear_rfcomm_channels()
            && !is_read_only_fs_error(&e)
        {
            cprx_err!("PairingStore clear_rfcomm_channels failed: {e}");
        }
    }

    fn is_peer_hap_paired(&self, peer_mac: &str) -> bool {
        self.store
            .lock()
            .ok()
            .and_then(|s| {
                s.controller_for_mac(peer_mac)
                    .map(|cid| s.find_controller(cid).is_some())
            })
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests;
