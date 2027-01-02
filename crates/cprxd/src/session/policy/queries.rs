// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only policy queries and Wi-Fi/mDNS/RTSP peer access gates on [`ConnectionPolicy`].

use super::{ConnectionPolicy, SuppressionKind, VerifiedRejectReason};
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::rtsp_wire::normalize_ip;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

impl ConnectionPolicy {
    pub fn coex_gen(&self) -> u32 {
        self.lock().coex.current_gen()
    }

    pub fn is_wifi_priority(&self) -> bool {
        self.lock().coex.is_wifi_priority()
    }

    pub fn is_bt_bootstrap_in_flight(&self) -> bool {
        self.lock().coex.is_bootstrap_in_flight()
    }

    pub fn is_bt_pairing(&self) -> bool {
        self.lock().is_bt_pairing(Instant::now())
    }

    pub fn is_suspended(&self) -> bool {
        self.lock().is_suspended()
    }

    pub fn is_user_disconnected(&self) -> bool {
        let mut st = self.lock();
        st.prune_expired(Instant::now());
        st.is_user_disconnected()
    }

    pub fn is_autoconnect_suppressed(&self) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        st.is_autoconnect_suppressed(now)
    }

    pub fn is_audio_output_ready(&self) -> bool {
        self.audio_output_ready.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn is_bt_call_active(&self) -> bool {
        self.lock().bt_call_active
    }

    pub fn is_call_hijack_deferred(&self) -> bool {
        !self.audio_output_ready.load(Ordering::Acquire) && self.lock().bt_call_active
    }

    pub fn has_eligible_paired_controllers(&self, paired_cids: &[String]) -> bool {
        if paired_cids.is_empty() {
            return false;
        }
        let now = Instant::now();
        let st = self.lock();
        paired_cids
            .iter()
            .any(|cid| !st.is_controller_suppressed(cid, now))
    }

    pub fn is_pair_setup_allowed(&self) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        !st.is_autoconnect_suppressed(now) && st.has_open_pair_setup_token(now)
    }

    pub fn has_active_first_pair_window(&self) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        !st.is_autoconnect_suppressed(now) && st.has_active_first_pair_window(now)
    }

    pub fn is_peer_ip_suppressed(&self, peer_ip: IpAddr) -> bool {
        self.lock().is_ip_suppressed(peer_ip, Instant::now())
    }

    pub fn has_suppressed_peers(&self) -> bool {
        self.lock().has_active_suppressed_peers(Instant::now())
    }

    pub fn active_connect_target_bt_mac(&self) -> Option<String> {
        self.lock()
            .active_connect_target(Instant::now())
            .map(|(m, _)| m.to_string())
    }

    pub fn should_defer_preauth_rtsp_radio_switch(&self) -> bool {
        let now = Instant::now();
        let st = self.lock();
        st.active_connect_target(now)
            .is_some_and(|(_, wifi_creds_sent)| !wifi_creds_sent)
            && st.has_active_suppressed_peers(now)
    }

    pub fn should_invite_mdns_peer(
        &self,
        peer: &CarPlayCtrlPeer,
        paired_cids: &[String],
        session_active: bool,
    ) -> bool {
        if session_active {
            return false;
        }
        let now = Instant::now();
        let peer_bt_mac = peer.bt_id.as_deref().and_then(normalize_mac);
        let mut st = self.lock();
        st.prune_expired(now);
        let call_deferred = !self.audio_output_ready.load(Ordering::Acquire) && st.bt_call_active;
        if st.is_autoconnect_suppressed(now) || call_deferred {
            return false;
        }
        let has_eligible_paired = paired_cids
            .iter()
            .any(|cid| !st.is_controller_suppressed(cid, now));
        if !has_eligible_paired && !st.has_active_first_pair_window(now) {
            return false;
        }
        if let Some((target_mac, wifi_creds_sent)) = st.active_connect_target(now) {
            if let Some(ref bt_mac) = peer_bt_mac {
                return bt_mac == target_mac;
            }
            if peer.addrs.iter().any(|&ip| st.is_ip_suppressed(ip, now)) {
                return false;
            }
            if !wifi_creds_sent && st.has_active_suppressed_peers(now) {
                return false;
            }
            return true;
        }
        if !has_eligible_paired
            && let Some(expected_mac) = st.pending_first_pair_expected_mac(now)
            && let Some(ref bt_mac) = peer_bt_mac
            && bt_mac != expected_mac
        {
            return false;
        }
        if let Some(ref bt_mac) = peer_bt_mac
            && st.is_bt_mac_suppressed(bt_mac, now)
        {
            return false;
        }
        !peer.addrs.iter().any(|&ip| st.is_ip_suppressed(ip, now))
    }

    pub fn should_allow_verified_controller(
        &self,
        controller_id: &str,
        mapped_mac: Option<&str>,
        peer_ip: IpAddr,
    ) -> Result<(), VerifiedRejectReason> {
        let now = Instant::now();
        let norm_ip = normalize_ip(peer_ip);
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return Err(VerifiedRejectReason::Suspended);
        }
        let target_mac = st.active_connect_target(now).map(|(m, _)| m.to_string());
        let mismatch_provisional = st.pending_first_pair.as_ref().is_some_and(|p| {
            p.provisional_cid
                .as_deref()
                .is_some_and(|prov| !prov.eq_ignore_ascii_case(controller_id))
                && mapped_mac != Some(p.expected_bt_mac.as_str())
        });
        let mismatch_target = mismatch_provisional
            || target_mac
                .as_deref()
                .is_some_and(|t| mapped_mac.is_some_and(|m| m != t));
        let suppressed_cid = st.is_controller_suppressed(controller_id, now);
        let suppressed_mac = mapped_mac.is_some_and(|m| st.is_bt_mac_suppressed(m, now));
        if mismatch_target || suppressed_cid || suppressed_mac {
            st.record_suppressed(
                mapped_mac.map(ToOwned::to_owned),
                Some(controller_id.to_string()),
                Some(norm_ip),
                SuppressionKind::Displaced {
                    expires_with_pairing_until: None,
                    persist_after_pairing_exit: true,
                },
            );
            return Err(VerifiedRejectReason::PeerSuppressed {
                target_mac,
                mismatch_target,
                suppressed_cid,
                suppressed_mac,
            });
        }
        Ok(())
    }
}
