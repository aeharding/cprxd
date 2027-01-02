// SPDX-License-Identifier: GPL-3.0-or-later
//! BlueZ D-Bus + Direct-RFCOMM subsystem bootstrap and status event dispatch.

use crate::config::EnvConfig;
use crate::session::{PairingStoreBtPeerCache, SharedRuntimeState};
use crate::{cprx_err, cprx_info, cprx_life, log};
use cprx_hap::store::PairingStore;
use cprx_iap2::bluez::BtTransportPolicy;
use cprx_iap2::bluez::dbus_impl::{BluezConfig, BtStatusEvent, spawn_bluez_manager};
use cprx_iap2::bt_cache::parse_mac;
use cprx_iap2::control::Iap2Event;
use cprx_mfi::MfiProvider;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

fn log_bt_disconnect(
    reason: &str,
    peer: &str,
    via: &str,
    confirmed: bool,
    elapsed_ms: u64,
    err: Option<&str>,
) {
    if let Some(err) = err {
        cprx_err!(
            "BT_ACL_DISCONNECT: reason={reason} peer={peer} via={via} confirmed={confirmed} elapsed_ms={elapsed_ms} err={err}"
        );
    } else {
        cprx_life!(
            "BT_ACL_DISCONNECT",
            "reason={reason} peer={peer} via={via} confirmed={confirmed} elapsed_ms={elapsed_ms}"
        );
    }
}

fn handle_bt_iap2_event(state_bt: &Arc<SharedRuntimeState>, peer_mac: &str, event: &Iap2Event) {
    match event {
        Iap2Event::Authenticated => {
            log::emit_boot_stage("iap2_auth_ok", Some(peer_mac));
        }
        Iap2Event::BtCallActivity { active } => {
            state_bt.set_bt_call_active(*active);
        }
        Iap2Event::WifiCredentialsDeferred { call_active } => {
            cprx_life!(
                "CALL_HIJACK_DEFER",
                "stage=bt_wifi_creds peer_mac={peer_mac} call_active={call_active}"
            );
        }
        Iap2Event::WifiCredentialsSent => {
            let _ = state_bt.on_bt_wifi_credentials_sent(peer_mac);
        }
        Iap2Event::WifiConfigRequestSuppressedInFlight {
            elapsed_ms,
            unacked_count,
        } => {
            cprx_life!(
                "WIFI_CONFIG_REQ_IN_FLIGHT_SUPPRESSED",
                "peer_mac={peer_mac} elapsed_ms={elapsed_ms} unacked_count={unacked_count}"
            );
        }
        // Wi-Fi-only or failure iAP2 events are handled by the Wi-Fi iAP2 session / logged below.
        Iap2Event::AuthFailed
        | Iap2Event::Identified
        | Iap2Event::IdentificationRejected
        | Iap2Event::LocationControl { .. }
        | Iap2Event::RouteGuidance(_)
        | Iap2Event::RouteGuidanceManeuverCached { .. }
        | Iap2Event::CallState(_)
        | Iap2Event::UnhandledMessage { .. } => {}
    }
    cprx_life!("BT_IAP2_EVENT", "peer_mac={peer_mac} event={event:?}");
}

fn handle_bt_status_event(state_bt: &Arc<SharedRuntimeState>, ev: BtStatusEvent) {
    match ev {
        BtStatusEvent::WaitingHci {
            hci,
            elapsed_s,
            bluez_online,
        } => {
            cprx_life!(
                "BT_WAITING_HCI",
                "hci={hci} elapsed_s={elapsed_s} bluez_online={bluez_online}"
            );
        }
        BtStatusEvent::ProfilesReady => {
            state_bt.try_flush_pending_store();
            log::emit_boot_stage("bluez_profiles_ready", None);
        }
        BtStatusEvent::AdapterPairingWindow { active } => {
            state_bt.set_bt_pairing_window(active);
            cprx_life!("BT_PAIRING_WINDOW", "active={active}");
        }
        BtStatusEvent::HciReady { adapter_mac } => {
            if let Some(bytes) = parse_mac(&adapter_mac) {
                state_bt.update_bt_adapter_mac(adapter_mac.clone(), bytes);
            }
            log::emit_boot_stage("hci0_ready", Some(&adapter_mac));
            cprx_life!("BT_HCI_READY", "adapter_mac={adapter_mac}");
        }
        BtStatusEvent::PageSent { peer_mac } => {
            log::emit_boot_stage("bt_page_sent", Some(&peer_mac));
            cprx_info!("BT active page sent to {peer_mac}");
        }
        BtStatusEvent::DirectRfcomm {
            peer_mac,
            channel,
            outcome,
        } => {
            cprx_life!(
                "BT_DIRECT_RFCOMM",
                "peer_mac={peer_mac} ch={channel} outcome={outcome}"
            );
        }
        BtStatusEvent::AclConnected { peer_mac, source } => {
            if state_bt.on_bt_acl_connected(&peer_mac) {
                // iOS `wifid` begins scanning/joining the CarPlay Wi-Fi AP immediately on BT iAP2
                // connection; boost mDNS right away so `_airplay._tcp` is already cached!
                state_bt.boost_mdns_discovery();
            }
            log::emit_boot_stage("iap2_connected", Some(&peer_mac));
            log::emit_boot_stage("bt_acl_connected", Some(&peer_mac));
            cprx_life!(
                "BT_IAP2_CONNECTED",
                "peer_mac={peer_mac} source={}",
                source.as_str()
            );
        }
        BtStatusEvent::BtBootstrapComplete {
            peer_mac,
            wifi_creds_sent,
            disconnect,
            close_reason,
            elapsed_ms,
            unacked,
        } => {
            cprx_life!(
                "BT_RFCOMM_CLOSED",
                "peer_mac={peer_mac} wifi_creds_sent={wifi_creds_sent} close_reason={} elapsed_ms={elapsed_ms} unacked={unacked}",
                close_reason.as_str()
            );
            if let Some(res) = disconnect {
                log_bt_disconnect(
                    "post_wifi_creds",
                    &format!("{:?}", res.peer_mac),
                    res.via,
                    res.confirmed,
                    res.elapsed_ms,
                    res.error.as_deref(),
                );
            }
            state_bt.on_bt_bootstrap_complete(wifi_creds_sent);
        }
        BtStatusEvent::AclDisconnected {
            peer_mac,
            confirmed,
            elapsed_ms,
            via,
            error,
        } => {
            log_bt_disconnect(
                "async_request",
                &peer_mac,
                via,
                confirmed,
                elapsed_ms,
                error.as_deref(),
            );
        }
        BtStatusEvent::Iap2Event { peer_mac, event } => {
            handle_bt_iap2_event(state_bt, &peer_mac, &event);
        }
        BtStatusEvent::Error(msg) => cprx_err!("BT_ERROR: {msg}"),
    }
}

pub(super) fn spawn_bluez_subsystem(
    cfg: &EnvConfig,
    wifi_bssid: [u8; 6],
    store: &Arc<Mutex<PairingStore>>,
    mfi: Option<&Arc<dyn MfiProvider>>,
    state: &Arc<SharedRuntimeState>,
    stop: &Arc<AtomicBool>,
) {
    let Some(mfi_arc) = mfi else {
        return;
    };
    let bt_cfg = BluezConfig {
        hci: cfg.hci.clone(),
        alias: cfg.bt_alias.clone(),
        bt_lib_dir: cfg.bt_lib_dir.clone(),
        explicit_bt_mac: cfg.bt_mac.clone(),
        wifi_bssid,
        wifi_ssid: cfg.ssid.clone(),
        wifi_passphrase: cfg.pass.as_str().to_string(),
        wifi_channel: cfg.channel,
        firmware_version: env!("CARGO_PKG_VERSION").to_string(),
        disconnect_acl_on_bootstrap: cfg.options.bt_disable_on_iap2,
        audio_output_ready: state.policy.audio_output_ready_handle(),
        policy: Arc::clone(&state.policy) as Arc<dyn BtTransportPolicy>,
        peer_cache: Arc::new(PairingStoreBtPeerCache::new(Arc::clone(store))),
    };
    let state_bt = Arc::clone(state);
    let ctl = spawn_bluez_manager(bt_cfg, Arc::clone(mfi_arc), Arc::clone(stop), move |ev| {
        handle_bt_status_event(&state_bt, ev);
    });
    state.set_bt_ctl(ctl);
}
