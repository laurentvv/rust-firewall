//! Stable identifiers, filter weights and layer groups shared by the WFP engine.

use windows::core::GUID;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
    FWPM_LAYER_INBOUND_ICMP_ERROR_V4, FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
    FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
    FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
};

/// Short name of a filtering layer, for diagnostics.
pub fn layer_name(layer: &GUID) -> &'static str {
    match *layer {
        FWPM_LAYER_ALE_AUTH_CONNECT_V4 => "AUTH_CONNECT_V4",
        FWPM_LAYER_ALE_AUTH_CONNECT_V6 => "AUTH_CONNECT_V6",
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => "RECV_ACCEPT_V4",
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => "RECV_ACCEPT_V6",
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4 => "FLOW_ESTABLISHED_V4",
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6 => "FLOW_ESTABLISHED_V6",
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4 => "IN_ICMP_ERROR_V4",
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6 => "IN_ICMP_ERROR_V6",
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 => "OUT_ICMP_ERROR_V4",
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 => "OUT_ICMP_ERROR_V6",
        FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD => "IN_TRANSPORT_DISCARD_V4",
        FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD => "IN_TRANSPORT_DISCARD_V6",
        _ => "OTHER",
    }
}

/// Provider key of rust-firewall. Distinct from simplewall and Windows Firewall, so the
/// three coexist and disabling only ever removes our own objects.
pub const PROVIDER_GUID: GUID = GUID::from_u128(0x7c9f_4a21_8b3e_4d1a_9f0c_5e2b_7a8d_1001);

/// Sublayer key of rust-firewall.
pub const SUBLAYER_GUID: GUID = GUID::from_u128(0x7c9f_4a21_8b3e_4d1a_9f0c_5e2b_7a8d_1002);

/// Highest sublayer weight: our filters are evaluated first.
pub const SUBLAYER_WEIGHT: u16 = 0xFFFF;

// Filter weights, from the most to the least specific (same ordering as simplewall).
pub const WEIGHT_IMPORTANT: u8 = 0x0F; // loopback, essential ICMPv6
pub const WEIGHT_HIGHEST: u8 = 0x0E; // stealth mode (port-scan prevention)
pub const WEIGHT_USER_BLOCK: u8 = 0x0C; // explicit block rule or blocked app
pub const WEIGHT_USER_ALLOW: u8 = 0x0B; // custom allow rule
pub const WEIGHT_SYSTEM_RULE: u8 = 0x0A; // built-in system rules
pub const WEIGHT_APP_ALLOW: u8 = 0x09; // per-app allow
pub const WEIGHT_FALLBACK: u8 = 0x08; // catch-all of the whitelist/blacklist mode

/// Layers authorizing outbound connections.
pub const CONNECT_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];

/// Layers accepting inbound connections.
pub const RECV_ACCEPT_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

/// Informational layers reporting every established flow; they would duplicate
/// the allow events of the authorization layers.
pub const FLOW_ESTABLISHED_LAYERS: [GUID; 2] = [
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
];

/// Symbolic name of a `FWP_E_*` status code, as defined in `winerror.h`.
pub fn wfp_error_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x80320001 => "FWP_E_CALLOUT_NOT_FOUND",
        0x80320002 => "FWP_E_CONDITION_NOT_FOUND",
        0x80320003 => "FWP_E_FILTER_NOT_FOUND",
        0x80320004 => "FWP_E_LAYER_NOT_FOUND",
        0x80320005 => "FWP_E_PROVIDER_NOT_FOUND",
        0x80320006 => "FWP_E_PROVIDER_CONTEXT_NOT_FOUND",
        0x80320007 => "FWP_E_SUBLAYER_NOT_FOUND",
        0x80320008 => "FWP_E_NOT_FOUND",
        0x80320009 => "FWP_E_ALREADY_EXISTS",
        0x8032000A => "FWP_E_IN_USE",
        0x8032000B => "FWP_E_DYNAMIC_SESSION_IN_PROGRESS",
        0x8032000C => "FWP_E_WRONG_SESSION",
        0x8032000D => "FWP_E_NO_TXN_IN_PROGRESS",
        0x8032000E => "FWP_E_TXN_IN_PROGRESS",
        0x8032000F => "FWP_E_TXN_ABORTED",
        0x80320010 => "FWP_E_SESSION_ABORTED",
        0x80320011 => "FWP_E_INCOMPATIBLE_TXN",
        0x80320012 => "FWP_E_TIMEOUT",
        0x80320013 => "FWP_E_NET_EVENTS_DISABLED",
        0x80320014 => "FWP_E_INCOMPATIBLE_LAYER",
        0x80320015 => "FWP_E_KM_CLIENTS_ONLY",
        0x80320016 => "FWP_E_LIFETIME_MISMATCH",
        0x80320017 => "FWP_E_BUILTIN_OBJECT",
        0x80320018 => "FWP_E_TOO_MANY_CALLOUTS",
        0x80320019 => "FWP_E_NOTIFICATION_DROPPED",
        0x8032001A => "FWP_E_TRAFFIC_MISMATCH",
        0x8032001B => "FWP_E_INCOMPATIBLE_SA_STATE",
        0x8032001C => "FWP_E_NULL_POINTER",
        0x8032001D => "FWP_E_INVALID_ENUMERATOR",
        0x8032001E => "FWP_E_INVALID_FLAGS",
        0x8032001F => "FWP_E_INVALID_NET_MASK",
        0x80320020 => "FWP_E_INVALID_RANGE",
        0x80320021 => "FWP_E_INVALID_INTERVAL",
        0x80320022 => "FWP_E_ZERO_LENGTH_ARRAY",
        0x80320023 => "FWP_E_NULL_DISPLAY_NAME",
        0x80320024 => "FWP_E_INVALID_ACTION_TYPE",
        0x80320025 => "FWP_E_INVALID_WEIGHT",
        0x80320026 => "FWP_E_MATCH_TYPE_MISMATCH",
        0x80320027 => "FWP_E_TYPE_MISMATCH",
        0x80320028 => "FWP_E_OUT_OF_BOUNDS",
        0x80320029 => "FWP_E_RESERVED",
        0x8032002A => "FWP_E_DUPLICATE_CONDITION",
        0x8032002B => "FWP_E_DUPLICATE_KEYMOD",
        0x8032002C => "FWP_E_ACTION_INCOMPATIBLE_WITH_LAYER",
        0x8032002D => "FWP_E_ACTION_INCOMPATIBLE_WITH_SUBLAYER",
        0x8032002E => "FWP_E_CONTEXT_INCOMPATIBLE_WITH_LAYER",
        0x8032002F => "FWP_E_CONTEXT_INCOMPATIBLE_WITH_CALLOUT",
        0x80320030 => "FWP_E_INCOMPATIBLE_AUTH_METHOD",
        0x80320031 => "FWP_E_INCOMPATIBLE_DH_GROUP",
        0x80320032 => "FWP_E_EM_NOT_SUPPORTED",
        0x80320033 => "FWP_E_NEVER_MATCH",
        0x80320034 => "FWP_E_PROVIDER_CONTEXT_MISMATCH",
        0x80320035 => "FWP_E_INVALID_PARAMETER",
        0x80320036 => "FWP_E_TOO_MANY_SUBLAYERS",
        0x80320037 => "FWP_E_CALLOUT_NOTIFICATION_FAILED",
        0x80320038 => "FWP_E_INVALID_AUTH_TRANSFORM",
        0x80320039 => "FWP_E_INVALID_CIPHER_TRANSFORM",
        0x8032003A => "FWP_E_INCOMPATIBLE_CIPHER_TRANSFORM",
        0x8032003B => "FWP_E_INVALID_TRANSFORM_COMBINATION",
        0x8032003C => "FWP_E_DUPLICATE_AUTH_METHOD",
        0x8032003D => "FWP_E_INVALID_TUNNEL_ENDPOINT",
        0x8032003E => "FWP_E_L2_DRIVER_NOT_READY",
        0x8032003F => "FWP_E_KEY_DICTATOR_ALREADY_REGISTERED",
        0x80320040 => "FWP_E_KEY_DICTATION_INVALID_KEYING_MATERIAL",
        0x80320041 => "FWP_E_CONNECTIONS_DISABLED",
        0x80320042 => "FWP_E_INVALID_DNS_NAME",
        0x80320043 => "FWP_E_STILL_ON",
        0x80320044 => "FWP_E_IKEEXT_NOT_RUNNING",
        0x80320104 => "FWP_E_DROP_NOICMP",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_codes_are_named_and_unknown_ones_are_not() {
        assert_eq!(wfp_error_name(0x80320004), Some("FWP_E_LAYER_NOT_FOUND"));
        assert_eq!(wfp_error_name(0x80320012), Some("FWP_E_TIMEOUT"));
        assert_eq!(wfp_error_name(0x80320045), None);
        assert_eq!(wfp_error_name(0), None);
    }
}
