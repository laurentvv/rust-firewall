//! Turning the configuration into concrete WFP filters.

use std::rc::Rc;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::{
    BuildSecurityDescriptorW, EXPLICIT_ACCESS_W, GRANT_ACCESS, TRUSTEE_IS_SID,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    LookupAccountNameW, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};

use crate::config::FirewallConfig;
use crate::error::{FwError, Result, RuleProblem};
use crate::path_util::file_name_of;
use crate::rules::parser::parse_rule_endpoints;
use crate::rules::{
    AddressMatcher, CustomRule, FirewallMode, ParsedEndpoint, PortRange, Protocol, RuleAction,
    RuleDirection,
};

use super::engine::free_wfp;
use super::ids::*;

/// An application id as WFP computes it: the NT device path of the executable,
/// wrapped in a byte blob. Freed on drop.
pub(crate) struct AppId {
    ptr: *mut FWP_BYTE_BLOB,
}

// The blob is plain memory owned by this process.
unsafe impl Send for AppId {}

impl AppId {
    /// `path` must be a fully-qualified DOS path.
    pub fn from_path(path: &str) -> Result<Self> {
        let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path_w.as_ptr()), &mut ptr) };
        if code != ERROR_SUCCESS.0 || ptr.is_null() {
            return Err(FwError::Wfp {
                op: "FwpmGetAppIdFromFileName0",
                code,
            });
        }
        Ok(Self { ptr })
    }

    fn blob(&self) -> *mut FWP_BYTE_BLOB {
        self.ptr
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { free_wfp(&mut self.ptr) }
    }
}

/// A self-relative `SECURITY_DESCRIPTOR` granting `FWP_ACTRL_MATCH_FILTER` to a
/// Windows service SID (`NT SERVICE\<name>`), wrapped in an `FWP_BYTE_BLOB` for
/// `FWPM_CONDITION_ALE_USER_ID`.
pub(crate) struct ServiceSd {
    _bytes: Vec<u8>,
    blob: Box<FWP_BYTE_BLOB>,
}

impl ServiceSd {
    /// Resolves `NT SERVICE\<service_name>` and builds the self-relative SD.
    pub fn from_service_name(service_name: &str) -> Result<Self> {
        let account: Vec<u16> = format!(r"NT SERVICE\{service_name}")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut sid_size = 0u32;
        let mut domain_size = 0u32;
        let mut sid_use = SID_NAME_USE::default();
        unsafe {
            let _ = LookupAccountNameW(
                PCWSTR::null(),
                PCWSTR(account.as_ptr()),
                PSID::default(),
                &mut sid_size,
                PWSTR::null(),
                &mut domain_size,
                &mut sid_use,
            );
        }
        if sid_size == 0 {
            return Err(FwError::Other(format!(
                "Cannot resolve service SID for 'NT SERVICE\\{service_name}'"
            )));
        }

        let mut sid_buf = vec![0u8; sid_size as usize];
        let mut domain_buf = vec![0u16; domain_size.max(1) as usize];
        unsafe {
            LookupAccountNameW(
                PCWSTR::null(),
                PCWSTR(account.as_ptr()),
                PSID(sid_buf.as_mut_ptr().cast()),
                &mut sid_size,
                PWSTR(domain_buf.as_mut_ptr()),
                &mut domain_size,
                &mut sid_use,
            )
            .map_err(|e| {
                FwError::Other(format!(
                    "LookupAccountNameW failed for 'NT SERVICE\\{service_name}': {e}"
                ))
            })?;
        }

        // FWP_ACTRL_MATCH_FILTER = 0x0000_0001
        const FWP_ACTRL_MATCH_FILTER: u32 = 1;
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FWP_ACTRL_MATCH_FILTER,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: PWSTR(sid_buf.as_mut_ptr().cast()),
                ..Default::default()
            },
        };

        let mut sd_size = 0u32;
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            BuildSecurityDescriptorW(
                None,
                None,
                Some(&[ea]),
                None,
                PSECURITY_DESCRIPTOR::default(),
                &mut sd_size,
                &mut sd,
            )
        };
        if err != ERROR_SUCCESS || sd.0.is_null() || sd_size == 0 {
            return Err(FwError::Other(format!(
                "BuildSecurityDescriptorW failed for service '{service_name}' ({:?})",
                err
            )));
        }

        let mut bytes = unsafe {
            std::slice::from_raw_parts(sd.0.cast::<u8>(), sd_size as usize).to_vec()
        };
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }

        let blob = Box::new(FWP_BYTE_BLOB {
            size: bytes.len() as u32,
            data: bytes.as_mut_ptr(),
        });
        Ok(Self {
            _bytes: bytes,
            blob,
        })
    }

    fn blob(&self) -> *mut FWP_BYTE_BLOB {
        self.blob.as_ref() as *const FWP_BYTE_BLOB as *mut FWP_BYTE_BLOB
    }
}

/// Memory backing the pointer-typed values of the conditions. Each value lives in
/// its own `Box`, so pushing more of them never moves the ones already referenced.
#[derive(Default)]
#[allow(clippy::vec_box)] // the boxes are what keeps the addresses stable
struct Backing {
    v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    v6_addrs: Vec<Box<FWP_BYTE_ARRAY16>>,
    ranges: Vec<Box<FWP_RANGE0>>,
}

/// A filter ready to be added to the engine. Owns every piece of memory its conditions
/// point to, so it stays valid until the filter itself is dropped.
pub(crate) struct CompiledFilter {
    /// Application id the conditions reference; `Rc` because several filters
    /// (one per layer) share the same application.
    app_id: Option<Rc<AppId>>,
    /// Service security descriptor for `FWPM_CONDITION_ALE_USER_ID`.
    service_sd: Option<Rc<ServiceSd>>,
    pub name: String,
    pub layer: GUID,
    pub action: RuleAction,
    /// When set, installs a `FWP_ACTION_CALLOUT_TERMINATING` filter (used by stealth mode).
    pub callout: Option<GUID>,
    pub weight: u8,
    /// A hard filter cannot be overridden by another filter or by a callout.
    pub hard: bool,
    /// Installs with `FWPM_FILTER_FLAG_BOOTTIME` (mutually exclusive with PERSISTENT/INDEXED).
    pub boottime: bool,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
    backing: Backing,
}

impl CompiledFilter {
    fn new(
        name: impl Into<String>,
        layer: GUID,
        action: RuleAction,
        weight: u8,
        hard: bool,
    ) -> Self {
        Self {
            app_id: None,
            service_sd: None,
            name: name.into(),
            layer,
            action,
            callout: None,
            weight,
            hard,
            boottime: false,
            conditions: Vec::new(),
            backing: Backing::default(),
        }
    }

    pub(crate) fn condition_count(&self) -> usize {
        self.conditions.len()
    }

    /// The conditions under the non-const pointer WFP asks for. Valid while `self` lives.
    pub(crate) fn conditions_ptr(&self) -> *mut FWPM_FILTER_CONDITION0 {
        if self.conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            self.conditions.as_ptr() as *mut _
        }
    }

    fn push(&mut self, field_key: GUID, match_type: FWP_MATCH_TYPE, value: FWP_CONDITION_VALUE0) {
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field_key,
            matchType: match_type,
            conditionValue: value,
        });
    }

    /// Restricts the filter to one application. The filter keeps the application id
    /// alive: WFP reads the blob when the filter is added.
    fn app_id(&mut self, app: Rc<AppId>) {
        self.push(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app.blob(),
                },
            },
        );
        self.app_id = Some(app);
    }

    /// Restricts the filter to one Windows service via `FWPM_CONDITION_ALE_USER_ID`.
    fn service_sd(&mut self, sd: Rc<ServiceSd>) {
        self.push(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { sd: sd.blob() },
            },
        );
        self.service_sd = Some(sd);
    }

    fn flags_none_set(&mut self, flags: u32) {
        self.push(
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_NONE_SET,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: flags },
            },
        );
    }

    fn icmp_type(&mut self, kind: u16) {
        // In WFP, FWPM_CONDITION_ICMP_TYPE is an alias for FWPM_CONDITION_IP_LOCAL_PORT.
        self.push(
            FWPM_CONDITION_IP_LOCAL_PORT,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: kind },
            },
        );
    }

    fn ip_protocol(&mut self, protocol: u8) {
        self.push(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
            },
        );
    }

    /// Restricts the filter to loopback traffic.
    fn loopback_only(&mut self) {
        self.push(
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_ALL_SET,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        );
    }

    fn address(&mut self, field_key: GUID, matcher: &AddressMatcher) {
        let (value, match_type) = match *matcher {
            AddressMatcher::V4Mask { addr, mask } => (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: push_box(
                            &mut self.backing.v4_masks,
                            FWP_V4_ADDR_AND_MASK {
                                addr: u32::from(addr),
                                mask: u32::from(mask),
                            },
                        ),
                    },
                },
                FWP_MATCH_EQUAL,
            ),
            AddressMatcher::V4Range { low, high } => (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        rangeValue: push_box(
                            &mut self.backing.ranges,
                            FWP_RANGE0 {
                                valueLow: uint32_value(u32::from(low)),
                                valueHigh: uint32_value(u32::from(high)),
                            },
                        ),
                    },
                },
                FWP_MATCH_RANGE,
            ),
            AddressMatcher::V6Prefix { addr, prefix_len } => (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: push_box(
                            &mut self.backing.v6_masks,
                            FWP_V6_ADDR_AND_MASK {
                                addr: addr.octets(),
                                prefixLength: prefix_len,
                            },
                        ),
                    },
                },
                FWP_MATCH_EQUAL,
            ),
            AddressMatcher::V6Range { low, high } => (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        rangeValue: push_box(
                            &mut self.backing.ranges,
                            FWP_RANGE0 {
                                valueLow: byte_array16_value(push_box(
                                    &mut self.backing.v6_addrs,
                                    FWP_BYTE_ARRAY16 {
                                        byteArray16: low.octets(),
                                    },
                                )),
                                valueHigh: byte_array16_value(push_box(
                                    &mut self.backing.v6_addrs,
                                    FWP_BYTE_ARRAY16 {
                                        byteArray16: high.octets(),
                                    },
                                )),
                            },
                        ),
                    },
                },
                FWP_MATCH_RANGE,
            ),
        };
        self.push(field_key, match_type, value);
    }

    fn port(&mut self, field_key: GUID, port: PortRange) {
        let (value, match_type) = if port.low == port.high {
            (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port.low },
                },
                FWP_MATCH_EQUAL,
            )
        } else {
            (
                FWP_CONDITION_VALUE0 {
                    r#type: FWP_RANGE_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        rangeValue: push_box(
                            &mut self.backing.ranges,
                            FWP_RANGE0 {
                                valueLow: uint16_value(port.low),
                                valueHigh: uint16_value(port.high),
                            },
                        ),
                    },
                },
                FWP_MATCH_RANGE,
            )
        };
        self.push(field_key, match_type, value);
    }
}

fn push_box<T>(list: &mut Vec<Box<T>>, value: T) -> *mut T {
    list.push(Box::new(value));
    list.last_mut().unwrap().as_mut()
}

fn uint32_value(value: u32) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT32,
        Anonymous: FWP_VALUE0_0 { uint32: value },
    }
}

fn uint16_value(value: u16) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: value },
    }
}

fn byte_array16_value(ptr: *mut FWP_BYTE_ARRAY16) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_BYTE_ARRAY16_TYPE,
        Anonymous: FWP_VALUE0_0 { byteArray16: ptr },
    }
}

/// Address family of a rule, decided by the addresses it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

fn family_of(matcher: &AddressMatcher) -> Family {
    match matcher {
        AddressMatcher::V4Mask { .. } | AddressMatcher::V4Range { .. } => Family::V4,
        AddressMatcher::V6Prefix { .. } | AddressMatcher::V6Range { .. } => Family::V6,
    }
}

/// Checks that a rule can be expressed as WFP filters and returns the address families
/// it covers.
///
/// WFP validates conditions per layer and refuses the whole set otherwise, so a rule
/// that mixes families or puts ports on ICMP has to be rejected before anything is added.
pub(crate) fn rule_families(
    rule: &CustomRule,
    remote: &[ParsedEndpoint],
    local: &[ParsedEndpoint],
) -> Result<Vec<Family>> {
    let reject = |problem: RuleProblem| {
        Err(FwError::RuleInapplicable {
            name: rule.name.clone(),
            problem,
        })
    };
    let endpoints = remote.iter().chain(local);

    if endpoints.clone().any(|endpoint| endpoint.port.is_some())
        && matches!(rule.protocol, Protocol::Icmp | Protocol::IcmpV6)
    {
        return reject(RuleProblem::IcmpWithPorts);
    }

    let families: Vec<Family> = endpoints
        .clone()
        .filter_map(|endpoint| endpoint.addr.as_ref())
        .map(family_of)
        .collect();
    let has_v4 = families.contains(&Family::V4);
    let has_v6 = families.contains(&Family::V6);

    match rule.protocol {
        Protocol::Icmp if has_v6 => reject(RuleProblem::IcmpWithIpv6),
        Protocol::IcmpV6 if has_v4 => reject(RuleProblem::IcmpV6WithIpv4),
        Protocol::Icmp => Ok(vec![Family::V4]),
        Protocol::IcmpV6 => Ok(vec![Family::V6]),
        Protocol::Any | Protocol::Tcp | Protocol::Udp => match (has_v4, has_v6) {
            (true, true) => reject(RuleProblem::MixedAddressFamilies),
            (true, false) => Ok(vec![Family::V4]),
            (false, true) => Ok(vec![Family::V6]),
            (false, false) => Ok(vec![Family::V4, Family::V6]),
        },
    }
}

/// Authorization layers a rule filter must be added to.
fn layers_for(direction: RuleDirection, family: Family) -> &'static [GUID] {
    static OUT_V4: [GUID; 1] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4];
    static OUT_V6: [GUID; 1] = [FWPM_LAYER_ALE_AUTH_CONNECT_V6];
    static IN_V4: [GUID; 1] = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4];
    static IN_V6: [GUID; 1] = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];
    static BOTH_V4: [GUID; 2] = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    ];
    static BOTH_V6: [GUID; 2] = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ];
    match (direction, family) {
        (RuleDirection::Outbound, Family::V4) => &OUT_V4,
        (RuleDirection::Outbound, Family::V6) => &OUT_V6,
        (RuleDirection::Inbound, Family::V4) => &IN_V4,
        (RuleDirection::Inbound, Family::V6) => &IN_V6,
        (RuleDirection::Both, Family::V4) => &BOTH_V4,
        (RuleDirection::Both, Family::V6) => &BOTH_V6,
    }
}

fn rule_weight(rule: &CustomRule) -> u8 {
    if rule.is_system {
        WEIGHT_SYSTEM_RULE
    } else if rule.action == RuleAction::Block {
        WEIGHT_USER_BLOCK
    } else {
        WEIGHT_USER_ALLOW
    }
}

/// Every layer where a connection is authorized or accepted.
fn all_layers() -> impl Iterator<Item = GUID> {
    CONNECT_LAYERS.into_iter().chain(RECV_ACCEPT_LAYERS)
}

/// Filters allowing loopback traffic.
fn loopback_filters() -> Vec<CompiledFilter> {
    all_layers()
        .map(|layer| {
            let mut filter = CompiledFilter::new(
                "Allow loopback",
                layer,
                RuleAction::Allow,
                WEIGHT_IMPORTANT,
                true,
            );
            filter.loopback_only();
            filter
        })
        .collect()
}

/// Filters allowing ICMPv6, without which IPv6 neighbor discovery stops working.
fn icmpv6_filters() -> Vec<CompiledFilter> {
    [
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ]
    .into_iter()
    .map(|layer| {
        let mut filter = CompiledFilter::new(
            "Allow ICMPv6",
            layer,
            RuleAction::Allow,
            WEIGHT_IMPORTANT,
            true,
        );
        filter.ip_protocol(58);
        filter
    })
    .collect()
}

/// Filters allowing or blocking one application.
fn app_filters(display_name: &str, app_id: Rc<AppId>, action: RuleAction) -> Vec<CompiledFilter> {
    let weight = if action == RuleAction::Block {
        WEIGHT_USER_BLOCK
    } else {
        WEIGHT_APP_ALLOW
    };
    let verb = match action {
        RuleAction::Allow => "Allow",
        RuleAction::Block => "Block",
    };
    all_layers()
        .map(|layer| {
            let mut filter = CompiledFilter::new(
                format!("{verb} app: {display_name}"),
                layer,
                action,
                weight,
                action == RuleAction::Block,
            );
            filter.app_id(app_id.clone());
            filter
        })
        .collect()
}

/// Stealth-mode filters preventing UDP and TCP port scanning (inspired by simplewall).
fn stealth_filters() -> Vec<CompiledFilter> {
    let loopback_flags =
        FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;

    // 1. Block outbound ICMP Destination Unreachable (type 3 for IPv4, type 1 for IPv6)
    let mut icmp4 = CompiledFilter::new(
        "Stealth: block ICMPv4 unreachable",
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        RuleAction::Block,
        WEIGHT_HIGHEST,
        true,
    );
    icmp4.flags_none_set(loopback_flags);
    icmp4.icmp_type(3);

    let mut icmp6 = CompiledFilter::new(
        "Stealth: block ICMPv6 unreachable",
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
        RuleAction::Block,
        WEIGHT_HIGHEST,
        true,
    );
    icmp6.flags_none_set(loopback_flags);
    icmp6.icmp_type(1);

    // 2. Silent-drop unsolicited inbound TCP/UDP instead of sending TCP RST
    let tcp_flags = loopback_flags | FWP_CONDITION_FLAG_IS_IPSEC_SECURED;

    let mut rst4 = CompiledFilter::new(
        "Stealth: silent drop IPv4",
        FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
        RuleAction::Block,
        WEIGHT_HIGHEST,
        true,
    );
    rst4.callout = Some(FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP);
    rst4.flags_none_set(tcp_flags);

    let mut rst6 = CompiledFilter::new(
        "Stealth: silent drop IPv6",
        FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
        RuleAction::Block,
        WEIGHT_HIGHEST,
        true,
    );
    rst6.callout = Some(FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP);
    rst6.flags_none_set(tcp_flags);

    vec![icmp4, icmp6, rst4, rst6]
}

/// Boot-time filters protecting the host before the user logs in.
fn boottime_filters() -> Vec<CompiledFilter> {
    let layers = [
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
    ];
    let mut out = Vec::with_capacity(layers.len() * 2);
    for layer in layers {
        let mut allow_lo = CompiledFilter::new(
            "Boottime: allow loopback",
            layer,
            RuleAction::Allow,
            WEIGHT_IMPORTANT,
            true,
        );
        allow_lo.boottime = true;
        allow_lo.loopback_only();
        out.push(allow_lo);

        let mut block_all = CompiledFilter::new(
            "Boottime: default block",
            layer,
            RuleAction::Block,
            WEIGHT_FALLBACK,
            true,
        );
        block_all.boottime = true;
        out.push(block_all);
    }
    out
}

/// Name prefix of the catch-all filters. A connection one of them blocked was
/// blocked by the default policy, not by a rule: that is what the block popup is about.
pub const DEFAULT_POLICY_FILTER_PREFIX: &str = "Default ";

/// The catch-all deciding the firewall mode.
/// When `stealth` is enabled, inbound connections are blocked by default even in Blacklist mode.
fn fallback_filters(mode: FirewallMode, stealth: bool) -> Vec<CompiledFilter> {
    let mut out = Vec::with_capacity(4);
    for layer in CONNECT_LAYERS {
        let (action, name) = match mode {
            FirewallMode::Whitelist => (RuleAction::Block, "block (whitelist)"),
            FirewallMode::Blacklist => (RuleAction::Allow, "allow (blacklist)"),
        };
        out.push(CompiledFilter::new(
            format!("{DEFAULT_POLICY_FILTER_PREFIX}{name}"),
            layer,
            action,
            WEIGHT_FALLBACK,
            action == RuleAction::Block,
        ));
    }
    for layer in RECV_ACCEPT_LAYERS {
        let (action, name) = match (mode, stealth) {
            (FirewallMode::Whitelist, _) => (RuleAction::Block, "block (whitelist)"),
            (FirewallMode::Blacklist, true) => (RuleAction::Block, "block inbound (stealth)"),
            (FirewallMode::Blacklist, false) => (RuleAction::Allow, "allow (blacklist)"),
        };
        out.push(CompiledFilter::new(
            format!("{DEFAULT_POLICY_FILTER_PREFIX}{name}"),
            layer,
            action,
            WEIGHT_FALLBACK,
            action == RuleAction::Block,
        ));
    }
    out
}

/// Parses one side of a rule; an empty expression means "no constraint".
fn parse_side(rule: &CustomRule, expr: &str) -> Result<Vec<ParsedEndpoint>> {
    if expr.trim().is_empty() {
        return Ok(Vec::new());
    }
    parse_rule_endpoints(expr).map_err(|e| FwError::RuleInapplicable {
        name: rule.name.clone(),
        problem: RuleProblem::InvalidExpression(e.to_string()),
    })
}

/// Checks that a rule can be applied. To be used before storing it: the compilation
/// runs the same checks, but only once the firewall is applied.
pub fn validate_rule(rule: &CustomRule) -> Result<()> {
    let remote = parse_side(rule, &rule.remote)?;
    let local = parse_side(rule, &rule.local)?;
    rule_families(rule, &remote, &local).map(|_| ())
}

pub(crate) fn compile_rule(
    rule: &CustomRule,
    apps: &[Rc<AppId>],
    services: &[Rc<ServiceSd>],
) -> Result<Vec<CompiledFilter>> {
    let any_endpoint = || ParsedEndpoint {
        addr: None,
        port: None,
    };
    let remote = parse_side(rule, &rule.remote)?;
    let remote = if remote.is_empty() {
        vec![any_endpoint()]
    } else {
        remote
    };
    let local = parse_side(rule, &rule.local)?;
    let local = if local.is_empty() {
        vec![any_endpoint()]
    } else {
        local
    };
    let families = rule_families(rule, &remote, &local)?;

    enum Target {
        Any,
        App(Rc<AppId>),
        Service(Rc<ServiceSd>),
    }

    let mut targets: Vec<Target> = Vec::new();
    for app in apps {
        targets.push(Target::App(app.clone()));
    }
    for sd in services {
        targets.push(Target::Service(sd.clone()));
    }
    if targets.is_empty() {
        targets.push(Target::Any);
    }

    let weight = rule_weight(rule);

    let mut filters = Vec::new();
    for target in &targets {
        for rem in &remote {
            for loc in &local {
                for family in &families {
                    for layer in layers_for(rule.direction, *family) {
                        let mut filter = CompiledFilter::new(
                            rule.name.clone(),
                            *layer,
                            rule.action,
                            weight,
                            rule.action == RuleAction::Block,
                        );
                        match target {
                            Target::Any => {}
                            Target::App(app) => filter.app_id(app.clone()),
                            Target::Service(sd) => filter.service_sd(sd.clone()),
                        }
                        if let Some(protocol) = rule.protocol.ip_proto_number() {
                            filter.ip_protocol(protocol);
                        }
                        if let Some(matcher) = &rem.addr {
                            filter.address(FWPM_CONDITION_IP_REMOTE_ADDRESS, matcher);
                        }
                        if let Some(port) = rem.port {
                            filter.port(FWPM_CONDITION_IP_REMOTE_PORT, port);
                        }
                        if let Some(matcher) = &loc.addr {
                            filter.address(FWPM_CONDITION_IP_LOCAL_ADDRESS, matcher);
                        }
                        if let Some(port) = loc.port {
                            filter.port(FWPM_CONDITION_IP_LOCAL_PORT, port);
                        }
                        filters.push(filter);
                    }
                }
            }
        }
    }
    Ok(filters)
}

/// Compiles the whole configuration.
///
/// Entries that cannot be resolved (unknown executable path, ...) are reported in the
/// warnings instead of preventing the firewall from being applied; an invalid rule,
/// on the other hand, is an error.
pub(crate) fn compile_config(
    config: &FirewallConfig,
) -> Result<(Vec<CompiledFilter>, Vec<String>)> {
    let mut filters = Vec::new();
    let mut warnings = Vec::new();

    if config.allow_loopback {
        filters.extend(loopback_filters());
    }
    if config.allow_ipv6_essential {
        filters.extend(icmpv6_filters());
    }
    if config.stealth_mode {
        filters.extend(stealth_filters());
    }
    if config.boottime_filters && !config.temporary_filters {
        filters.extend(boottime_filters());
    }

    for app in config.apps.iter().filter(|app| app.enabled) {
        match AppId::from_path(&app.path) {
            Ok(app_id) => {
                let name = if app.display_name.is_empty() {
                    file_name_of(&app.path)
                } else {
                    app.display_name.clone()
                };
                filters.extend(app_filters(&name, Rc::new(app_id), app.action));
            }
            Err(e) => warnings.push(format!("{}: {e}", app.path)),
        }
    }

    for rule in config.rules.iter().filter(|rule| rule.enabled) {
        let mut app_ids: Vec<Rc<AppId>> = Vec::new();
        for path in &rule.apps {
            match AppId::from_path(path) {
                Ok(app_id) => app_ids.push(Rc::new(app_id)),
                Err(e) => warnings.push(format!("{} (rule \"{}\"): {e}", path, rule.name)),
            }
        }
        let mut service_sds: Vec<Rc<ServiceSd>> = Vec::new();
        for svc in &rule.services {
            match ServiceSd::from_service_name(svc) {
                Ok(sd) => service_sds.push(Rc::new(sd)),
                Err(e) => warnings.push(format!("service {} (rule \"{}\"): {e}", svc, rule.name)),
            }
        }
        let has_declared_targets = !rule.apps.is_empty() || !rule.services.is_empty();
        if has_declared_targets && app_ids.is_empty() && service_sds.is_empty() {
            return Err(FwError::RuleInapplicable {
                name: rule.name.clone(),
                problem: RuleProblem::NoResolvableApps,
            });
        }
        filters.extend(compile_rule(rule, &app_ids, &service_sds)?);
    }

    filters.extend(fallback_filters(config.mode, config.stealth_mode));
    Ok((filters, warnings))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn rule(protocol: Protocol, remote: &str, local: &str) -> CustomRule {
        CustomRule {
            id: Uuid::nil(),
            name: "test".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Both,
            protocol,
            remote: remote.into(),
            local: local.into(),
            apps: Vec::new(),
            services: Vec::new(),
            is_system: false,
        }
    }

    fn families(protocol: Protocol, remote: &str, local: &str) -> Result<Vec<Family>> {
        let rule = rule(protocol, remote, local);
        let remote = parse_rule_endpoints(remote).unwrap();
        let local = parse_rule_endpoints(local).unwrap();
        rule_families(&rule, &remote, &local)
    }

    fn ok_families(protocol: Protocol, remote: &str, local: &str) -> Vec<Family> {
        families(protocol, remote, local).unwrap()
    }

    #[test]
    fn rule_without_address_covers_both_families() {
        assert_eq!(
            ok_families(Protocol::Tcp, "443", ""),
            vec![Family::V4, Family::V6]
        );
    }

    #[test]
    fn rule_address_decides_the_family() {
        assert_eq!(
            ok_families(Protocol::Any, "192.168.0.0/16", ""),
            vec![Family::V4]
        );
        assert_eq!(
            ok_families(Protocol::Udp, "fe80::/10", "::1"),
            vec![Family::V6]
        );
    }

    #[test]
    fn rule_mixing_families_is_rejected() {
        assert!(families(Protocol::Tcp, "10.0.0.1", "fc00::1").is_err());
    }

    #[test]
    fn icmp_rules_follow_their_family_and_take_no_port() {
        assert_eq!(ok_families(Protocol::Icmp, "", ""), vec![Family::V4]);
        assert_eq!(ok_families(Protocol::IcmpV6, "", ""), vec![Family::V6]);
        assert!(families(Protocol::Icmp, "fc00::1", "").is_err());
        assert!(families(Protocol::IcmpV6, "10.0.0.1", "").is_err());
        assert!(families(Protocol::Icmp, "", "8").is_err());
    }

    #[test]
    fn layers_follow_direction_and_family() {
        assert_eq!(
            layers_for(RuleDirection::Outbound, Family::V4),
            &[FWPM_LAYER_ALE_AUTH_CONNECT_V4]
        );
        assert_eq!(
            layers_for(RuleDirection::Inbound, Family::V6),
            &[FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6]
        );
        assert_eq!(
            layers_for(RuleDirection::Both, Family::V4),
            &[
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
            ]
        );
    }

    #[test]
    fn port_only_rule_compiles_one_filter_per_layer_and_family() {
        let filters = compile_rule(&rule(Protocol::Udp, "53", ""), &[], &[]).unwrap();
        assert_eq!(filters.len(), 4); // both directions, both families
        assert!(filters.iter().all(|filter| filter.condition_count() == 2)); // protocol + port
    }

    #[test]
    fn address_rule_expands_each_endpoint() {
        let filters =
            compile_rule(&rule(Protocol::Tcp, "10.0.0.1; 10.0.0.2:443", ""), &[], &[]).unwrap();
        assert_eq!(filters.len(), 4); // 2 endpoints x (connect + receive/accept)
    }

    #[test]
    fn blocks_are_hard_and_allows_are_not() {
        let filters = compile_rule(&rule(Protocol::Tcp, "10.0.0.1", ""), &[], &[]).unwrap();
        assert!(filters.iter().all(|filter| !filter.hard));

        let mut block = rule(Protocol::Tcp, "10.0.0.1", "");
        block.action = RuleAction::Block;
        let filters = compile_rule(&block, &[], &[]).unwrap();
        assert!(filters.iter().all(|filter| filter.hard));
    }

    #[test]
    fn stealth_and_boottime_filters_compile_expected_counts() {
        let stealth = stealth_filters();
        assert_eq!(stealth.len(), 4);
        assert_eq!(stealth.iter().filter(|f| f.callout.is_some()).count(), 2);

        let boot = boottime_filters();
        assert_eq!(boot.len(), 12);
        assert!(boot.iter().all(|f| f.boottime));

        let fb = fallback_filters(FirewallMode::Blacklist, true);
        assert_eq!(fb.iter().filter(|f| f.action == RuleAction::Block).count(), 2);
        assert_eq!(fb.iter().filter(|f| f.action == RuleAction::Allow).count(), 2);
    }

    #[test]
    fn service_sd_resolves_dnscache() {
        let sd = ServiceSd::from_service_name("Dnscache").unwrap();
        assert!(!sd.blob().is_null());
    }

    #[test]
    fn system_rules_outweigh_no_user_rule() {
        let mut system = rule(Protocol::Udp, "67-68", "67-68");
        system.is_system = true;
        assert_eq!(rule_weight(&system), WEIGHT_SYSTEM_RULE);
        assert_eq!(rule_weight(&rule(Protocol::Udp, "", "")), WEIGHT_USER_ALLOW);
    }

    #[test]
    fn validation_accepts_what_compiles_and_rejects_the_rest() {
        assert!(validate_rule(&rule(Protocol::Tcp, "10.0.0.0/8; 443", "")).is_ok());
        assert!(validate_rule(&rule(Protocol::Tcp, "10.0.0.0/8; 443", "1.2.3.4")).is_ok());
        assert!(validate_rule(&rule(Protocol::Icmp, "", "")).is_ok());

        let rejected = [
            rule(Protocol::Icmp, "", "8"),
            rule(Protocol::IcmpV6, "10.0.0.1", ""),
            rule(Protocol::Tcp, "10.0.0.1", "fc00::1"),
            rule(Protocol::Udp, "not-an-address", ""),
        ];
        for invalid in rejected {
            let error = validate_rule(&invalid).unwrap_err();
            assert!(
                error.to_string().contains("Rule 'test' cannot be applied"),
                "{error}"
            );
        }
    }
}
