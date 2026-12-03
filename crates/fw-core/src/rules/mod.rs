pub mod parser;

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    /// Block all connections by default; only explicitly allowed apps/rules pass.
    #[default]
    Whitelist,
    /// Allow all connections by default; only explicitly blocked apps/rules are dropped.
    Blacklist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDirection {
    #[default]
    Outbound,
    Inbound,
    Both,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
}

impl Protocol {
    pub fn ip_proto_number(self) -> Option<u8> {
        match self {
            Self::Any => None,
            Self::Tcp => Some(6),
            Self::Udp => Some(17),
            Self::Icmp => Some(1),
            Self::IcmpV6 => Some(58),
        }
    }

    pub fn from_ip_proto(num: u8) -> &'static str {
        match num {
            1 => "ICMP",
            6 => "TCP",
            17 => "UDP",
            58 => "ICMPv6",
            _ => "OTHER",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    pub path: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: RuleAction,
    #[serde(default)]
    pub comment: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: RuleAction,
    #[serde(default)]
    pub direction: RuleDirection,
    #[serde(default)]
    pub protocol: Protocol,
    /// Semicolon-separated remote endpoints (e.g. `192.168.1.0/24; 8.8.8.8:53; 443`).
    #[serde(default)]
    pub remote: String,
    /// Semicolon-separated local endpoints/ports (e.g. `53; 67-68`).
    #[serde(default)]
    pub local: String,
    /// Empty = global rule; non-empty = restricted to these executable paths.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Windows service short names (e.g. `wuauserv`, `Dnscache`) matched via
    /// `FWPM_CONDITION_ALE_USER_ID` using `NT SERVICE\<name>` SIDs.
    #[serde(default)]
    pub services: Vec<String>,
    /// Built-in system rule (cannot be deleted, only toggled).
    #[serde(default)]
    pub is_system: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressMatcher {
    V4Mask { addr: Ipv4Addr, mask: Ipv4Addr },
    V4Range { low: Ipv4Addr, high: Ipv4Addr },
    V6Prefix { addr: Ipv6Addr, prefix_len: u8 },
    V6Range { low: Ipv6Addr, high: Ipv6Addr },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub low: u16,
    pub high: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub addr: Option<AddressMatcher>,
    pub port: Option<PortRange>,
}
