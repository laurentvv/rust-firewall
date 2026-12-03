//! Import of simplewall `profile.xml` files and plain-text IP/CIDR blocklists.

use std::fs;
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::Reader;
use uuid::Uuid;

use crate::config::FirewallConfig;
use crate::error::{FwError, Result};
use crate::path_util::{file_name_of, normalize_path};
use crate::rules::parser::parse_rule_endpoints;
use crate::rules::{AppEntry, CustomRule, Protocol, RuleAction, RuleDirection};
use crate::wfp::validate_rule;

/// Summary of an import operation.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ImportReport {
    pub apps_added: usize,
    pub apps_updated: usize,
    pub rules_added: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

/// Imports a plain-XML simplewall `profile.xml` into `config` (merging without duplicates).
pub fn import_simplewall_xml(path: &Path, config: &mut FirewallConfig) -> Result<ImportReport> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"SWC") {
        return Err(FwError::Other(
            "This simplewall profile is compressed or encrypted (SWC header). Export it as plain XML in simplewall first.".into(),
        ));
    }
    let xml = String::from_utf8(bytes)
        .map_err(|_| FwError::Other("Profile file is not valid UTF-8 XML".into()))?;
    import_simplewall_xml_str(&xml, config)
}

pub fn import_simplewall_xml_str(xml: &str, config: &mut FirewallConfig) -> Result<ImportReport> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Apps,
        RulesCustom,
        RulesBlocklist,
    }

    let mut section = Section::None;
    let mut report = ImportReport::default();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match tag.as_str() {
                    "apps" => section = Section::Apps,
                    "rules_custom" => section = Section::RulesCustom,
                    "rules_blocklist" => section = Section::RulesBlocklist,
                    "item" => handle_item(&e, section, config, &mut report),
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                if e.name().as_ref() == b"item" {
                    handle_item(&e, section, config, &mut report);
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if matches!(tag.as_str(), "apps" | "rules_custom" | "rules_blocklist") {
                    section = Section::None;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(FwError::Other(format!("XML parse error: {e}")));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(report)
}

fn handle_item(
    e: &quick_xml::events::BytesStart<'_>,
    section: impl Copy + PartialEq + std::fmt::Debug,
    config: &mut FirewallConfig,
    report: &mut ImportReport,
) {
    // Helper closure below; we dispatch by matching the Debug name to keep the enum local.
    let kind = format!("{section:?}");
    let attrs = collect_attrs(e);
    match kind.as_str() {
        "Apps" => import_app_item(&attrs, config, report),
        "RulesCustom" => import_rule_item(&attrs, false, config, report),
        "RulesBlocklist" => import_rule_item(&attrs, true, config, report),
        _ => {}
    }
}

fn collect_attrs(e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for attr in e.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
        if let Ok(val) = attr.unescape_value() {
            out.push((key, val.into_owned()));
        }
    }
    out
}

fn get_attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn expand_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    for var in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LocalAppData",
        "AppData",
        "UserProfile",
    ] {
        if let Ok(val) = std::env::var(var) {
            let needle = format!("%{var}%");
            // Case-insensitive replacement
            let lower = out.to_lowercase();
            let needle_lower = needle.to_lowercase();
            if let Some(pos) = lower.find(&needle_lower) {
                out.replace_range(pos..pos + needle.len(), &val);
            }
        }
    }
    out
}

fn import_app_item(
    attrs: &[(String, String)],
    config: &mut FirewallConfig,
    report: &mut ImportReport,
) {
    let Some(raw_path) = get_attr(attrs, "path") else {
        report.skipped += 1;
        return;
    };
    let path = expand_env_vars(raw_path.trim());
    // Skip pseudo-entries that are not file paths (e.g. "System", UWP SIDs, service names).
    if !path.contains('\\') && !path.contains('/') {
        report.skipped += 1;
        return;
    }
    let enabled = get_attr(attrs, "is_enabled").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let comment = get_attr(attrs, "comment").unwrap_or("").to_string();
    let norm = normalize_path(&path);

    if let Some(existing) = config
        .apps
        .iter_mut()
        .find(|a| normalize_path(&a.path) == norm)
    {
        existing.enabled = enabled;
        existing.action = RuleAction::Allow;
        if !comment.is_empty() {
            existing.comment = comment;
        }
        report.apps_updated += 1;
    } else {
        config.apps.push(AppEntry {
            display_name: file_name_of(&path),
            path,
            enabled,
            action: RuleAction::Allow,
            comment,
        });
        report.apps_added += 1;
    }
}

fn import_rule_item(
    attrs: &[(String, String)],
    force_block: bool,
    config: &mut FirewallConfig,
    report: &mut ImportReport,
) {
    let Some(name) = get_attr(attrs, "name") else {
        report.skipped += 1;
        return;
    };
    let remote = get_attr(attrs, "rule").unwrap_or("").trim().to_string();
    let local = get_attr(attrs, "rule_local").unwrap_or("").trim().to_string();
    let is_block = force_block
        || get_attr(attrs, "is_block").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let enabled = get_attr(attrs, "is_enabled").is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let direction = match get_attr(attrs, "dir").unwrap_or("0") {
        "1" => RuleDirection::Inbound,
        "2" => RuleDirection::Both,
        _ => RuleDirection::Outbound,
    };

    let protocol = match get_attr(attrs, "protocol").unwrap_or("0") {
        "0" => Protocol::Any,
        "1" => Protocol::Icmp,
        "6" => Protocol::Tcp,
        "17" => Protocol::Udp,
        "58" => Protocol::IcmpV6,
        other => {
            report
                .warnings
                .push(crate::i18n::tr_args(
                    "Rule \"{}\" skipped: unsupported protocol ({})",
                    "Règle « {} » ignorée : protocole non supporté ({})",
                    &[&name, &other],
                ));
            report.skipped += 1;
            return;
        }
    };

    let mut apps = Vec::new();
    let mut services = Vec::new();
    if let Some(raw_apps) = get_attr(attrs, "apps") {
        for part in raw_apps.split('|').map(str::trim).filter(|s| !s.is_empty()) {
            let expanded = expand_env_vars(part);
            if expanded.contains('\\') || expanded.contains('/') {
                apps.push(expanded);
            } else if !expanded.starts_with("S-1-") && !expanded.eq_ignore_ascii_case("System") {
                services.push(expanded);
            }
        }
    }

    let rule = CustomRule {
        id: Uuid::new_v4(),
        name: name.to_string(),
        enabled,
        action: if is_block {
            RuleAction::Block
        } else {
            RuleAction::Allow
        },
        direction,
        protocol,
        remote,
        local,
        apps,
        services,
        is_system: false,
    };

    if let Err(e) = validate_rule(&rule) {
        report
            .warnings
            .push(crate::i18n::tr_args(
                "Rule \"{}\" skipped: {}",
                "Règle « {} » ignorée : {}",
                &[&name, &e.display_localized()],
            ));
        report.skipped += 1;
        return;
    }

    if !config
        .rules
        .iter()
        .any(|r| r.name.eq_ignore_ascii_case(&rule.name) && r.remote == rule.remote)
    {
        config.rules.push(rule);
        report.rules_added += 1;
    } else {
        report.skipped += 1;
    }
}

/// Imports a plain-text IP/CIDR blocklist (one entry per line, `#`/`;`/`//` comments).
/// Valid entries are grouped into `Block` rules (up to 16 entries per rule).
pub fn import_blocklist_file(
    path: &Path,
    list_name: &str,
    config: &mut FirewallConfig,
) -> Result<ImportReport> {
    let text = fs::read_to_string(path)?;
    Ok(import_blocklist_str(&text, list_name, config))
}

pub fn import_blocklist_str(
    text: &str,
    list_name: &str,
    config: &mut FirewallConfig,
) -> ImportReport {
    let mut report = ImportReport::default();
    let mut v4_entries = Vec::new();
    let mut v6_entries = Vec::new();
    // Editors and PowerShell write a byte-order mark that is not whitespace.
    let text = text.trim_start_matches('\u{feff}');

    for raw in text.lines() {
        let line = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split("//")
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        match parse_rule_endpoints(line) {
            Ok(eps) if eps.len() == 1 => {
                if line.contains(':') && !line.contains('.') {
                    v6_entries.push(line.to_string());
                } else {
                    v4_entries.push(line.to_string());
                }
            }
            _ => {
                report.skipped += 1;
            }
        }
    }

    const CHUNK_SIZE: usize = 16;
    for (suffix, entries) in [("IPv4", v4_entries), ("IPv6", v6_entries)] {
        for (idx, chunk) in entries.chunks(CHUNK_SIZE).enumerate() {
            let name = if entries.len() <= CHUNK_SIZE {
                format!("{list_name} ({suffix})")
            } else {
                format!("{list_name} ({suffix} #{})", idx + 1)
            };
            config.rules.push(CustomRule {
                id: Uuid::new_v4(),
                name,
                enabled: true,
                action: RuleAction::Block,
                direction: RuleDirection::Both,
                protocol: Protocol::Any,
                remote: chunk.join("; "),
                local: String::new(),
                apps: Vec::new(),
                services: Vec::new(),
                is_system: false,
            });
            report.rules_added += 1;
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_simplewall_xml_apps_and_rules() {
        let xml = r#"<?xml version="1.0" ?>
        <root version="6" type="3" timestamp="1700000000">
            <apps>
                <item path="C:\Windows\System32\curl.exe" is_enabled="true" comment="CLI tool" />
                <item path="System" is_enabled="true" />
            </apps>
            <rules_custom>
                <item name="Block telemetry" rule="13.64.186.225; 20.42.65.88" dir="0" protocol="6" is_block="true" is_enabled="true" />
                <item name="Service rule" rule="443" dir="0" protocol="6" apps="wuauserv" is_enabled="false" />
            </rules_custom>
        </root>"#;

        let mut cfg = FirewallConfig::default();
        let before_rules = cfg.rules.len();
        let report = import_simplewall_xml_str(xml, &mut cfg).unwrap();

        assert_eq!(report.apps_added, 1);
        assert_eq!(report.rules_added, 2);
        assert_eq!(report.skipped, 1); // "System"
        assert_eq!(cfg.apps.len(), 1);
        assert_eq!(cfg.apps[0].comment, "CLI tool");
        assert_eq!(cfg.rules.len(), before_rules + 2);
        assert_eq!(cfg.rules[before_rules].action, RuleAction::Block);
        assert_eq!(cfg.rules[before_rules + 1].services, vec!["wuauserv"]);
    }

    #[test]
    fn imports_plain_text_blocklist_splitting_v4_and_v6() {
        let text = r#"
        # WindowsSpyBlocker sample
        13.64.186.225
        20.42.65.0/24
        not-valid-line
        2001:db8::/32
        "#;
        let mut cfg = FirewallConfig::default();
        let before = cfg.rules.len();
        let report = import_blocklist_str(text, "SpyBlocker", &mut cfg);

        assert_eq!(report.rules_added, 2);
        assert_eq!(report.skipped, 1);
        assert_eq!(cfg.rules.len(), before + 2);
        assert_eq!(cfg.rules[before].action, RuleAction::Block);
        assert!(cfg.rules[before].remote.contains("13.64.186.225"));
        assert!(cfg.rules[before + 1].remote.contains("2001:db8::/32"));
    }

    #[test]
    fn a_byte_order_mark_does_not_count_as_a_skipped_line() {
        let mut cfg = FirewallConfig::default();
        let report = import_blocklist_str("\u{feff}# list\n203.0.113.5\n", "Bom", &mut cfg);
        assert_eq!(report.skipped, 0);
        assert_eq!(report.rules_added, 1);
    }
}
