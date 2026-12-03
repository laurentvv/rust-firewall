use crate::error::Result;
use crate::path_util::{file_name_of, normalize_path};
use crate::rules::{AppEntry, CustomRule, FirewallMode, Protocol, RuleAction, RuleDirection};
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const CONFIG_FILE: &str = "config.toml";

/// Current version of the autostart set-up (see `FirewallConfig::autostart_setup`).
pub const AUTOSTART_SETUP_VERSION: u8 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    /// Interface language (English unless the user picked another one).
    #[serde(default)]
    pub language: crate::i18n::Language,
    #[serde(default)]
    pub mode: FirewallMode,
    /// When `true`, filters are installed without `FWPM_FILTER_FLAG_PERSISTENT`
    /// so Windows automatically clears them on reboot.
    #[serde(default)]
    pub temporary_filters: bool,
    /// When `true` (and not temporary), install `FWPM_FILTER_FLAG_BOOTTIME` filters
    /// to protect the host before the user logs in.
    #[serde(default)]
    pub boottime_filters: bool,
    /// Block unsolicited ICMP Destination Unreachable and silent-drop TCP RSTs
    /// (prevents port scanning, inspired by simplewall's stealth mode).
    #[serde(default)]
    pub stealth_mode: bool,
    #[serde(default = "default_true")]
    pub allow_loopback: bool,
    #[serde(default = "default_true")]
    pub allow_ipv6_essential: bool,
    #[serde(default = "default_true")]
    pub log_enabled: bool,
    #[serde(default)]
    pub log_allowed: bool,
    /// Persist network events to `firewall.log` next to `config.toml`.
    #[serde(default = "default_true")]
    pub log_to_file: bool,
    /// Show a popup window when an application not in the list is blocked by the
    /// default policy.
    #[serde(default = "default_true")]
    pub popup_on_block: bool,
    /// Version of the autostart set-up already done. The first launch registers the
    /// startup task; a user who turns it off afterwards is not overridden. The value is
    /// raised when a release has to register it again (0.1.1: the 0.1.0 installer removed
    /// the task when upgrading).
    #[serde(default)]
    pub autostart_setup: u8,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
    #[serde(default = "default_system_rules")]
    pub rules: Vec<CustomRule>,
}

fn default_true() -> bool {
    true
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            language: crate::i18n::Language::default(),
            mode: FirewallMode::Whitelist,
            temporary_filters: false,
            boottime_filters: false,
            stealth_mode: false,
            allow_loopback: true,
            allow_ipv6_essential: true,
            log_enabled: true,
            log_allowed: false,
            log_to_file: true,
            popup_on_block: true,
            autostart_setup: 0,
            apps: Vec::new(),
            rules: default_system_rules(),
        }
    }
}

fn svchost_path() -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    format!(r"{root}\System32\svchost.exe")
}

/// The rules every configuration knows about. They are identified by a fixed id,
/// so a configuration written by an older version can be completed.
pub fn default_system_rules() -> Vec<CustomRule> {
    /// Base of the ids of built-in rules: `...0001` is DHCP, `...0002` DNS, ...
    const SYSTEM_ID_BASE: u128 = 0x0000_0001_0000_4000_8000_0000_0000_0000;

    fn rule(
        index: u128,
        name: &str,
        enabled: bool,
        protocol: Protocol,
        direction: RuleDirection,
        remote: &str,
    ) -> CustomRule {
        CustomRule {
            id: Uuid::from_u128(SYSTEM_ID_BASE | index),
            name: name.into(),
            enabled,
            action: RuleAction::Allow,
            direction,
            protocol,
            remote: remote.into(),
            local: String::new(),
            apps: Vec::new(),
            services: Vec::new(),
            is_system: true,
        }
    }

    let svchost = svchost_path();

    vec![
        CustomRule {
            local: "67-68".into(),
            apps: vec![svchost.clone()],
            ..rule(
                1,
                "DHCP (IPv4)",
                true,
                Protocol::Udp,
                RuleDirection::Both,
                "67-68",
            )
        },
        rule(
            2,
            "DNS (UDP/TCP 53)",
            true,
            Protocol::Any,
            RuleDirection::Outbound,
            "53",
        ),
        rule(
            3,
            "Local network (RFC1918)",
            false,
            Protocol::Any,
            RuleDirection::Both,
            "10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16",
        ),
        CustomRule {
            apps: vec![svchost],
            ..rule(
                4,
                "NTP (UDP 123)",
                true,
                Protocol::Udp,
                RuleDirection::Outbound,
                "123",
            )
        },
        CustomRule {
            services: vec!["wuauserv".into()],
            ..rule(
                5,
                "Windows Update (wuauserv)",
                false,
                Protocol::Any,
                RuleDirection::Outbound,
                "",
            )
        },
    ]
}

impl FirewallConfig {
    /// `%APPDATA%\rust-firewall\config.toml`, or `config.toml` next to the executable
    /// when that file exists (portable mode).
    pub fn default_path() -> PathBuf {
        Self::portable_path().unwrap_or_else(Self::user_path)
    }

    fn portable_path() -> Option<PathBuf> {
        let path = std::env::current_exe().ok()?.parent()?.join(CONFIG_FILE);
        path.exists().then_some(path)
    }

    fn user_path() -> PathBuf {
        BaseDirs::new()
            .map(|dirs| dirs.data_dir().join("rust-firewall").join(CONFIG_FILE))
            .unwrap_or_else(|| PathBuf::from(CONFIG_FILE))
    }

    /// Loads the configuration, or returns the default one when the file does not exist.
    ///
    /// A file that cannot be parsed is an error on purpose: silently falling back to
    /// the default would let the next save wipe every application and rule of the user.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let mut config: Self = toml::from_str(&text)?;
                config.reconcile_system_rules();
                Ok(config)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Adds the built-in rules a configuration file does not know yet (written by an
    /// older version). They start disabled: a new rule must not open traffic on its own.
    fn reconcile_system_rules(&mut self) {
        for mut built_in in default_system_rules() {
            if !self.rules.iter().any(|rule| rule.id == built_in.id) {
                built_in.enabled = false;
                self.rules.push(built_in);
            }
        }
    }

    /// Saves atomically: the file is written next to its final location, then moved
    /// over it, so a crash never leaves a truncated configuration.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let temporary = path.with_extension("toml.tmp");
        fs::write(&temporary, text)?;
        fs::rename(&temporary, path)?;
        Ok(())
    }

    /// Copies an unreadable configuration file aside, so that saving over it never
    /// destroys what the user had. Returns the backup path.
    pub fn backup_unreadable(path: &Path) -> Result<PathBuf> {
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let backup = PathBuf::from(format!("{}.corrupt-{stamp}", path.display()));
        fs::copy(path, &backup)?;
        Ok(backup)
    }

    /// Adds or updates an application rule by path.
    pub fn set_app_action(&mut self, path: &str, action: RuleAction) {
        let norm = normalize_path(path);
        if let Some(existing) = self
            .apps
            .iter_mut()
            .find(|a| normalize_path(&a.path) == norm)
        {
            existing.action = action;
            existing.enabled = true;
            return;
        }
        self.apps.push(AppEntry {
            path: path.to_string(),
            display_name: file_name_of(path),
            enabled: true,
            action,
            comment: String::new(),
        });
    }

    pub fn remove_app(&mut self, path: &str) -> bool {
        let norm = normalize_path(path);
        let before = self.apps.len();
        self.apps.retain(|a| normalize_path(&a.path) != norm);
        self.apps.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip() {
        let mut cfg = FirewallConfig::default();
        cfg.set_app_action("C:\\Windows\\System32\\curl.exe", RuleAction::Allow);
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: FirewallConfig = toml::from_str(&s).unwrap();
        assert_eq!(parsed.mode, FirewallMode::Whitelist);
        assert_eq!(parsed.apps.len(), 1);
        assert_eq!(parsed.apps[0].display_name, "curl.exe");
    }

    #[test]
    fn system_rule_ids_are_unique() {
        let rules = default_system_rules();
        for (index, rule) in rules.iter().enumerate() {
            assert!(
                rules[..index].iter().all(|other| other.id != rule.id),
                "{}",
                rule.name
            );
        }
    }

    #[test]
    fn unknown_system_rules_are_added_disabled_and_known_ones_are_kept() {
        // A file written before the NTP rule existed, with the DNS rule switched off.
        let mut config: FirewallConfig = toml::from_str(
            r#"
            [[rules]]
            id = "00000001-0000-4000-8000-000000000002"
            name = "DNS (UDP/TCP 53)"
            enabled = false
            action = "allow"
            remote = "53"
            is_system = true
            "#,
        )
        .unwrap();
        config.reconcile_system_rules();

        assert_eq!(config.rules.len(), 5);
        let dns = config
            .rules
            .iter()
            .find(|rule| rule.name.starts_with("DNS"))
            .unwrap();
        assert!(!dns.enabled, "the user's choice is preserved");
        let ntp = config
            .rules
            .iter()
            .find(|rule| rule.name.starts_with("NTP"))
            .unwrap();
        assert!(!ntp.enabled, "a rule discovered on upgrade starts disabled");

        // Idempotent.
        config.reconcile_system_rules();
        assert_eq!(config.rules.len(), 5);
    }

    #[test]
    fn default_path_is_not_nested_twice() {
        // Only meaningful where the user profile can be located.
        if BaseDirs::new().is_none() {
            return;
        }
        let shown = FirewallConfig::user_path()
            .to_string_lossy()
            .replace('/', "\\");
        assert!(shown.ends_with("rust-firewall\\config.toml"), "{shown}");
        assert!(!shown.contains("rust-firewall\\rust-firewall"), "{shown}");
    }

    #[test]
    fn saving_replaces_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("rust-firewall-test-{}", Uuid::new_v4()));
        let path = dir.join("config.toml");
        fs::create_dir_all(&dir).unwrap();

        FirewallConfig::default().save(&path).unwrap();
        let config = FirewallConfig {
            temporary_filters: true,
            ..Default::default()
        };
        config.save(&path).unwrap();

        let reloaded = FirewallConfig::load(&path).unwrap();
        assert!(reloaded.temporary_filters);
        assert!(
            !dir.join("config.toml.tmp").exists(),
            "temporary file cleaned up"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}
