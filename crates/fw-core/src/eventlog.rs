//! Append-only journal of network events, with size-based rotation.
//!
//! The GUI and the CLI both keep events in memory only; this module writes them to
//! disk so the history survives a restart, and reads the tail back at startup.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::wfp::{EventSource, NetEvent, NetEventAction, NetEventDirection};

/// A log file is rotated once it passes this size.
const ROTATE_ABOVE_BYTES: u64 = 4 * 1024 * 1024;
/// The rotated file keeps this name, so at most one generation is kept.
const OLD_SUFFIX: &str = ".old";
/// How many lines of history the GUI shows again at startup.
pub const HISTORY_LINES: usize = 500;

/// The journal file that goes with a configuration file (`config.toml` -> `firewall.log`).
pub fn log_path_for(config_path: &Path) -> PathBuf {
    config_path.with_file_name("firewall.log")
}

/// A journal is just a path: the file is opened, appended and closed on every write.
/// Event bursts are rare and each write is one small line, so no handle is kept.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
}

impl EventLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one event, rotating first when the file has grown past the limit.
    /// Errors are reported but must not take the firewall down, so callers treat
    /// them as warnings.
    pub fn append(&self, event: &NetEvent) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        self.rotate_if_needed()?;
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", self.format(event))
    }

    /// A stable, machine-greppable format: everything fits on one line.
    fn format(&self, event: &NetEvent) -> String {
        let action = match event.action {
            NetEventAction::Blocked => "BLOCK",
            NetEventAction::Allowed => "ALLOW",
        };
        let direction = match event.direction {
            NetEventDirection::Outbound => "OUT",
            NetEventDirection::Inbound => "IN",
            NetEventDirection::Unknown => "???",
        };
        let source = match event.source {
            EventSource::Firewall => "rust-firewall",
            EventSource::External => "other",
        };
        let local = endpoint(event.local_addr, event.local_port);
        let remote = endpoint(event.remote_addr, event.remote_port);
        let app = if event.app_path.is_empty() {
            event.app_name.clone()
        } else {
            event.app_path.clone()
        };
        format!(
            "{} {action} {direction} {source} {} {local} -> {remote} {}",
            event.timestamp.format("%Y-%m-%dT%H:%M:%S%.3f"),
            event.protocol,
            app
        )
    }

    /// The last `limit` lines of the journal, oldest first. Missing file = no history.
    pub fn read_history(&self, limit: usize) -> Vec<String> {
        let Ok(file) = File::open(&self.path) else {
            return Vec::new();
        };
        let lines = BufReader::new(file).lines();
        let mut tail: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        for line in lines.map_while(std::result::Result::ok) {
            if tail.len() == limit {
                tail.pop_front();
            }
            tail.push_back(line);
        }
        tail.into_iter().collect()
    }

    fn rotate_if_needed(&self) -> std::io::Result<()> {
        let Ok(metadata) = std::fs::metadata(&self.path) else {
            return Ok(());
        };
        if metadata.len() <= ROTATE_ABOVE_BYTES {
            return Ok(());
        }
        let rotated = self.rotated_path();
        let _ = std::fs::remove_file(&rotated);
        std::fs::rename(&self.path, &rotated)
    }

    fn rotated_path(&self) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "firewall.log".into());
        name.push_str(OLD_SUFFIX);
        self.path.with_file_name(name)
    }
}

fn endpoint(addr: Option<std::net::IpAddr>, port: u16) -> String {
    match addr {
        Some(ip @ std::net::IpAddr::V6(_)) => format!("[{ip}]:{port}"),
        Some(ip) => format!("{ip}:{port}"),
        None => format!("-:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wfp::{EventSource, NetEventAction, NetEventDirection};
    use chrono::TimeZone;
    use std::net::{IpAddr, Ipv4Addr};

    fn event(direction: NetEventDirection) -> NetEvent {
        NetEvent {
            timestamp: chrono::Local
                .with_ymd_and_hms(2026, 12, 2, 21, 52, 58)
                .unwrap(),
            action: NetEventAction::Blocked,
            direction,
            source: EventSource::Firewall,
            protocol: "TCP",
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            local_port: 51515,
            remote_addr: Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            remote_port: 443,
            app_path: "C:\\Windows\\System32\\curl.exe".into(),
            app_name: "curl.exe".into(),
            filter_id: 42,
            layer_id: 48,
        }
    }

    #[test]
    fn lines_round_trip_through_the_file() {
        let dir = std::env::temp_dir().join(format!("rust-fwlog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = EventLog::new(dir.join("firewall.log"));

        log.append(&event(NetEventDirection::Outbound)).unwrap();
        log.append(&event(NetEventDirection::Inbound)).unwrap();

        let history = log.read_history(10);
        assert_eq!(history.len(), 2);
        assert!(history[0].contains("BLOCK OUT rust-firewall"), "{}", history[0]);
        assert!(history[1].contains(" IN "), "{}", history[1]);
        assert!(history[0].contains("curl.exe"), "{}", history[0]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn history_is_capped_to_the_tail() {
        let dir = std::env::temp_dir().join(format!("rust-fwlog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = EventLog::new(dir.join("firewall.log"));

        for _ in 0..8 {
            log.append(&event(NetEventDirection::Outbound)).unwrap();
        }
        let history = log.read_history(3);
        assert_eq!(history.len(), 3);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn log_path_sits_next_to_the_config() {
        let config = Path::new(r"C:\Users\x\AppData\Roaming\rust-firewall\config.toml");
        assert_eq!(log_path_for(config), Path::new(r"C:\Users\x\AppData\Roaming\rust-firewall\firewall.log"));
    }
}
