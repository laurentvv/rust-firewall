//! Windows autostart registration through a Task Scheduler logon task.
//!
//! The GUI needs administrator rights (WFP), and Windows silently skips elevated
//! programs listed under `HKCU\...\Run`. A logon task with the highest run level is the
//! supported way to start an elevated program at logon without a UAC prompt.
//! Creating the task requires elevation, which the GUI has in release builds.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
};

use crate::error::{FwError, Result};

const TASK_NAME: &str = "rust-firewall";
/// Value written by older versions under `HKCU\...\Run`; removed on every change.
const LEGACY_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn schtasks() -> Command {
    let mut cmd = Command::new("schtasks.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Returns `true` when the logon task exists.
pub fn is_autostart_enabled() -> bool {
    schtasks()
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn task_xml(exe_path: &Path, user: &str) -> String {
    let exe = xml_escape(&exe_path.display().to_string());
    let user = xml_escape(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{exe}</Command><Arguments>--minimized</Arguments></Exec>
  </Actions>
</Task>"#
    )
}

fn remove_legacy_run_value() {
    let subkey = to_wide(LEGACY_RUN_SUBKEY);
    let name = to_wide(TASK_NAME);
    let mut hkey = HKEY::default();
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
        .is_ok()
        {
            // Absent value or access denied: nothing to clean up either way.
            let _ = RegDeleteValueW(hkey, PCWSTR(name.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
}

/// Registers or unregisters `exe_path` to start at logon (minimized to tray, elevated).
pub fn set_autostart(enabled: bool, exe_path: &Path) -> Result<()> {
    remove_legacy_run_value();

    if !enabled {
        if !is_autostart_enabled() {
            return Ok(());
        }
        let out = schtasks()
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output()
            .map_err(|e| FwError::Other(format!("Cannot run schtasks: {e}")))?;
        return if out.status.success() {
            Ok(())
        } else {
            Err(FwError::Other(format!(
                "Cannot delete scheduled task: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        };
    }

    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let name = std::env::var("USERNAME")
        .map_err(|_| FwError::Other("Cannot determine the current user".into()))?;
    let user = if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    };

    // schtasks reads the definition from a UTF-16 file.
    let xml = task_xml(exe_path, &user);
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let file = std::env::temp_dir().join(format!("rust-firewall-task-{}.xml", std::process::id()));
    std::fs::write(&file, bytes)
        .map_err(|e| FwError::Other(format!("Cannot write task definition: {e}")))?;

    let out = schtasks()
        .args(["/Create", "/TN", TASK_NAME, "/F", "/XML"])
        .arg(&file)
        .output();
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| FwError::Other(format!("Cannot run schtasks: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(FwError::Other(format!(
            "Cannot create scheduled task (administrator rights required): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}
