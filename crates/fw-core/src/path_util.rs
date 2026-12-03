use std::collections::HashMap;
use std::sync::OnceLock;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};

/// Builds a mapping from NT device paths (e.g. `\Device\HarddiskVolume3`) to DOS drive letters (`C:`).
fn device_to_drive_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::new();
        let mut buf = vec![0u16; 512];
        let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
        if len == 0 {
            return map;
        }

        for slice in buf[..len.min(buf.len())].split(|&c| c == 0) {
            if slice.len() < 2 {
                continue;
            }
            let drive = String::from_utf16_lossy(&slice[..2]); // e.g. "C:"
            let mut drive_w: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
            let mut target = vec![0u16; 1024];
            let res = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_mut_ptr()), Some(&mut target)) };
            if res > 0 {
                if let Some(nul) = target.iter().position(|&c| c == 0) {
                    let nt_prefix = String::from_utf16_lossy(&target[..nul]);
                    map.insert(nt_prefix.to_ascii_lowercase(), drive);
                }
            }
        }
        map
    })
}

/// Converts a Windows NT device path (`\Device\HarddiskVolume3\Windows\System32\curl.exe`)
/// into a standard DOS path (`C:\Windows\System32\curl.exe`) when possible.
pub fn nt_to_dos_path(nt_path: &str) -> String {
    let trimmed = nt_path.trim_end_matches('\0');
    let lower = trimmed.to_ascii_lowercase();
    for (nt_prefix, drive) in device_to_drive_map() {
        if lower.starts_with(nt_prefix) {
            let rest = &trimmed[nt_prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{drive}{rest}");
            }
        }
    }
    trimmed.to_string()
}

/// Normalizes a file path for comparison (trimmed, backslashes, lowercase).
pub fn normalize_path(path: &str) -> String {
    path.trim().replace('/', "\\").to_ascii_lowercase()
}

/// Extracts the filename component from a Windows path.
pub fn file_name_of(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_filename() {
        assert_eq!(
            normalize_path(" C:/Windows/System32/curl.exe "),
            "c:\\windows\\system32\\curl.exe"
        );
        assert_eq!(file_name_of("C:\\Windows\\System32\\curl.exe"), "curl.exe");
        assert_eq!(file_name_of("System"), "System");
    }
}
