//! Windows integration of the window: single instance, and elevation.

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, E_FAIL, HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, SW_SHOWNORMAL,
};

/// Prevents two instances from running in the same session. Two of them would
/// overwrite each other's configuration and show two tray icons.
pub struct SingleInstance(HANDLE);

impl SingleInstance {
    /// `None` when another instance already runs.
    pub fn acquire() -> Option<Self> {
        unsafe {
            // CreateMutexW only reports "already exists" through the last error.
            SetLastError(ERROR_SUCCESS);
            let handle = CreateMutexW(None, true, w!("Local\\rust-firewall-gui")).ok()?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                return None;
            }
            Some(Self(handle))
        }
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Starts another copy of this program with the "runas" verb: Windows asks the user
/// through UAC and the new process runs elevated.
pub fn relaunch_elevated() -> windows::core::Result<()> {
    let mut executable: Vec<u16> = std::env::current_exe()?
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // ShellExecuteW reports failures as a value below 32 instead of an error code.
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(executable.as_mut_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as isize) <= 32 {
        Err(windows::core::Error::new(
            E_FAIL,
            "Windows could not start the elevated process (refused or failed)",
        ))
    } else {
        Ok(())
    }
}

pub fn show_message(text: &str, is_error: bool) {
    let mut text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let icon = if is_error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_mut_ptr()),
            w!("rust-firewall"),
            MB_OK | icon,
        );
    }
}

/// The native handle of the main window, as an integer: a `HWND` does not cross
/// to another thread as it is, and the block popup watcher needs it.
pub fn window_handle(cc: &eframe::CreationContext<'_>) -> Option<isize> {
    let handle = cc.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(window) => Some(window.hwnd.get()),
        _ => None,
    }
}
