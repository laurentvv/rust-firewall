//! Snapshot of active TCP connections and UDP endpoints via IP Helper API.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::path_util::file_name_of;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ConnProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActiveConnection {
    pub protocol: ConnProtocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// TCP state ("ESTABLISHED", "LISTEN", ...), empty for UDP.
    pub state: &'static str,
    pub pid: u32,
    /// Full DOS path of the owning process, when readable.
    pub app_path: String,
    pub app_name: String,
}

/// Lists every TCP connection and UDP socket currently open on the host.
pub fn list_active_connections() -> Vec<ActiveConnection> {
    let mut out = Vec::new();
    let mut pid_cache: HashMap<u32, (String, String)> = HashMap::new();

    collect_tcp4(&mut out, &mut pid_cache);
    collect_tcp6(&mut out, &mut pid_cache);
    collect_udp4(&mut out, &mut pid_cache);
    collect_udp6(&mut out, &mut pid_cache);

    out.sort_by(|a, b| {
        a.app_name
            .to_lowercase()
            .cmp(&b.app_name.to_lowercase())
            .then_with(|| a.local_port.cmp(&b.local_port))
    });
    out
}

fn resolve_pid(pid: u32, cache: &mut HashMap<u32, (String, String)>) -> (String, String) {
    if let Some(cached) = cache.get(&pid) {
        return cached.clone();
    }
    let resolved = if pid == 0 {
        (String::new(), "System Idle".into())
    } else if pid == 4 {
        (String::new(), "System".into())
    } else {
        query_process_path(pid)
            .map(|path| {
                let name = file_name_of(&path);
                (path, name)
            })
            .unwrap_or_else(|| (String::new(), format!("PID {pid}")))
    };
    cache.insert(pid, resolved.clone());
    resolved
}

fn query_process_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn port_from_network_dword(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn ipv4_from_network_dword(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn fetch_tcp_table(family: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let first = unsafe {
        GetExtendedTcpTable(None, &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let second = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut size,
            false,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    (second == NO_ERROR.0).then_some(buf)
}

fn fetch_udp_table(family: u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let first =
        unsafe { GetExtendedUdpTable(None, &mut size, false, family, UDP_TABLE_OWNER_PID, 0) };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let second = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut size,
            false,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    (second == NO_ERROR.0).then_some(buf)
}

fn collect_tcp4(out: &mut Vec<ActiveConnection>, cache: &mut HashMap<u32, (String, String)>) {
    let Some(buf) = fetch_tcp_table(u32::from(AF_INET.0)) else {
        return;
    };
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let (app_path, app_name) = resolve_pid(row.dwOwningPid, cache);
            let is_listen = row.dwState == 2;
            out.push(ActiveConnection {
                protocol: ConnProtocol::Tcp,
                local_addr: ipv4_from_network_dword(row.dwLocalAddr),
                local_port: port_from_network_dword(row.dwLocalPort),
                remote_addr: (!is_listen).then(|| ipv4_from_network_dword(row.dwRemoteAddr)),
                remote_port: (!is_listen).then(|| port_from_network_dword(row.dwRemotePort)),
                state: tcp_state_name(row.dwState),
                pid: row.dwOwningPid,
                app_path,
                app_name,
            });
        }
    }
}

fn collect_tcp6(out: &mut Vec<ActiveConnection>, cache: &mut HashMap<u32, (String, String)>) {
    let Some(buf) = fetch_tcp_table(u32::from(AF_INET6.0)) else {
        return;
    };
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let (app_path, app_name) = resolve_pid(row.dwOwningPid, cache);
            let is_listen = row.dwState == 2;
            out.push(ActiveConnection {
                protocol: ConnProtocol::Tcp,
                local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: port_from_network_dword(row.dwLocalPort),
                remote_addr: (!is_listen).then(|| IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr))),
                remote_port: (!is_listen).then(|| port_from_network_dword(row.dwRemotePort)),
                state: tcp_state_name(row.dwState),
                pid: row.dwOwningPid,
                app_path,
                app_name,
            });
        }
    }
}

fn collect_udp4(out: &mut Vec<ActiveConnection>, cache: &mut HashMap<u32, (String, String)>) {
    let Some(buf) = fetch_udp_table(u32::from(AF_INET.0)) else {
        return;
    };
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let (app_path, app_name) = resolve_pid(row.dwOwningPid, cache);
            out.push(ActiveConnection {
                protocol: ConnProtocol::Udp,
                local_addr: ipv4_from_network_dword(row.dwLocalAddr),
                local_port: port_from_network_dword(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: "",
                pid: row.dwOwningPid,
                app_path,
                app_name,
            });
        }
    }
}

fn collect_udp6(out: &mut Vec<ActiveConnection>, cache: &mut HashMap<u32, (String, String)>) {
    let Some(buf) = fetch_udp_table(u32::from(AF_INET6.0)) else {
        return;
    };
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            let (app_path, app_name) = resolve_pid(row.dwOwningPid, cache);
            out.push(ActiveConnection {
                protocol: ConnProtocol::Udp,
                local_addr: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: port_from_network_dword(row.dwLocalPort),
                remote_addr: None,
                remote_port: None,
                state: "",
                pid: row.dwOwningPid,
                app_path,
                app_name,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_byte_order_ports_and_ipv4_decode_correctly() {
        // Port 443 = 0x01BB; in network byte order (big-endian) stored in low 16 bits of DWORD:
        // on little-endian x86, bytes [0x01, 0xBB] read as u16 = 0xBB01.
        assert_eq!(port_from_network_dword(0x0000_BB01), 443);
        // 127.0.0.1 in network byte order on little-endian: 0x0100007F.
        assert_eq!(
            ipv4_from_network_dword(0x0100_007F),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        );
    }
}
