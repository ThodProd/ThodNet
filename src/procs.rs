use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use windows::core::{BOOL, PWSTR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Default, Clone)]
pub struct PortOwner {
    pub pid: u32,
    pub process: String,
}

pub type PortMap = HashMap<(u16, bool), PortOwner>;

fn tcp_rows() -> Vec<(u16, u32)> {
    let mut rows = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size == 0 {
            return rows;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != 0 {
            return rows;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let base = table.table.as_ptr();
        for i in 0..table.dwNumEntries as usize {
            let row: &MIB_TCPROW_OWNER_PID = &*base.add(i);
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            rows.push((port, row.dwOwningPid));
        }
    }
    rows
}

fn udp_rows() -> Vec<(u16, u32)> {
    let mut rows = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetExtendedUdpTable(None, &mut size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if size == 0 {
            return rows;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != 0 {
            return rows;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let base = table.table.as_ptr();
        for i in 0..table.dwNumEntries as usize {
            let row: &MIB_UDPROW_OWNER_PID = &*base.add(i);
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            rows.push((port, row.dwOwningPid));
        }
    }
    rows
}

fn process_name(pid: u32) -> String {
    if pid == 0 {
        return "System".to_string();
    }
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return "unknown".to_string(),
        };
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = windows::Win32::Foundation::CloseHandle(handle);
        if ok.is_err() {
            return "unknown".to_string();
        }
        let full = String::from_utf16_lossy(&buf[..size as usize]);
        Path::new(&full)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or(full)
    }
}

/// Refreshes port -> process mapping in the background.
pub fn start_cache() -> Arc<Mutex<PortMap>> {
    let cache: Arc<Mutex<PortMap>> = Arc::new(Mutex::new(HashMap::new()));
    let shared = cache.clone();
    thread::spawn(move || {
        let mut names: HashMap<u32, String> = HashMap::new();
        loop {
            let mut map: PortMap = HashMap::new();
            for (port, pid) in tcp_rows() {
                let name = names
                    .entry(pid)
                    .or_insert_with(|| process_name(pid))
                    .clone();
                map.insert((port, false), PortOwner { pid, process: name });
            }
            for (port, pid) in udp_rows() {
                let name = names
                    .entry(pid)
                    .or_insert_with(|| process_name(pid))
                    .clone();
                map.entry((port, true)).or_insert(PortOwner { pid, process: name });
            }
            if let Ok(mut guard) = shared.lock() {
                *guard = map;
            }
            thread::sleep(Duration::from_millis(1500));
        }
    });
    cache
}

pub fn owner(cache: &Arc<Mutex<PortMap>>, port: u16, udp: bool) -> PortOwner {
    let guard = match cache.lock() {
        Ok(g) => g,
        Err(_) => return PortOwner::default(),
    };
    if let Some(o) = guard.get(&(port, udp)) {
        return o.clone();
    }
    guard
        .get(&(port, false))
        .cloned()
        .unwrap_or_else(|| PortOwner {
            pid: 0,
            process: "unknown".to_string(),
        })
}

#[allow(dead_code)]
pub fn bool_to_bool(b: bool) -> BOOL {
    BOOL::from(b)
}
