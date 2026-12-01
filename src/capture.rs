use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use libloading::Library;

use crate::procs::{owner, PortMap};
use crate::state::{AppState, Iface};

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddr,
    flags: u32,
}

#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut SockAddr,
    netmask: *mut SockAddr,
    broadaddr: *mut SockAddr,
    dstaddr: *mut SockAddr,
}

#[repr(C)]
struct SockAddr {
    family: u16,
    data: [u8; 14],
}

#[repr(C)]
struct PcapPkthdr {
    ts_sec: i32,
    ts_usec: i32,
    caplen: u32,
    len: u32,
}

type PcapFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type PcapFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type PcapOpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut c_void;
type PcapNextEx = unsafe extern "C" fn(*mut c_void, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
type PcapClose = unsafe extern "C" fn(*mut c_void);
type PcapDataLink = unsafe extern "C" fn(*mut c_void) -> c_int;

struct PcapApi {
    _lib: Library,
    findalldevs: PcapFindAllDevs,
    freealldevs: PcapFreeAllDevs,
    open_live: PcapOpenLive,
    next_ex: PcapNextEx,
    close: PcapClose,
    datalink: PcapDataLink,
}

unsafe impl Send for PcapApi {}
unsafe impl Sync for PcapApi {}

fn load_wpcap() -> Result<PcapApi, String> {
    let candidates = [
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll",
        "wpcap.dll",
    ];
    let mut last_err = String::new();
    for path in candidates {
        unsafe {
            match Library::new(path) {
                Ok(lib) => {
                    let findalldevs = *lib.get::<PcapFindAllDevs>(b"pcap_findalldevs\0").map_err(|e| e.to_string())?;
                    let freealldevs = *lib.get::<PcapFreeAllDevs>(b"pcap_freealldevs\0").map_err(|e| e.to_string())?;
                    let open_live = *lib.get::<PcapOpenLive>(b"pcap_open_live\0").map_err(|e| e.to_string())?;
                    let next_ex = *lib.get::<PcapNextEx>(b"pcap_next_ex\0").map_err(|e| e.to_string())?;
                    let close = *lib.get::<PcapClose>(b"pcap_close\0").map_err(|e| e.to_string())?;
                    let datalink = *lib.get::<PcapDataLink>(b"pcap_datalink\0").map_err(|e| e.to_string())?;
                    return Ok(PcapApi {
                        _lib: lib,
                        findalldevs,
                        freealldevs,
                        open_live,
                        next_ex,
                        close,
                        datalink,
                    });
                }
                Err(e) => last_err = format!("{path}: {e}"),
            }
        }
    }
    Err(last_err)
}

pub fn npcap_installed() -> bool {
    std::path::Path::new(r"C:\Windows\System32\Npcap\wpcap.dll").exists()
        || std::path::Path::new(r"C:\Windows\System32\wpcap.dll").exists()
}

fn ipv4_of(addrs: *mut PcapAddr) -> String {
    let mut cur = addrs;
    unsafe {
        while !cur.is_null() {
            let sa = (*cur).addr;
            if !sa.is_null() && (*sa).family == 2 {
                let b = (*sa).data;
                let ip = Ipv4Addr::new(b[2], b[3], b[4], b[5]);
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return ip.to_string();
                }
            }
            cur = (*cur).next;
        }
    }
    String::new()
}

pub fn list_devices() -> Vec<Iface> {
    let api = match load_wpcap() {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    unsafe {
        let mut head: *mut PcapIf = std::ptr::null_mut();
        let mut errbuf = [0i8; 256];
        if (api.findalldevs)(&mut head, errbuf.as_mut_ptr()) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let name = if (*cur).name.is_null() {
                String::new()
            } else {
                CStr::from_ptr((*cur).name).to_string_lossy().to_string()
            };
            let desc = if (*cur).description.is_null() {
                String::new()
            } else {
                CStr::from_ptr((*cur).description).to_string_lossy().to_string()
            };
            let ip = ipv4_of((*cur).addresses);
            if !name.is_empty() {
                out.push(Iface {
                    name,
                    description: desc,
                    ip,
                });
            }
            cur = (*cur).next;
        }
        (api.freealldevs)(head);
    }
    out
}

fn is_virtual(desc: &str) -> bool {
    let d = desc.to_ascii_lowercase();
    d.contains("loopback")
        || d.contains("wan miniport")
        || d.contains("hyper-v")
        || d.contains("vmware")
        || d.contains("virtualbox")
        || d.contains("wi-fi direct")
        || d.contains("bluetooth")
        || d.contains("npcap loopback")
}

pub fn pick_device(devs: &[Iface]) -> Option<Iface> {
    let usable: Vec<&Iface> = devs
        .iter()
        .filter(|d| !is_virtual(&d.description) && !d.ip.is_empty() && !d.ip.starts_with("169.254."))
        .collect();
    let wifi = usable.iter().find(|d| {
        let s = d.description.to_ascii_lowercase();
        s.contains("wi-fi") || s.contains("wireless") || s.contains("wlan")
    });
    wifi.or_else(|| usable.first()).map(|d| (*d).clone())
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn parse_sni(payload: &[u8]) -> String {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 {
        return String::new();
    }
    let mut i = 5usize;
    if payload.get(i) != Some(&0x01) || payload.len() < i + 4 {
        return String::new();
    }
    i += 4; // handshake type + length
    i += 2; // version
    i += 32; // random
    if i >= payload.len() {
        return String::new();
    }
    let sid_len = payload[i] as usize;
    i += 1 + sid_len;
    if i + 2 > payload.len() {
        return String::new();
    }
    let cs_len = be16(payload, i) as usize;
    i += 2 + cs_len;
    if i >= payload.len() {
        return String::new();
    }
    let comp_len = payload[i] as usize;
    i += 1 + comp_len;
    if i + 2 > payload.len() {
        return String::new();
    }
    let ext_total = be16(payload, i) as usize;
    i += 2;
    let end = (i + ext_total).min(payload.len());
    while i + 4 <= end {
        let etype = be16(payload, i);
        let elen = be16(payload, i + 2) as usize;
        i += 4;
        if i + elen > end {
            return String::new();
        }
        if etype == 0 && elen > 5 {
            let mut j = i + 2; // skip server_name_list length
            let ntype = payload[j];
            j += 1;
            if ntype == 0 && j + 2 <= i + elen {
                let nlen = be16(payload, j) as usize;
                j += 2;
                if j + nlen <= i + elen {
                    return String::from_utf8_lossy(&payload[j..j + nlen]).to_string();
                }
            }
        }
        i += elen;
    }
    String::new()
}

pub fn start(
    state: Arc<Mutex<AppState>>,
    cache: Arc<Mutex<PortMap>>,
    device: Iface,
) -> Result<Arc<AtomicBool>, String> {
    let api = load_wpcap()?;
    let dev_name = device.name.clone();
    let our_ip = device.ip.clone();
    let dev_c = CString::new(dev_name.clone()).map_err(|e| e.to_string())?;
    unsafe {
        let mut errbuf = [0i8; 512];
        let handle = (api.open_live)(dev_c.as_ptr(), 65535, 0, 500, errbuf.as_mut_ptr());
        if handle.is_null() {
            let msg = CStr::from_ptr(errbuf.as_ptr()).to_string_lossy().to_string();
            return Err(msg);
        }
        let link = (api.datalink)(handle);
        if link != 1 && link != 0 {
            (api.close)(handle);
            return Err(format!("неподдерживаемый тип канала {link}"));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let state_thread = state.clone();
        let ip_thread = our_ip.clone();
        let handle_addr = handle as usize;
        // Библиотеку и указатели на функции переносим в поток явно: иначе
        // частичный захват полей выгрузит wpcap.dll, пока поток ещё в нём.
        let lib = api._lib;
        let next_ex = api.next_ex;
        let close = api.close;
        thread::spawn(move || {
            let _lib = lib;
            let handle = handle_addr as *mut c_void;
            let mut buf: *mut PcapPkthdr = std::ptr::null_mut();
            let mut data: *const u8 = std::ptr::null();
            while !stop_thread.load(Ordering::Relaxed) {
                let rc = next_ex(handle, &mut buf, &mut data);
                if rc == 0 {
                    continue;
                }
                if rc < 0 {
                    break;
                }
                if buf.is_null() || data.is_null() {
                    continue;
                }
                let hdr = &*buf;
                let frame = std::slice::from_raw_parts(data, hdr.caplen as usize);
                if let Some(pkt) = parse_frame(frame, &ip_thread) {
                    let owner_info = owner(&cache, pkt.local_port, pkt.udp);
                    if let Ok(mut st) = state_thread.lock() {
                        st.ingest(
                            &pkt.remote_ip,
                            pkt.remote_port,
                            if pkt.udp { "UDP" } else { "TCP" },
                            &pkt.sni,
                            &owner_info.process,
                            owner_info.pid,
                            pkt.outbound,
                            frame.len() as u64,
                        );
                    }
                }
            }
            close(handle);
            if let Ok(mut st) = state_thread.lock() {
                st.capture.running = false;
            }
        });
        Ok(stop)
    }
}

struct Parsed {
    remote_ip: String,
    remote_port: u16,
    local_port: u16,
    udp: bool,
    outbound: bool,
    sni: String,
}

fn parse_frame(frame: &[u8], our_ip: &str) -> Option<Parsed> {
    if frame.len() < 34 {
        return None;
    }
    let ethertype = be16(frame, 12);
    if ethertype != 0x0800 {
        return None;
    }
    let ip = &frame[14..];
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ip.len() < ihl + 4 {
        return None;
    }
    let proto = ip[9];
    if proto != 6 && proto != 17 {
        return None;
    }
    let src = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
    let dst = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);
    let outbound = src == our_ip;
    if !outbound && dst != our_ip {
        return None;
    }
    let l4 = &ip[ihl..];
    if l4.len() < 4 {
        return None;
    }
    let sport = be16(l4, 0);
    let dport = be16(l4, 2);
    let udp = proto == 17;
    let (local_port, remote_port) = if outbound { (sport, dport) } else { (dport, sport) };
    let payload_off = if udp {
        8
    } else {
        if l4.len() < 13 {
            return None;
        }
        ((l4[12] >> 4) as usize) * 4
    };
    let sni = if !udp && remote_port == 443 && outbound && l4.len() > payload_off {
        parse_sni(&l4[payload_off..])
    } else {
        String::new()
    };
    Some(Parsed {
        remote_ip: if outbound { dst } else { src },
        remote_port,
        local_port,
        udp,
        outbound,
        sni,
    })
}

#[allow(dead_code)]
pub fn sleep_short() {
    thread::sleep(Duration::from_millis(10));
}
