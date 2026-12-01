use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::state::{AppState, SetupProgress};

pub const NPCAP_VERSION: &str = "1.90";
pub const NPCAP_URL: &str = "https://npcap.com/dist/npcap-1.90.exe";
pub const NPCAP_SHA256: &str = "682b57e1c05ef375931975c9d6ded40888f4bfdf9f4b11571e654f962f1199b6";

fn set_busy(state: &Arc<Mutex<AppState>>, text: impl Into<String>) {
    if let Ok(mut st) = state.lock() {
        st.setup_busy = text.into();
    }
}

fn log(state: &Arc<Mutex<AppState>>, line: impl Into<String>) {
    if let Ok(mut st) = state.lock() {
        st.log(line);
    }
}

pub fn human_size(bytes: u64) -> String {
    const MB: f64 = 1_048_576.0;
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= MB {
        format!("{:.1} МБ", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ", b / KB)
    } else {
        format!("{bytes} Б")
    }
}

fn set_progress(
    state: &Arc<Mutex<AppState>>,
    label: &str,
    done: u64,
    total: u64,
    speed: u64,
    eta: u64,
) {
    let percent = if total > 0 {
        ((done.min(total)) * 100 / total).min(100) as u32
    } else {
        0
    };
    if let Ok(mut st) = state.lock() {
        st.setup_progress = Some(SetupProgress {
            label: label.to_string(),
            done,
            total,
            percent,
            speed,
            eta,
        });
        st.setup_busy = if total > 0 {
            format!("{label}: {percent}%")
        } else {
            format!("{label}: {}", human_size(done))
        };
    }
}

fn clear_progress(state: &Arc<Mutex<AppState>>) {
    if let Ok(mut st) = state.lock() {
        st.setup_progress = None;
        st.setup_busy.clear();
    }
}

fn download(url: &str, dest: &Path, state: &Arc<Mutex<AppState>>, label: &str) -> Result<u64, String> {
    let resp = ureq::get(url)
        .call()
        .map_err(|e| format!("{label}: {e}"))?;
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let mut reader = resp.into_body().into_reader();
    let mut file = File::create(dest).map_err(|e| format!("{label}: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut done: u64 = 0;
    let mut speed: u64 = 0;
    let mut sample = Instant::now();
    let mut sample_bytes: u64 = 0;
    set_progress(state, label, 0, total, 0, 0);
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("{label}: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n]).map_err(|e| format!("{label}: {e}"))?;
        done += n as u64;
        if sample.elapsed() >= Duration::from_millis(250) {
            let secs = sample.elapsed().as_secs_f64().max(0.001);
            speed = ((done - sample_bytes) as f64 / secs) as u64;
            sample = Instant::now();
            sample_bytes = done;
            let eta = if total > done && speed > 0 {
                (total - done) / speed
            } else {
                0
            };
            set_progress(state, label, done, total, speed, eta);
        }
    }
    set_progress(state, label, done, total, speed, 0);
    Ok(done)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>())
}

pub fn install_npcap(state: Arc<Mutex<AppState>>, cache_dir: PathBuf) {
    thread::spawn(move || {
        if crate::capture::npcap_installed() {
            clear_progress(&state);
            return;
        }
        let exe = cache_dir.join(format!("npcap-{NPCAP_VERSION}.exe"));
        if !exe.exists() {
            log(&state, format!("Скачивание Npcap {NPCAP_VERSION}"));
            match download(NPCAP_URL, &exe, &state, "Npcap") {
                Ok(size) => log(
                    &state,
                    format!("Npcap загружен: {}", human_size(size)),
                ),
                Err(e) => {
                    log(&state, format!("Ошибка: {e}"));
                    clear_progress(&state);
                    set_busy(&state, "error");
                    return;
                }
            }
        }
        match sha256_file(&exe) {
            Ok(h) if h.eq_ignore_ascii_case(NPCAP_SHA256) => log(&state, "SHA-256 совпадает"),
            Ok(h) => {
                log(&state, format!("SHA-256 не совпадает: {h}"));
                clear_progress(&state);
                set_busy(&state, "error");
                return;
            }
            Err(e) => {
                log(&state, format!("Ошибка хеша: {e}"));
                clear_progress(&state);
                set_busy(&state, "error");
                return;
            }
        }
        clear_progress(&state);
        set_busy(&state, "ожидание UAC");
        if let Err(e) = run_elevated(&exe) {
            log(&state, format!("Запуск установщика: {e}"));
            set_busy(&state, "error");
            return;
        }
        log(&state, "Установщик Npcap запущен. Пройдите шаги мастера, затем нажмите «Проверить».");
        set_busy(&state, "installer");
    });
}

fn run_elevated(exe: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::HSTRING;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb = HSTRING::from("runas");
    let file = windows::core::PCWSTR(path.as_ptr());
    let result = unsafe { ShellExecuteW(None, &verb, file, None, None, SW_SHOWNORMAL) };
    let code = result.0 as isize;
    if code <= 32 {
        Err(format!("ShellExecuteW код {code}"))
    } else {
        Ok(())
    }
}

pub fn open_folder(dir: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::HSTRING;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let path: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let verb = HSTRING::from("open");
    let file = windows::core::PCWSTR(path.as_ptr());
    unsafe {
        ShellExecuteW(None, &verb, file, None, None, SW_SHOWNORMAL);
    }
}

pub fn download_geo(state: Arc<Mutex<AppState>>, data_dir: PathBuf, cache_dir: PathBuf) {
    thread::spawn(move || {
        if crate::geo::is_ready() {
            clear_progress(&state);
            return;
        }
        let cache = cache_dir;
        let _ = std::fs::create_dir_all(&cache);
        log(&state, "Скачивание базы геолокации DB-IP Lite (CC BY 4.0)");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // month candidates: current and two previous months
        let mut ok = false;
        for delta in 0..3u64 {
            let (y, m) = month_back(now, delta);
            for kind in ["city", "asn"] {
                let url = format!("https://download.db-ip.com/free/dbip-{kind}-lite-{y}-{m:02}.mmdb.gz");
                let gz = cache.join(format!("dbip-{kind}.mmdb.gz"));
                let out = data_dir.join(format!("dbip-{kind}-lite.mmdb"));
                if out.exists() {
                    continue;
                }
                let label = format!("DB-IP {kind} {y}-{m:02}");
                log(&state, format!("Загрузка {label}"));
                match download(&url, &gz, &state, &label) {
                    Ok(size) => log(&state, format!("{label}: получено {}", human_size(size))),
                    Err(e) => {
                        log(&state, format!("{label}: {e}"));
                        continue;
                    }
                }
                match gunzip(&gz, &out) {
                    Ok(_) => log(&state, format!("{kind}: база установлена")),
                    Err(e) => log(&state, format!("{kind}: {e}")),
                }
                let _ = std::fs::remove_file(&gz);
            }
            if crate::geo::init(&data_dir) {
                ok = true;
                break;
            }
        }
        if let Ok(mut st) = state.lock() {
            st.geo_ready = crate::geo::is_ready();
        }
        log(
            &state,
            if ok {
                "Геолокация готова".to_string()
            } else {
                "Не удалось установить базу геолокации".to_string()
            },
        );
        clear_progress(&state);
        if !ok {
            set_busy(&state, "error");
        }
    });
}

fn month_back(now: u64, back: u64) -> (i32, u32) {
    let days = now / 86_400;
    let mut year = 1970i32;
    let mut month = 1u32;
    let mut left = days;
    loop {
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let len = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ => {
                if leap {
                    29
                } else {
                    28
                }
            }
        } as u64;
        if left < len {
            break;
        }
        left -= len;
        month += 1;
        if month > 12 {
            month = 1;
            year += 1;
        }
    }
    let mut m = month as i64 - back as i64;
    let mut y = year;
    while m < 1 {
        m += 12;
        y -= 1;
    }
    (y, m as u32)
}

fn gunzip(src: &Path, dst: &Path) -> Result<(), String> {
    let f = File::open(src).map_err(|e| e.to_string())?;
    let mut gz = flate2::read::GzDecoder::new(f);
    let tmp = dst.with_extension("tmp");
    let mut out = File::create(&tmp).map_err(|e| e.to_string())?;
    std::io::copy(&mut gz, &mut out).map_err(|e| e.to_string())?;
    drop(out);
    std::fs::rename(&tmp, dst).map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(dead_code)]
pub fn wait_for_npcap(state: Arc<Mutex<AppState>>) {
    thread::spawn(move || loop {
        if crate::capture::npcap_installed() {
            if let Ok(mut st) = state.lock() {
                st.log("Npcap установлен".to_string());
                st.setup_busy = String::new();
            }
            break;
        }
        thread::sleep(Duration::from_secs(3));
    });
}
