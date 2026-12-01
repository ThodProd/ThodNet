use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;

use tiny_http::{Header, Method, Response, Server};

use crate::procs::PortMap;
use crate::state::{AppState, Iface};

pub struct Shared {
    pub state: Arc<Mutex<AppState>>,
    pub cache: Arc<Mutex<PortMap>>,
    pub stop: Mutex<Option<Arc<AtomicBool>>>,
    pub device: Mutex<Option<Iface>>,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub version: String,
}

const INDEX: &str = include_str!("../ui/index.html");
const APP_CSS: &str = include_str!("../ui/app.css");
const APP_JS: &str = include_str!("../ui/app.js");
const WORLD: &str = include_str!("../ui/world.json");

fn json_response(body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap();
    Response::from_string(body).with_header(header)
}

fn file_response(body: &'static str, mime: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes("Content-Type", mime).unwrap();
    let cache = Header::from_bytes("Cache-Control", "no-store").unwrap();
    Response::from_string(body)
        .with_header(header)
        .with_header(cache)
}

fn query_param(url: &str, name: &str) -> Option<String> {
    let q = url.splitn(2, '?').nth(1)?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let key = it.next().unwrap_or("");
        if key == name {
            return Some(it.next().unwrap_or("").to_string());
        }
    }
    None
}

fn save_blocklist(shared: &Shared) {
    let list = match shared.state.lock() {
        Ok(st) => {
            let mut v: Vec<String> = st.blocked.iter().cloned().collect();
            v.sort();
            v
        }
        Err(_) => return,
    };
    let _ = std::fs::write(
        shared.data_dir.join("blocklist.json"),
        serde_json::to_string(&list).unwrap_or_default(),
    );
}

pub fn start_capture(shared: &Shared) -> Result<(), String> {
    let mut guard = shared.stop.lock().unwrap();
    if guard.as_ref().map(|s| !s.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(false) {
        return Ok(());
    }
    if guard.is_some() {
        return Ok(());
    }
    let dev = shared.device.lock().unwrap().clone().ok_or("интерфейс не выбран")?;
    let stop = crate::capture::start(shared.state.clone(), shared.cache.clone(), dev.clone())?;
    *guard = Some(stop);
    if let Ok(mut st) = shared.state.lock() {
        st.capture.running = true;
        st.capture.error.clear();
        st.capture.iface = format!("{} · {}", dev.description, dev.ip);
        st.capture.started_at = crate::state::now();
        st.host_ip = dev.ip.clone();
    }
    Ok(())
}

pub fn stop_capture(shared: &Shared) {
    let mut guard = shared.stop.lock().unwrap();
    if let Some(stop) = guard.take() {
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if let Ok(mut st) = shared.state.lock() {
        st.capture.running = false;
    }
}

pub fn start_server(shared: Arc<Shared>) -> u16 {
    let server = Server::http("127.0.0.1:0").expect("bind loopback");
    let port = server.server_addr().to_ip().unwrap().port();
    thread::spawn(move || {
        for request in server.incoming_requests() {
            let url = request.url().to_string();
            let method = request.method().clone();
            let path = url.split('?').next().unwrap_or("/").to_string();

            let response = match (method, path.as_str()) {
                (Method::Get, "/") | (Method::Get, "/index.html") => {
                    file_response(INDEX, "text/html; charset=utf-8")
                }
                (Method::Get, "/app.css") => file_response(APP_CSS, "text/css; charset=utf-8"),
                (Method::Get, "/app.js") => file_response(APP_JS, "application/javascript; charset=utf-8"),
                (Method::Get, "/world.json") => file_response(WORLD, "application/json; charset=utf-8"),
                (Method::Get, "/api/state") => {
                    let snap = shared.state.lock().unwrap().snapshot(&shared.version);
                    json_response(serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string()))
                }
                (Method::Post, "/api/capture/start") => {
                    match start_capture(&shared) {
                        Ok(()) => json_response("{\"ok\":true}".to_string()),
                        Err(e) => json_response(format!("{{\"ok\":false,\"error\":{}}}", serde_json::to_string(&e).unwrap())),
                    }
                }
                (Method::Post, "/api/capture/stop") => {
                    stop_capture(&shared);
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/setup/npcap") => {
                    let _ = std::fs::create_dir_all(&shared.cache_dir);
                    crate::setup::install_npcap(shared.state.clone(), shared.cache_dir.clone());
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/setup/geo") => {
                    crate::setup::download_geo(
                        shared.state.clone(),
                        shared.data_dir.clone(),
                        shared.cache_dir.clone(),
                    );
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/capture/restart") => {
                    stop_capture(&shared);
                    let devices = crate::capture::list_devices();
                    let device = crate::capture::pick_device(&devices);
                    let npcap = crate::capture::npcap_installed();
                    {
                        let mut st = shared.state.lock().unwrap();
                        st.ifaces = devices;
                        st.capture.npcap = npcap;
                        st.capture.error.clear();
                        st.capture.running = false;
                    }
                    *shared.device.lock().unwrap() = device.clone();
                    if device.is_some() {
                        if !npcap {
                            if let Ok(mut st) = shared.state.lock() {
                                st.capture.error = "Npcap не установлен".to_string();
                            }
                        } else if let Err(e) = start_capture(&shared) {
                            if let Ok(mut st) = shared.state.lock() {
                                st.capture.error = e.clone();
                                st.log(format!("Захват не запущен: {e}"));
                            }
                        }
                    } else if let Ok(mut st) = shared.state.lock() {
                        st.capture.error = "Не найден сетевой интерфейс".to_string();
                    }
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/selfgeo/on") => {
                    let _ = std::fs::write(shared.data_dir.join("selfgeo.on"), b"1");
                    crate::selfgeo::detect(shared.state.clone());
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/selfgeo/off") => {
                    let _ = std::fs::remove_file(shared.data_dir.join("selfgeo.on"));
                    if let Ok(mut st) = shared.state.lock() {
                        st.selfgeo = None;
                    }
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/open-data") => {
                    crate::setup::open_folder(&shared.data_dir);
                    json_response("{\"ok\":true}".to_string())
                }
                (Method::Post, "/api/block") => {
                    let ip = query_param(&url, "ip").unwrap_or_default();
                    let on = query_param(&url, "on").map(|v| v != "0").unwrap_or(true);
                    if ip.parse::<std::net::IpAddr>().is_err() {
                        json_response("{\"ok\":false,\"error\":\"адрес не распознан\"}".to_string())
                    } else {
                        if let Ok(mut st) = shared.state.lock() {
                            st.set_blocked(&ip, on);
                        }
                        save_blocklist(&shared);
                        json_response("{\"ok\":true}".to_string())
                    }
                }
                (Method::Post, "/api/firewall") => {
                    let ip = query_param(&url, "ip").unwrap_or_default();
                    let on = query_param(&url, "on").map(|v| v != "0").unwrap_or(true);
                    crate::firewall::apply(&ip, on, shared.state.clone());
                    json_response("{\"ok\":true,\"pending\":true}".to_string())
                }
                (Method::Post, "/api/export") => {
                    let snap = shared.state.lock().unwrap().snapshot(&shared.version);
                    let body = serde_json::to_string_pretty(&snap).unwrap_or_default();
                    let name = format!("thodnet-report-{}.json", crate::state::now());
                    let path = shared.data_dir.join(&name);
                    match std::fs::write(&path, body) {
                        Ok(()) => json_response(format!(
                            "{{\"ok\":true,\"path\":{}}}",
                            serde_json::to_string(&path.to_string_lossy().to_string())
                                .unwrap_or_else(|_| "\"\"".to_string())
                        )),
                        Err(e) => json_response(format!(
                            "{{\"ok\":false,\"error\":{}}}",
                            serde_json::to_string(&e.to_string())
                                .unwrap_or_else(|_| "\"\"".to_string())
                        )),
                    }
                }
                _ => Response::from_string("").with_status_code(404),
            };
            let _ = request.respond(response);
        }
    });
    port
}
