#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod firewall;
mod geo;
mod procs;
mod selfgeo;
mod server;
mod setup;
mod state;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows};
use tao::window::{Icon, WindowBuilder};
use windows::core::w;
use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
};
use wry::WebViewBuilder;

use server::Shared;
use state::AppState;

const TITLE: &str = "ThodNet";

/// Загружает иконку из ресурса exe: маленькую для заголовка, крупную для панели задач.
fn app_icons() -> (Option<Icon>, Option<Icon>) {
    let small = Icon::from_resource(1, Some(tao::dpi::PhysicalSize::new(32, 32))).ok();
    let big = Icon::from_resource(1, Some(tao::dpi::PhysicalSize::new(256, 256)))
        .or_else(|_| Icon::from_resource(1, None))
        .ok();
    (small, big)
}

fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("THODHUB_DATA_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join("ThodNet")
}

/// Кеш, журналы и данные WebView2 живут отдельно от постоянных данных.
fn state_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join("ThodNet")
}

fn activate_existing() {
    unsafe {
        if let Ok(hwnd) = FindWindowW(None, w!("ThodNet")) {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

fn main() {
    unsafe {
        let _mutex = CreateMutexW(None, false, w!("ThodNet.SingleInstance"));
        if GetLastError() == ERROR_ALREADY_EXISTS {
            activate_existing();
            return;
        }
    }

    let dir = data_dir();
    let state = state_dir();
    let cache_dir = state.join("cache");
    let webview_dir = state.join("webview");
    let _ = std::fs::create_dir_all(&cache_dir);
    let _ = std::fs::create_dir_all(state.join("logs"));
    let _ = std::fs::create_dir_all(&webview_dir);

    let geo_ready = geo::init(&dir);
    let npcap = capture::npcap_installed();
    let devices = capture::list_devices();
    let device = capture::pick_device(&devices);

    let mut snapshot_state = AppState::new();
    snapshot_state.ifaces = devices.clone();
    snapshot_state.capture.npcap = npcap;
    snapshot_state.geo_ready = geo_ready;
    if let Some(dev) = &device {
        snapshot_state.host_ip = dev.ip.clone();
        snapshot_state.selected_iface = dev.description.clone();
        snapshot_state.capture.iface = format!("{} · {}", dev.description, dev.ip);
    }
    if !npcap {
        snapshot_state.capture.error = "Npcap не установлен".to_string();
        snapshot_state.log("Npcap не найден. Установите его на первом экране.");
    }
    if !geo_ready {
        snapshot_state.log("База геолокации не установлена.");
    }

    if let Ok(text) = std::fs::read_to_string(dir.join("blocklist.json")) {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(&text) {
            snapshot_state.blocked = list.into_iter().collect();
        }
    }

    let state = Arc::new(Mutex::new(snapshot_state));
    let cache = procs::start_cache();
    let shared = Arc::new(Shared {
        state: state.clone(),
        cache,
        stop: Mutex::new(None),
        device: Mutex::new(device.clone()),
        data_dir: dir.clone(),
        cache_dir: cache_dir.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    });

    if dir.join("selfgeo.on").exists() {
        selfgeo::detect(state.clone());
    }

    if npcap {
        if let Err(e) = server::start_capture(&shared) {
            if let Ok(mut st) = state.lock() {
                st.capture.error = e.clone();
                st.log(format!("Захват не запущен: {e}"));
            }
        }
    }

    let port = server::start_server(shared.clone());
    let url = format!("http://127.0.0.1:{port}/?theme=dark");

    let event_loop = EventLoop::new();
    let (icon_small, icon_big) = app_icons();
    let window = WindowBuilder::new()
        .with_title(TITLE)
        .with_window_icon(icon_small)
        .with_taskbar_icon(icon_big)
        .with_inner_size(tao::dpi::LogicalSize::new(1360.0, 860.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(900.0, 600.0))
        .build(&event_loop)
        .expect("window");

    let mut web_context = wry::WebContext::new(Some(webview_dir));
    let _webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(url)
        .with_devtools(cfg!(debug_assertions))
        .build(&window)
        .expect("webview");

    let shared_close = shared.clone();
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent { event, .. } = event {
            if let WindowEvent::CloseRequested = event {
                server::stop_capture(&shared_close);
                *control_flow = ControlFlow::Exit;
            }
        }
    });
}
