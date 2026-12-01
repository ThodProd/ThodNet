use std::sync::{Arc, Mutex};
use std::thread;

use crate::state::AppState;

/// Opt-in: asks an external service for the public IP, then resolves its
/// coordinates with the offline database. No other data leaves the machine.
pub fn detect(state: Arc<Mutex<AppState>>) {
    thread::spawn(move || {
        if let Ok(mut st) = state.lock() {
            st.setup_busy = "определение адреса".to_string();
        }
        let text = match ureq::get("https://api.ipify.org?format=json")
            .call()
            .and_then(|r| r.into_body().read_to_string().map_err(Into::into))
        {
            Ok(t) => t,
            Err(e) => {
                if let Ok(mut st) = state.lock() {
                    st.log(format!("Не удалось определить внешний адрес: {e}"));
                    st.setup_busy.clear();
                }
                return;
            }
        };
        let ip = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("ip").and_then(|i| i.as_str()).map(str::to_string))
            .unwrap_or_default();
        let info = crate::geo::lookup(&ip);
        if let Ok(mut st) = state.lock() {
            if info.lat != 0.0 || info.lon != 0.0 {
                st.selfgeo = Some((info.lat, info.lon));
                st.log(format!(
                    "Ваше местоположение: {} ({})",
                    info.city,
                    ip
                ));
            } else {
                st.log("База геолокации не установлена".to_string());
            }
            st.setup_busy.clear();
        }
    });
}
