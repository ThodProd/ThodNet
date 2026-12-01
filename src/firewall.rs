use std::net::IpAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::state::AppState;

/// Создаёт или удаляет правила брандмауэра Windows для адреса.
/// Правила системные, поэтому PowerShell запрашивает подтверждение UAC.
pub fn apply(ip: &str, on: bool, state: Arc<Mutex<AppState>>) {
    if ip.parse::<IpAddr>().is_err() {
        return;
    }
    let ip = ip.to_string();
    std::thread::spawn(move || {
        if let Ok(mut st) = state.lock() {
            st.setup_busy = format!(
                "брандмауэр: {} {}",
                if on { "блокировка" } else { "снятие блокировки" },
                ip
            );
        }
        let script = if on {
            format!(
                "$ErrorActionPreference='Stop'; \
                 $a=@('advfirewall','firewall','add','rule','name=ThodNet {ip} in','dir=in','action=block','remoteip={ip}','enable=yes'); \
                 $b=@('advfirewall','firewall','add','rule','name=ThodNet {ip} out','dir=out','action=block','remoteip={ip}','enable=yes'); \
                 foreach($x in @($a,$b)){{ $p=Start-Process -FilePath netsh.exe -ArgumentList $x -Verb RunAs -WindowStyle Hidden -Wait -PassThru; if($p.ExitCode -ne 0){{ exit $p.ExitCode }} }}; exit 0"
            )
        } else {
            format!(
                "$ErrorActionPreference='SilentlyContinue'; \
                 foreach($x in @(@('advfirewall','firewall','delete','rule','name=ThodNet {ip} in'),@('advfirewall','firewall','delete','rule','name=ThodNet {ip} out'))){{ Start-Process -FilePath netsh.exe -ArgumentList $x -Verb RunAs -WindowStyle Hidden -Wait | Out-Null }}; exit 0"
            )
        };
        let status = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &script,
            ])
            .status();
        let ok = matches!(status, Ok(s) if s.success());
        if let Ok(mut st) = state.lock() {
            st.setup_busy.clear();
            st.log(if ok {
                format!(
                    "Брандмауэр: правило для {} {}",
                    ip,
                    if on { "добавлено" } else { "удалено" }
                )
            } else {
                format!(
                    "Брандмауэр: не удалось {} правило для {}",
                    if on { "добавить" } else { "удалить" },
                    ip
                )
            });
            if ok {
                st.set_blocked(&ip, on);
            }
        }
    });
}
