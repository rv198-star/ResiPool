use std::path::Path;

use serde_json::json;

use crate::config::Config;
use crate::error::ResiPoolError;
use crate::proxy_gateway::slot_table::SlotTable;

/// Optional atomic `0600` delivery file export (`pool-links.txt` + `xray-outbounds.json`)
/// pointing at ResiPool's local mixed HTTP/SOCKS5 ports (never exposes upstream auth tokens).
pub fn write_delivery_files(cfg: &Config, slot_table: &SlotTable) -> Result<(), ResiPoolError> {
    if !cfg.general.export_delivery_files {
        return Ok(());
    }
    let dir = &cfg.general.delivery_dir;
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }

    let snap = slot_table.snapshot();
    let host = &cfg.proxy.advertise_host;
    let proxy_auth = cfg.resolved_proxy_auth();

    let mut lines = Vec::new();
    let mut outbounds = Vec::new();

    for (slot, port, maybe_entry) in snap {
        let Some(entry) = maybe_entry else {
            continue;
        };
        let city = sanitize_tag(entry.exit_city.as_deref().unwrap_or("US"));
        let isp = sanitize_tag(entry.exit_isp.as_deref().unwrap_or("Residential"));
        let tag = format!("ResiPool-Slot{slot}-US-{city}-{isp}");

        let auth_prefix = match &proxy_auth {
            Some((u, p)) => format!("{u}:{}@", p.expose()),
            None => String::new(),
        };
        lines.push(format!("http://{auth_prefix}{host}:{port}#{tag}"));

        let server = match &proxy_auth {
            Some((u, p)) => json!({
                "address": host,
                "port": port,
                "users": [{ "user": u, "pass": p.expose() }]
            }),
            None => json!({
                "address": host,
                "port": port
            }),
        };
        outbounds.push(json!({
            "tag": format!("resipool-slot-{slot}"),
            "protocol": "socks",
            "settings": { "servers": [server] }
        }));
    }

    let links_content = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    atomic_write_0600(&dir.join("pool-links.txt"), links_content.as_bytes())?;

    let xray_json = serde_json::to_string_pretty(&json!({ "outbounds": outbounds }))
        .map_err(|e| ResiPoolError::Internal(e.to_string()))?;
    atomic_write_0600(&dir.join("xray-outbounds.json"), (xray_json + "\n").as_bytes())?;
    Ok(())
}

fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<(), ResiPoolError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn sanitize_tag(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}
