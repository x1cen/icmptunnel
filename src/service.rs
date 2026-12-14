use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Result, TunnelError};

const INSTALL_BIN: &str = "/usr/local/bin/icmptunnel";
const CONFIG_DIR: &str = "/etc/icmptunnel";
const SERVICES_DIR: &str = "/etc/icmptunnel/services";
const SYSTEMD_DIR: &str = "/etc/systemd/system";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub name: String,
    pub mode: String,
    pub config_path: String,
    pub debug: bool,
}

/// Strictly validates a systemd instance service name against path traversal and directive injection.
pub fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(TunnelError::Service(
            "service name must be 1..=64 characters".into(),
        ));
    }
    if name.contains("..") {
        return Err(TunnelError::Service(
            "service name must not contain '..'".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(TunnelError::Service(format!(
            "invalid service name '{name}': only [a-zA-Z0-9._-] allowed"
        )));
    }
    Ok(())
}

pub fn validate_service_mode(mode: &str) -> Result<&'static str> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "server" => Ok("server"),
        "client" => Ok("client"),
        "relay" => Ok("relay"),
        other => Err(TunnelError::Service(format!(
            "invalid service mode '{other}' (expected 'server', 'client', or 'relay')"
        ))),
    }
}

pub fn sanitize_config_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(TunnelError::Service("config path cannot be empty".into()));
    }
    let abs = fs::canonicalize(raw)
        .or_else(|_| {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                Ok(p)
            } else {
                std::env::current_dir().map(|cwd| cwd.join(p))
            }
        })
        .map_err(|e| TunnelError::Service(format!("resolving config path '{raw}': {e}")))?;
    let abs_str = abs.display().to_string();
    // Validate AFTER canonicalization (prevents symlink injection of quotes, backslashes, %, or newlines!)
    if abs_str
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || matches!(b, b'"' | b'\\' | b'%'))
    {
        return Err(TunnelError::Service(
            "resolved config path contains forbidden characters (control, quote, backslash, or %)"
                .into(),
        ));
    }
    Ok(abs_str)
}

/// Atomically installs the binary to `/usr/local/bin/icmptunnel` and creates hardened config dirs.
pub fn install_binary(binary_override: Option<&str>) -> Result<()> {
    let src = match binary_override {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => std::env::current_exe()
            .map_err(|e| TunnelError::Service(format!("locating current executable: {e}")))?,
    };

    fs::create_dir_all(CONFIG_DIR)?;
    fs::set_permissions(CONFIG_DIR, fs::Permissions::from_mode(0o750))?;
    fs::create_dir_all(SERVICES_DIR)?;
    fs::set_permissions(SERVICES_DIR, fs::Permissions::from_mode(0o750))?;

    let dst = Path::new(INSTALL_BIN);
    let same_file = fs::canonicalize(&src).ok() == fs::canonicalize(dst).ok();
    if !same_file {
        // Atomic install via temp file + rename (avoids ETXTBSY on Linux!)
        let tmp = PathBuf::from(format!("{INSTALL_BIN}.tmp.{}", std::process::id()));
        fs::copy(&src, &tmp)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp, dst)?;
    }

    // Copy sibling examples/*.toml if present with restricted 0600 permissions
    if let Some(parent) = src.parent() {
        let examples_dir = parent.join("examples");
        if examples_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&examples_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Some(fname) = path.file_name() {
                            let target = Path::new(CONFIG_DIR).join(fname);
                            if !target.exists() {
                                let _ = fs::copy(&path, &target);
                                let _ =
                                    fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
                            }
                        }
                    }
                }
            }
        }
    }

    println!("Installed icmptunnel to {INSTALL_BIN} and initialized {CONFIG_DIR} (0750)");
    Ok(())
}

pub fn create_service(name: &str, mode: &str, config_path: &str, debug: bool) -> Result<()> {
    validate_service_name(name)?;
    let valid_mode = validate_service_mode(mode)?;
    let abs_cfg = sanitize_config_path(config_path)?;

    fs::create_dir_all(SERVICES_DIR)?;

    let debug_line = if debug {
        "Environment=RUST_LOG=icmptunnel=debug\n"
    } else {
        ""
    };
    let unit_content = format!(
        "[Unit]\n\
Description=icmptunnel ({name} - {valid_mode})\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={INSTALL_BIN} {valid_mode} --config \"{abs_cfg}\"\n\
Restart=on-failure\n\
RestartSec=3\n\
LimitNOFILE=65535\n\
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\n\
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN\n\
NoNewPrivileges=true\n\
{debug_line}\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    );

    let unit_path = Path::new(SYSTEMD_DIR).join(format!("icmptunnel-{name}.service"));
    fs::write(&unit_path, unit_content)?;

    let rec = ServiceRecord {
        name: name.to_string(),
        mode: valid_mode.to_string(),
        config_path: abs_cfg,
        debug,
    };
    let reg_path = Path::new(SERVICES_DIR).join(format!("{name}.json"));
    let json = serde_json::to_string_pretty(&rec)
        .map_err(|e| TunnelError::Service(format!("serializing registry entry: {e}")))?;
    fs::write(&reg_path, json)?;
    fs::set_permissions(&reg_path, fs::Permissions::from_mode(0o600))?;

    run_systemctl(&["daemon-reload"])?;
    println!("Created systemd unit {}", unit_path.display());
    Ok(())
}

pub fn control_service(action: &str, name: &str) -> Result<()> {
    validate_service_name(name)?;
    let unit = format!("icmptunnel-{name}.service");
    run_systemctl(&[action, &unit])
}

pub fn remove_service(name: &str) -> Result<()> {
    validate_service_name(name)?;
    let unit = format!("icmptunnel-{name}.service");
    let _ = run_systemctl(&["stop", &unit]);
    let _ = run_systemctl(&["disable", &unit]);

    let unit_path = Path::new(SYSTEMD_DIR).join(&unit);
    if unit_path.exists() {
        fs::remove_file(&unit_path)?;
    }
    let reg_path = Path::new(SERVICES_DIR).join(format!("{name}.json"));
    if reg_path.exists() {
        fs::remove_file(&reg_path)?;
    }
    run_systemctl(&["daemon-reload"])?;
    println!("Removed service {name}");
    Ok(())
}

pub fn service_logs(name: &str, follow: bool) -> Result<()> {
    validate_service_name(name)?;
    let unit = format!("icmptunnel-{name}.service");
    let mut cmd = Command::new("journalctl");
    cmd.args(["-u", &unit, "-n", "100"]);
    if follow {
        cmd.arg("-f");
    }
    let status = cmd
        .status()
        .map_err(|e| TunnelError::Service(format!("running journalctl: {e}")))?;
    if !status.success() {
        return Err(TunnelError::Service(format!(
            "journalctl exited with {status}"
        )));
    }
    Ok(())
}

pub fn list_services() -> Result<()> {
    let dir = Path::new(SERVICES_DIR);
    if !dir.is_dir() {
        println!("No managed services found.");
        return Ok(());
    }
    let mut records = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(rec) = serde_json::from_str::<ServiceRecord>(&raw) {
                    records.push(rec);
                }
            }
        }
    }
    if records.is_empty() {
        println!("No managed services found.");
        return Ok(());
    }
    records.sort_by(|a, b| a.name.cmp(&b.name));
    println!("{:<20} {:<10} CONFIG", "NAME", "MODE");
    for r in records {
        println!("{:<20} {:<10} {}", r.name, r.mode, r.config_path);
    }
    Ok(())
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| TunnelError::Service(format!("running systemctl {}: {e}", args.join(" "))))?;
    if !status.success() {
        return Err(TunnelError::Service(format!(
            "systemctl {} failed with {status}",
            args.join(" ")
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_injection() {
        assert!(validate_service_name("../evil").is_err());
        assert!(validate_service_name("foo\nExecStartPre=/bin/sh").is_err());
        assert!(validate_service_name("foo bar").is_err());
        assert!(validate_service_name("prod-client_01").is_ok());

        assert!(validate_service_mode("server").is_ok());
        assert!(validate_service_mode("hack").is_err());

        assert!(sanitize_config_path("/etc/ok.toml\nEvil=1").is_err());
    }
}
