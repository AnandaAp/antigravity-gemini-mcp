#[cfg(not(windows))]
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "ios"))]
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const APP_DIR_NAME: &str = "antigravity-gemini-mcp";

pub fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

pub fn normalize_path(raw: &str) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(raw.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(raw)
    }
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env_non_empty("USERPROFILE")
            .or_else(|| env_non_empty("HOME"))
            .map(|s| normalize_path(&s))
    }
    #[cfg(not(windows))]
    {
        env_non_empty("HOME").map(PathBuf::from)
    }
}

pub fn default_base_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = env_non_empty("LOCALAPPDATA") {
            return normalize_path(&local).join(APP_DIR_NAME);
        }
        if let Some(profile) = env_non_empty("USERPROFILE") {
            return normalize_path(&profile)
                .join("AppData")
                .join("Local")
                .join(APP_DIR_NAME);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        if let Some(home) = home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join(APP_DIR_NAME);
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "ios")))]
    {
        if let Some(xdg) = env_non_empty("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join(APP_DIR_NAME);
        }
        if let Some(home) = home_dir() {
            return home.join(".local").join("share").join(APP_DIR_NAME);
        }
    }

    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(format!(".{APP_DIR_NAME}"))
}

#[cfg(windows)]
pub fn restrict_path_acl(path: &Path, is_dir: bool) {
    let user = match (env_non_empty("USERDOMAIN"), env_non_empty("USERNAME")) {
        (Some(d), Some(u)) => format!("{d}\\{u}"),
        (_, Some(u)) => u,
        _ => return,
    };
    let user_ace = if is_dir {
        format!("{user}:(OI)(CI)F")
    } else {
        format!("{user}:F")
    };
    let sys_ace = if is_dir {
        "*S-1-5-18:(OI)(CI)F"
    } else {
        "*S-1-5-18:F"
    };
    let _ = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &user_ace, sys_ace])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(windows))]
pub fn restrict_path_acl(path: &Path, is_dir: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if is_dir { 0o700 } else { 0o600 };
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(any(not(target_os = "ios"), test))]
pub(crate) fn parse_tailscale_ipv4_output(stdout: &str) -> Option<Ipv4Addr> {
    let mut fallback: Option<Ipv4Addr> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Ok(IpAddr::V4(ip)) = trimmed.parse::<IpAddr>() {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            let [a, b, _, _] = ip.octets();
            if a == 100 && (64..=127).contains(&b) {
                return Some(ip);
            }
            if fallback.is_none() {
                fallback = Some(ip);
            }
        }
    }
    fallback
}

pub fn discover_tailscale_ipv4() -> Option<Ipv4Addr> {
    #[cfg(target_os = "ios")]
    {
        None
    }

    #[cfg(not(target_os = "ios"))]
    {
        #[cfg(windows)]
        let candidates = [
            "tailscale",
            r"C:\Program Files\Tailscale\tailscale.exe",
        ];
        #[cfg(target_os = "macos")]
        let candidates = [
            "tailscale",
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale",
        ];
        #[cfg(not(any(windows, target_os = "macos")))]
        let candidates = [
            "tailscale",
            "/usr/bin/tailscale",
            "/usr/local/bin/tailscale",
        ];

        for bin in candidates {
            let mut cmd = Command::new(bin);
            cmd.args(["ip", "-4"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(out) = cmd.output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(ip) = parse_tailscale_ipv4_output(&text) {
                    return Some(ip);
                }
            }
        }
        None
    }
}

#[cfg(all(feature = "shell", unix, not(target_os = "ios")))]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

/// Resolves `(program, command_flag, pre_args)` for the current host OS.
#[cfg(feature = "shell")]
pub fn resolve_shell() -> Option<(String, &'static str, Vec<&'static str>)> {
    #[cfg(windows)]
    {
        Some((
            "powershell.exe".to_string(),
            "-Command",
            vec!["-NoProfile", "-NonInteractive"],
        ))
    }

    #[cfg(target_os = "ios")]
    {
        None
    }

    #[cfg(target_os = "android")]
    {
        if let Some(prefix) = env_non_empty("PREFIX") {
            let candidate = PathBuf::from(prefix).join("bin").join("sh");
            if is_executable_file(&candidate) {
                return Some((candidate.to_string_lossy().into_owned(), "-c", Vec::new()));
            }
        }
        if let Some(shell) = env_non_empty("SHELL")
            && is_executable_file(Path::new(&shell))
        {
            return Some((shell, "-c", Vec::new()));
        }
        Some(("/system/bin/sh".to_string(), "-c", Vec::new()))
    }

    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
    {
        if let Some(shell) = env_non_empty("SHELL")
            && is_executable_file(Path::new(&shell))
        {
            return Some((shell, "-c", Vec::new()));
        }
        Some(("/bin/sh".to_string(), "-c", Vec::new()))
    }
}

#[cfg(feature = "shell")]
pub async fn kill_process_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut tk = tokio::process::Command::new("taskkill");
        tk.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), tk.status()).await;
    }

    #[cfg(all(unix, not(target_os = "ios")))]
    {
        let mut cmd = tokio::process::Command::new("kill");
        cmd.args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), cmd.status()).await;
    }

    #[cfg(target_os = "ios")]
    let _ = pid;
}

#[cfg(feature = "shell")]
pub fn os_label() -> &'static str {
    #[cfg(windows)]
    {
        "Windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(target_os = "ios")]
    {
        "iOS"
    }
    #[cfg(target_os = "android")]
    {
        "Android"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        target_os = "linux"
    )))]
    {
        std::env::consts::OS
    }
}

#[cfg(feature = "shell")]
pub fn shell_label() -> &'static str {
    #[cfg(windows)]
    {
        "PowerShell"
    }
    #[cfg(target_os = "ios")]
    {
        "unsupported (iOS sandbox)"
    }
    #[cfg(all(unix, not(target_os = "ios")))]
    {
        "shell"
    }
}


#[cfg(feature = "antigravity")]
pub fn discover_agy_cli(override_bin: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_bin.map(str::trim).filter(|s| !s.is_empty()) {
        let p = normalize_path(raw);
        if p.is_file() {
            return Some(p);
        }
        return Some(PathBuf::from(raw));
    }

    #[cfg(target_os = "ios")]
    {
        None
    }

    #[cfg(not(target_os = "ios"))]
    {
        #[cfg(windows)]
        let mut candidates: Vec<PathBuf> = vec![PathBuf::from("agy.exe"), PathBuf::from("agy")];
        #[cfg(not(windows))]
        let mut candidates: Vec<PathBuf> = vec![PathBuf::from("agy")];

        #[cfg(windows)]
        {
            if let Some(local) = env_non_empty("LOCALAPPDATA") {
                let base = normalize_path(&local);
                candidates.push(base.join("agy").join("bin").join("agy.exe"));
                candidates.push(base.join("Programs").join("Antigravity").join("bin").join("agy.exe"));
                candidates.push(base.join("Programs").join("Antigravity").join("agy.exe"));
            }
            if let Some(home) = home_dir() {
                candidates.push(home.join(".local").join("bin").join("agy.exe"));
            }
        }

        #[cfg(not(windows))]
        {
            if let Some(home) = home_dir() {
                candidates.push(home.join(".local").join("bin").join("agy"));
                candidates.push(home.join(".agy").join("bin").join("agy"));
            }
            candidates.push(PathBuf::from("/usr/local/bin/agy"));
            candidates.push(PathBuf::from("/usr/bin/agy"));
            #[cfg(target_os = "macos")]
            candidates.push(PathBuf::from("/Applications/Antigravity.app/Contents/Resources/app/bin/agy"));
        }

        for cand in candidates {
            if cand.components().count() > 1 {
                if cand.is_file() {
                    return Some(cand);
                }
                continue;
            }
            if let Some(path_var) = env_non_empty("PATH") {
                for dir in std::env::split_paths(&path_var) {
                    let full = dir.join(&cand);
                    if full.is_file() {
                        return Some(full);
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tailscale_ipv4_prefers_cgnat() {
        assert_eq!(
            parse_tailscale_ipv4_output("192.168.1.5\n100.64.0.10\n"),
            Some(Ipv4Addr::new(100, 64, 0, 10))
        );
        assert_eq!(parse_tailscale_ipv4_output("127.0.0.1\n\n"), None);
    }

    #[test]
    fn default_base_dir_targets_app_name() {
        let base = default_base_dir();
        assert!(
            base.to_string_lossy().contains(APP_DIR_NAME),
            "unexpected base dir: {}",
            base.display()
        );
    }

    #[cfg(feature = "shell")]
    #[test]
    fn shell_resolution_matches_platform() {
        let shell = resolve_shell();
        #[cfg(target_os = "ios")]
        assert!(shell.is_none());
        #[cfg(not(target_os = "ios"))]
        {
            let (bin, flag, _) = shell.expect("shell resolved");
            assert!(!bin.is_empty());
            assert!(!flag.is_empty());
        }
    }
}
