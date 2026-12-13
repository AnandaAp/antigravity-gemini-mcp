use crate::platform::{default_base_dir, env_non_empty, home_dir, normalize_path, restrict_path_acl};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_ALLOWED_REDIRECT_URIS: &[&str] = &[
    "https://agent.meta.ai/api/hatch/oauth/callback",
    "https://oauth-redirect.googleusercontent.com/r/*",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
    "https://oauth-redirect-test.googleusercontent.com/r/*",
];

pub const DEFAULT_ALLOWED_HOSTS: &[&str] = &[];

static AGY_LOCK: Mutex<()> = Mutex::new(());

pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        "(not configured)".to_string()
    } else {
        "****".to_string()
    }
}

#[derive(Clone)]
pub struct AppConfig {
    pub env_path: PathBuf,
    pub data_dir: PathBuf,
    pub protected_dir: PathBuf,
    pub host_override: Option<String>,
    pub port: u16,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    pub mcp_endpoint_key: String,
    pub default_cwd: PathBuf,
    pub app_data_dir: PathBuf,
    pub allowed_redirect_uris: Vec<String>,
    pub public_base_url: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub local_tailscale_ip: Option<String>,
    pub require_auth_ignored_env: bool,
    pub agy_cli_bin: Option<String>,
    pub relay_target_client: Option<String>,
    pub relay_timeout_ms: u64,
    pub relay_offline_stale_secs: u64,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("env_path", &self.env_path)
            .field("data_dir", &self.data_dir)
            .field("protected_dir", &self.protected_dir)
            .field("host_override", &self.host_override)
            .field("port", &self.port)
            .field("oauth_client_id", &self.oauth_client_id)
            .field("oauth_client_secret", &mask_secret(&self.oauth_client_secret))
            .field("mcp_endpoint_key", &mask_secret(&self.mcp_endpoint_key))
            .field("default_cwd", &self.default_cwd)
            .field("app_data_dir", &self.app_data_dir)
            .field("require_auth", &true)
            .field("allowed_redirect_uris", &self.allowed_redirect_uris)
            .field("public_base_url", &self.public_base_url)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("agy_cli_bin", &self.agy_cli_bin)
            .field("relay_target_client", &self.relay_target_client)
            .field("relay_timeout_ms", &self.relay_timeout_ms)
            .field("relay_offline_stale_secs", &self.relay_offline_stale_secs)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntigravityConnection {
    pub ls_address: String,
    pub csrf_token: String,
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_iso() -> String {
    iso_utc_from_millis(now_millis())
}

pub fn iso_utc_from_millis(ms: u64) -> String {
    let total_secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = total_secs.div_euclid(86400);
    let sod = total_secs.rem_euclid(86400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS CSPRNG failed");
    buf
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn random_hex<const N: usize>() -> String {
    to_hex(&random_bytes::<N>())
}

pub fn random_base64url<const N: usize>() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<N>())
}

pub fn random_uuid_v4() -> String {
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        to_hex(&b[0..4]),
        to_hex(&b[4..6]),
        to_hex(&b[6..8]),
        to_hex(&b[8..10]),
        to_hex(&b[10..16])
    )
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for (&x, &y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn sanitize_log(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {}
            c => out.push(c),
        }
    }
    out
}

pub fn acquire_file_lock(data_dir: &Path, lock_name: &str) -> Option<fs::File> {
    let _ = fs::create_dir_all(data_dir);
    let lock_path = data_dir.join(lock_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .ok()?;
    let _ = file.lock();
    Some(file)
}

fn parse_env_file(path: &Path) -> Vec<(String, String)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        let val = val.to_string();
        if let Some(existing) = entries.iter_mut().find(|(ek, _)| ek == &key) {
            existing.1 = val;
        } else {
            entries.push((key, val));
        }
    }
    entries
}

fn ensure_env_key(
    entries: &mut Vec<(String, String)>,
    dirty: &mut bool,
    key: &str,
    gen_val: impl FnOnce() -> String,
) {
    let in_file = entries.iter().any(|(k, v)| k == key && !v.is_empty());
    if !in_file && env_non_empty(key).is_none() {
        let val = gen_val();
        if let Some(existing) = entries.iter_mut().find(|(k, _)| k == key) {
            existing.1 = val;
        } else {
            entries.push((key.to_string(), val));
        }
        *dirty = true;
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8], restrict_acl: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        random_hex::<4>()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if restrict_acl {
        restrict_path_acl(&tmp_path, false);
    }
    {
        use std::io::Write;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }
    drop(f);
    let mut attempts = 0;
    loop {
        match fs::rename(&tmp_path, path) {
            Ok(()) => break,
            Err(e)
                if cfg!(windows)
                    && e.kind() == std::io::ErrorKind::PermissionDenied
                    && attempts < 3 =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
    }
    if restrict_acl {
        restrict_path_acl(path, false);
    }
    Ok(())
}

pub fn write_atomic_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_file_atomic(path, bytes, false)
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_file_atomic(path, bytes, true)
}

fn parse_allowed_redirect_uris(raw: Option<&str>) -> Vec<String> {
    let custom: Vec<String> = raw
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if custom.is_empty() {
        DEFAULT_ALLOWED_REDIRECT_URIS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        custom
    }
}

fn parse_allowed_hosts(raw: Option<&str>) -> Vec<String> {
    let custom: Vec<String> = raw
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if custom.is_empty() {
        DEFAULT_ALLOWED_HOSTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        custom
    }
}

fn normalize_public_base_url(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().trim_end_matches('/');
    let parsed = url::Url::parse(s).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str().is_none()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(s.to_string())
}

fn dynamic_default_cwd() -> PathBuf {
    home_dir()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn import_local_env_if_missing(env_path: &Path, cwd: Option<&Path>) {
    if env_path.exists() {
        return;
    }
    if let Some(local_env) = cwd.map(|d| d.join(".env")).filter(|p| p.is_file())
        && let Ok(bytes) = fs::read(&local_env)
    {
        let _ = write_private_file(env_path, &bytes);
    }
}

pub fn ensure_env_and_config() -> AppConfig {
    let local_base = default_base_dir();
    let _ = fs::create_dir_all(&local_base);
    restrict_path_acl(&local_base, true);

    let env_override = env_non_empty("ENV_PATH");
    let env_path = env_override
        .as_deref()
        .map(normalize_path)
        .unwrap_or_else(|| local_base.join(".env"));
    if env_override.is_none() {
        import_local_env_if_missing(&env_path, std::env::current_dir().ok().as_deref());
    }
    let protected_dir = env_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| local_base.clone());

    let mut file_entries = parse_env_file(&env_path);
    let mut dirty = false;

    let data_dir_override = env_non_empty("DATA_DIR").or_else(|| {
        file_entries
            .iter()
            .find(|(k, v)| k == "DATA_DIR" && !v.is_empty())
            .map(|(_, v)| v.clone())
    });
    let data_dir = data_dir_override
        .as_deref()
        .map(normalize_path)
        .unwrap_or_else(|| local_base.join("data"));
    let _ = fs::create_dir_all(&data_dir);
    restrict_path_acl(&data_dir, true);

    ensure_env_key(&mut file_entries, &mut dirty, "OAUTH_CLIENT_ID", || {
        format!("antigravity-mcp-{}", random_hex::<8>())
    });
    ensure_env_key(&mut file_entries, &mut dirty, "OAUTH_CLIENT_SECRET", || {
        random_base64url::<24>()
    });
    ensure_env_key(&mut file_entries, &mut dirty, "MCP_ENDPOINT_KEY", || {
        random_base64url::<24>()
    });
    ensure_env_key(&mut file_entries, &mut dirty, "PORT", || {
        "3847".to_string()
    });
    ensure_env_key(&mut file_entries, &mut dirty, "DEFAULT_CWD", || {
        dynamic_default_cwd().to_string_lossy().into_owned()
    });

    if dirty || !env_path.exists() {
        let content = file_entries
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let _ = write_private_file(&env_path, content.as_bytes());
    } else if env_path.is_file() {
        restrict_path_acl(&env_path, false);
    }

    for cred_file in ["oauth_tokens.json", "antigravity_state.json"] {
        let p = data_dir.join(cred_file);
        if p.is_file() {
            restrict_path_acl(&p, false);
        }
    }

    let mut merged: HashMap<String, String> = file_entries.into_iter().collect();
    for (k, v) in std::env::vars() {
        merged.insert(k, v);
    }

    let get_non_empty = |k: &str| -> Option<String> {
        merged.get(k).filter(|v| !v.is_empty()).cloned()
    };

    let host_override = get_non_empty("HOST").filter(|h| h != "0.0.0.0");
    let port = get_non_empty("PORT")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(3847);
    let oauth_client_id = get_non_empty("OAUTH_CLIENT_ID").unwrap_or_default();
    let oauth_client_secret = get_non_empty("OAUTH_CLIENT_SECRET").unwrap_or_default();
    let mcp_endpoint_key = get_non_empty("MCP_ENDPOINT_KEY").unwrap_or_default();
    let default_cwd = get_non_empty("DEFAULT_CWD")
        .map(|s| normalize_path(&s))
        .unwrap_or_else(dynamic_default_cwd);
    let app_data_dir = get_non_empty("ANTIGRAVITY_APP_DATA_DIR")
        .map(|s| normalize_path(&s))
        .unwrap_or_else(|| dynamic_default_cwd().join(".gemini").join("antigravity"));
    let require_auth_ignored_env = merged
        .get("REQUIRE_AUTH")
        .is_some_and(|s| s.eq_ignore_ascii_case("false"));
    let allowed_redirect_uris = parse_allowed_redirect_uris(
        get_non_empty("ALLOWED_REDIRECT_URIS").as_deref(),
    );
    let public_base_url = normalize_public_base_url(get_non_empty("PUBLIC_BASE_URL").as_deref());
    let allowed_hosts = parse_allowed_hosts(get_non_empty("ALLOWED_HOSTS").as_deref());
    let agy_cli_bin = get_non_empty("AGY_CLI_BIN");
    let relay_target_client = get_non_empty("RELAY_TARGET_CLIENT");
    let relay_timeout_ms = get_non_empty("RELAY_TIMEOUT_MS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(120_000)
        .clamp(1_000, 600_000);
    let relay_offline_stale_secs = get_non_empty("RELAY_OFFLINE_STALE_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30);

    AppConfig {
        env_path,
        data_dir,
        protected_dir,
        host_override,
        port,
        oauth_client_id,
        oauth_client_secret,
        mcp_endpoint_key,
        default_cwd,
        app_data_dir,
        allowed_redirect_uris,
        public_base_url,
        allowed_hosts,
        local_tailscale_ip: None,
        require_auth_ignored_env,
        agy_cli_bin,
        relay_target_client,
        relay_timeout_ms,
        relay_offline_stale_secs,
    }
}

pub fn save_antigravity_connection(
    data_dir: &Path,
    ls_address: Option<&str>,
    csrf_token: Option<&str>,
    project_id: Option<&str>,
) -> bool {
    let (Some(ls), Some(csrf)) = (
        ls_address.filter(|s| !s.is_empty()),
        csrf_token.filter(|s| !s.is_empty()),
    ) else {
        return false;
    };
    let payload = AntigravityConnection {
        ls_address: ls.to_string(),
        csrf_token: csrf.to_string(),
        project_id: project_id.filter(|s| !s.is_empty()).map(str::to_string),
        updated_at: Some(now_iso()),
    };
    let _guard = AGY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".ag_state.lock");
    let path = data_dir.join("antigravity_state.json");
    if let Ok(json) = serde_json::to_string_pretty(&payload) {
        write_private_file(&path, json.as_bytes()).is_ok()
    } else {
        false
    }
}

#[cfg(feature = "antigravity")]
pub fn load_antigravity_connection(data_dir: &Path) -> Option<AntigravityConnection> {
    if let (Some(ls), Some(csrf)) = (
        env_non_empty("ANTIGRAVITY_LS_ADDRESS"),
        env_non_empty("ANTIGRAVITY_CSRF_TOKEN"),
    ) {
        return Some(AntigravityConnection {
            ls_address: ls,
            csrf_token: csrf,
            project_id: env_non_empty("ANTIGRAVITY_PROJECT_ID"),
            updated_at: None,
        });
    }
    let _guard = AGY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".ag_state.lock");
    let path = data_dir.join("antigravity_state.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_utc_formats_known_timestamps() {
        assert_eq!(iso_utc_from_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_utc_from_millis(1796237865503), "2026-12-02T18:57:45.503Z");
        assert_eq!(iso_utc_from_millis(1709210096789), "2024-02-29T12:34:56.789Z");
    }

    #[test]
    fn constant_time_eq_checks_length_and_content() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
    }

    #[test]
    fn mask_secret_and_debug_redact_secrets() {
        assert_eq!(mask_secret(""), "(not configured)");
        assert_eq!(mask_secret("abcd"), "****");
        assert_eq!(mask_secret("abcdefgh"), "****");
        assert_eq!(mask_secret("abcd12345"), "****");

        let cfg = AppConfig {
            env_path: PathBuf::from(".env"),
            data_dir: PathBuf::from("data"),
            protected_dir: PathBuf::from("protected"),
            host_override: Some("127.0.0.1".to_string()),
            port: 3847,
            oauth_client_id: "client-1".to_string(),
            oauth_client_secret: "secret_token_never_log_me".to_string(),
            mcp_endpoint_key: "endpoint_key_never_log_me".to_string(),
            default_cwd: PathBuf::from("."),
            app_data_dir: PathBuf::from("."),
            allowed_redirect_uris: vec!["https://agent.meta.ai/api/hatch/oauth/callback".to_string()],
            public_base_url: None,
            allowed_hosts: vec!["mcp.example.com".to_string()],
            local_tailscale_ip: None,
            require_auth_ignored_env: false,
            agy_cli_bin: None,
            relay_target_client: None,
            relay_timeout_ms: 120_000,
            relay_offline_stale_secs: 30,
        };
        assert_eq!(mask_secret("secret_token_never_log_me"), "****");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret_token_never_log_me"));
        assert!(!dbg.contains("endpoint_key_never_log_me"));
        assert!(!dbg.contains("secr..."));
        assert!(!dbg.contains("endp..."));
        assert!(!dbg.contains("secret_token"));
        assert!(!dbg.contains("endpoint_key_"));
        assert!(dbg.contains("****"));
    }

    #[test]
    fn default_allowed_hosts_is_empty() {
        assert!(DEFAULT_ALLOWED_HOSTS.is_empty());
        assert!(parse_allowed_hosts(None).is_empty());
        assert_eq!(
            parse_allowed_hosts(Some("mcp.example.com, alt.example.org")),
            vec!["mcp.example.com", "alt.example.org"]
        );
    }

    #[test]
    fn write_private_file_writes_and_restricts_acl() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-acl-test-{}", random_hex::<4>()));
        let file = dir.join("secret.json");
        let _ = fs::create_dir_all(&dir);
        restrict_path_acl(&dir, true);
        write_private_file(&file, b"{\"ok\":true}").expect("write_private_file");
        assert_eq!(fs::read_to_string(&file).unwrap(), "{\"ok\":true}");
        #[cfg(windows)]
        {
            let out = std::process::Command::new("icacls").arg(&file).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(!text.contains("Everyone"));
            assert!(!text.contains("BUILTIN\\Users"));
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_log_escapes_crlf_and_strips_controls() {
        assert_eq!(sanitize_log("hello\r\nworld\x00\x1b\x7f!"), "hello\\r\\nworld!");
    }

    #[test]
    fn write_atomic_file_and_file_lock_work() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-lock-test-{}", random_hex::<4>()));
        {
            let lock = acquire_file_lock(&dir, ".test.lock");
            assert!(lock.is_some());
            write_atomic_file(&dir.join("data.json"), b"{\"v\":1}").unwrap();
            write_atomic_file(&dir.join("data.json"), b"{\"v\":2}").unwrap();
        }
        assert_eq!(fs::read_to_string(dir.join("data.json")).unwrap(), "{\"v\":2}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_local_env_if_missing_copies_when_target_missing_and_preserves_existing() {
        let root = std::env::temp_dir().join(format!("ag-mcp-env-import-{}", random_hex::<4>()));
        let cwd_dir = root.join("repo");
        let state_dir = root.join("state");
        fs::create_dir_all(&cwd_dir).unwrap();
        let target_env = state_dir.join(".env");

        fs::write(
            cwd_dir.join(".env"),
            "PORT=4000\nPUBLIC_BASE_URL=https://mcp.example.com\n",
        )
        .unwrap();

        import_local_env_if_missing(&target_env, Some(&cwd_dir));
        assert!(target_env.is_file());
        let parsed = parse_env_file(&target_env);
        assert!(parsed.contains(&("PORT".to_string(), "4000".to_string())));
        assert!(parsed.contains(&(
            "PUBLIC_BASE_URL".to_string(),
            "https://mcp.example.com".to_string()
        )));

        fs::write(cwd_dir.join(".env"), "PORT=9999\n").unwrap();
        import_local_env_if_missing(&target_env, Some(&cwd_dir));
        let parsed_after = parse_env_file(&target_env);
        assert!(parsed_after.contains(&("PORT".to_string(), "4000".to_string())));

        let _ = fs::remove_dir_all(&root);
    }
}
