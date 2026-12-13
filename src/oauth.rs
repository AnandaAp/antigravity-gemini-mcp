use crate::config::{
    AppConfig, acquire_file_lock, constant_time_eq, now_iso, now_millis, random_base64url,
    random_hex, sanitize_log, to_hex, write_private_file,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use url::{Host, Url};

const REFRESH_TOKEN_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const TOKEN_SCHEMA_VERSION: u32 = 2;
const MAX_AUTH_CODES: usize = 64;
const MAX_CSRF_TOKENS: usize = 64;
const CSRF_TOKEN_TTL_MS: u64 = 5 * 60 * 1000;
pub const RATE_LIMIT_MAX_FAILURES: u32 = 15;
pub const RATE_LIMIT_WINDOW_MS: u64 = 60 * 1000;
pub const RATE_LIMIT_MAX_KEYS: usize = 1024;

static TOKEN_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessTokenEntry {
    pub client_id: String,
    pub scope: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTokenEntry {
    pub client_id: String,
    pub scope: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_id: Option<String>,
    #[serde(default)]
    pub is_public_client: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumedRefreshEntry {
    pub family_id: String,
    pub client_id: String,
    pub consumed_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub access: BTreeMap<String, AccessTokenEntry>,
    #[serde(default)]
    pub refresh: BTreeMap<String, RefreshTokenEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub consumed_refresh: BTreeMap<String, ConsumedRefreshEntry>,
}

#[derive(Clone, Debug)]
pub struct AuthCodeRecord {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub scope: String,
    pub expires_at: u64,
}

#[derive(Default)]
pub struct RateLimiter {
    entries: HashMap<String, (u32, u64)>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_limited(&mut self, key: &str, now: u64) -> bool {
        if let Some(&(count, start)) = self.entries.get(key) {
            if now.saturating_sub(start) < RATE_LIMIT_WINDOW_MS {
                return count >= RATE_LIMIT_MAX_FAILURES;
            }
            self.entries.remove(key);
        }
        false
    }

    pub fn record_failure(&mut self, key: &str, now: u64) {
        if let Some((count, start)) = self.entries.get_mut(key) {
            if now.saturating_sub(*start) < RATE_LIMIT_WINDOW_MS {
                *count = count.saturating_add(1);
            } else {
                *count = 1;
                *start = now;
            }
            return;
        }
        if self.entries.len() >= RATE_LIMIT_MAX_KEYS {
            self.entries
                .retain(|_, (_, start)| now.saturating_sub(*start) < RATE_LIMIT_WINDOW_MS);
            if self.entries.len() >= RATE_LIMIT_MAX_KEYS
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key.to_string(), (1, now));
    }
}

#[derive(Default)]
pub struct OAuthState {
    pub auth_codes: Mutex<HashMap<String, AuthCodeRecord>>,
    pub csrf_tokens: Mutex<HashMap<String, u64>>,
    pub rate_limiter: Mutex<RateLimiter>,
}

impl OAuthState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_rate_limited(&self, key: &str) -> bool {
        self.rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_limited(key, now_millis())
    }

    pub fn record_auth_failure(&self, key: &str) {
        self.rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_failure(key, now_millis());
    }
}

pub struct AuthCheck {
    pub ok: bool,
    pub client_id: Option<String>,
    pub token_hash: Option<String>,
}

fn sha256_hex(input: &str) -> String {
    to_hex(&Sha256::digest(input.as_bytes()))
}

fn is_refresh_expired(created_at: u64, now: u64) -> bool {
    now > created_at.saturating_add(REFRESH_TOKEN_TTL_MS)
}

fn load_tokens(data_dir: &Path) -> TokenStore {
    let path = data_dir.join("oauth_tokens.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return TokenStore {
            schema_version: TOKEN_SCHEMA_VERSION,
            ..Default::default()
        };
    };
    let Ok(mut store) = serde_json::from_str::<TokenStore>(&raw) else {
        return TokenStore {
            schema_version: TOKEN_SCHEMA_VERSION,
            ..Default::default()
        };
    };
    if store.schema_version < TOKEN_SCHEMA_VERSION {
        store.access = std::mem::take(&mut store.access)
            .into_iter()
            .map(|(k, v)| (sha256_hex(&k), v))
            .collect();
        store.refresh = std::mem::take(&mut store.refresh)
            .into_iter()
            .map(|(k, v)| (sha256_hex(&k), v))
            .collect();
        store.schema_version = TOKEN_SCHEMA_VERSION;
        save_tokens(data_dir, &mut store);
    }
    store
}

pub fn ensure_tokens_migrated(data_dir: &Path) {
    let _guard = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".oauth_tokens.lock");
    let _ = load_tokens(data_dir);
}

fn save_tokens(data_dir: &Path, store: &mut TokenStore) {
    let now = now_millis();
    store.schema_version = TOKEN_SCHEMA_VERSION;
    store.access.retain(|_, v| v.expires_at >= now);
    store
        .refresh
        .retain(|_, v| !is_refresh_expired(v.created_at, now));
    store.consumed_refresh.retain(|_, v| v.expires_at >= now);
    let path = data_dir.join("oauth_tokens.json");
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = write_private_file(&path, json.as_bytes());
    }
}

fn issue_token_pair_in_store(
    store: &mut TokenStore,
    client_id: &str,
    scope: &str,
    family_id: String,
    is_public_client: bool,
    now: u64,
) -> Value {
    let access_token = random_base64url::<32>();
    let refresh_token = random_base64url::<32>();
    let expires_in: u64 = 86400;

    store.schema_version = TOKEN_SCHEMA_VERSION;
    store.access.insert(
        sha256_hex(&access_token),
        AccessTokenEntry {
            client_id: client_id.to_string(),
            scope: scope.to_string(),
            expires_at: now + expires_in * 1000,
            family_id: Some(family_id.clone()),
        },
    );
    store.refresh.insert(
        sha256_hex(&refresh_token),
        RefreshTokenEntry {
            client_id: client_id.to_string(),
            scope: scope.to_string(),
            created_at: now,
            family_id: Some(family_id),
            is_public_client,
        },
    );

    json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": refresh_token,
        "scope": scope,
    })
}

fn issue_token_pair(
    data_dir: &Path,
    client_id: &str,
    scope: &str,
    is_public_client: bool,
) -> Value {
    let _guard = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".oauth_tokens.lock");
    let mut store = load_tokens(data_dir);
    let now = now_millis();
    let res = issue_token_pair_in_store(
        &mut store,
        client_id,
        scope,
        random_hex::<16>(),
        is_public_client,
        now,
    );
    save_tokens(data_dir, &mut store);
    res
}

pub fn validate_bearer_token(headers: &HeaderMap, config: &AppConfig) -> AuthCheck {
    let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return AuthCheck {
            ok: false,
            client_id: None,
            token_hash: None,
        };
    };
    let Some(rest) = auth_val.strip_prefix("Bearer ") else {
        return AuthCheck {
            ok: false,
            client_id: None,
            token_hash: None,
        };
    };
    let token = rest.trim();
    if token.is_empty() {
        return AuthCheck {
            ok: false,
            client_id: None,
            token_hash: None,
        };
    }
    let token_hash = sha256_hex(token);
    let _guard = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(&config.data_dir, ".oauth_tokens.lock");
    let store = load_tokens(&config.data_dir);
    let Some(entry) = store.access.get(&token_hash) else {
        return AuthCheck {
            ok: false,
            client_id: None,
            token_hash: None,
        };
    };
    if entry.expires_at < now_millis() {
        return AuthCheck {
            ok: false,
            client_id: None,
            token_hash: None,
        };
    }
    AuthCheck {
        ok: true,
        client_id: Some(entry.client_id.clone()),
        token_hash: Some(token_hash),
    }
}

fn header_non_empty<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
}

fn parse_clean_host_header(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(',')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let parsed = Url::parse(&format!("http://{trimmed}")).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host_only = parsed.host_str()?.to_ascii_lowercase();
    let authority = match parsed.port() {
        Some(p) => format!("{host_only}:{p}"),
        None => host_only.clone(),
    };
    Some((host_only, authority))
}

fn is_local_listener_host(host_only: &str, config: &AppConfig) -> bool {
    matches!(host_only, "localhost" | "127.0.0.1" | "[::1]")
        || config
            .local_tailscale_ip
            .as_deref()
            .is_some_and(|ip| ip.eq_ignore_ascii_case(host_only))
}

pub fn get_base_url(headers: &HeaderMap, config: &AppConfig) -> String {
    if let Some(ref public_base) = config.public_base_url {
        return public_base.clone();
    }

    if let Some(xfh) = header_non_empty(headers, "x-forwarded-host")
        && let Some((host_only, _)) = parse_clean_host_header(xfh)
        && config.allowed_hosts.iter().any(|h| h == &host_only)
    {
        return format!("https://{host_only}");
    }

    if let Some(host_hdr) = header_non_empty(headers, "host")
        && let Some((host_only, authority)) = parse_clean_host_header(host_hdr)
    {
        if config.allowed_hosts.iter().any(|h| h == &host_only) {
            return format!("https://{host_only}");
        }
        if is_local_listener_host(&host_only, config) {
            return format!("http://{authority}");
        }
    }

    if let Some(first_allowed) = config.allowed_hosts.first() {
        return format!("https://{first_allowed}");
    }
    format!("http://127.0.0.1:{}", config.port)
}

fn json_no_store(status: StatusCode, data: Value) -> Response {
    let body = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

pub fn too_many_requests_response() -> Response {
    let body = json!({
        "error": "too_many_requests",
        "error_description": "Too many failed authentication attempts. Try again later."
    })
    .to_string();
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "60"),
        ],
        body,
    )
        .into_response()
}

fn validate_scope(raw_scope: &str) -> Result<(), Response> {
    if raw_scope.len() > 128 {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_scope", "error_description": "Scope exceeds 128 characters" }),
        ));
    }
    let tokens: Vec<&str> = raw_scope.split(' ').filter(|s| !s.is_empty()).collect();
    if tokens.is_empty() || !tokens.iter().all(|&t| t == "mcp:tools") {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_scope", "error_description": "Scope must be a subset of: mcp:tools" }),
        ));
    }
    Ok(())
}

fn extract_cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

pub fn send_unauthorized(headers: &HeaderMap, config: &AppConfig) -> Response {
    let base_url = get_base_url(headers, config);
    let www_auth = format!(
        "Bearer resource_metadata=\"{base_url}/.well-known/oauth-protected-resource\", realm=\"antigravity-gemini-mcp\", scope=\"mcp:tools\""
    );
    let body = json!({
        "error": "unauthorized",
        "error_description": "Valid Bearer token required"
    })
    .to_string();
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response();
    let hdr_val = HeaderValue::from_str(&www_auth).unwrap_or_else(|_| {
        HeaderValue::from_static("Bearer realm=\"antigravity-gemini-mcp\", scope=\"mcp:tools\"")
    });
    resp.headers_mut().insert(header::WWW_AUTHENTICATE, hdr_val);
    resp
}

fn verify_client_credentials(client_id: &str, client_secret: &str, config: &AppConfig) -> bool {
    constant_time_eq(client_id.as_bytes(), config.oauth_client_id.as_bytes())
        && constant_time_eq(client_secret.as_bytes(), config.oauth_client_secret.as_bytes())
}

fn verify_pkce(code_verifier: &str, code_challenge: &str, method: &str) -> bool {
    if code_challenge.is_empty() || code_verifier.is_empty() || method != "S256" {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(encoded.as_bytes(), code_challenge.as_bytes())
}

pub fn is_loopback_redirect_uri(uri: &str) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if parsed.scheme() != "http" {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback() && ip.octets() == [127, 0, 0, 1],
        _ => false,
    }
}

pub fn is_allowed_redirect_uri(uri: &str, allowed_https: &[String]) -> bool {
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "http" => is_loopback_redirect_uri(uri),
        "https" => allowed_https.iter().any(|pattern| {
            if let Some(prefix) = pattern.strip_suffix('*') {
                let Ok(pat_url) = Url::parse(prefix) else {
                    return false;
                };
                parsed.scheme() == pat_url.scheme()
                    && parsed.host_str() == pat_url.host_str()
                    && parsed.port_or_known_default() == pat_url.port_or_known_default()
                    && parsed.path().starts_with(pat_url.path())
            } else {
                let Ok(pat_url) = Url::parse(pattern) else {
                    return false;
                };
                parsed.scheme() == pat_url.scheme()
                    && parsed.host_str() == pat_url.host_str()
                    && parsed.port_or_known_default() == pat_url.port_or_known_default()
                    && parsed.path() == pat_url.path()
                    && parsed.query() == pat_url.query()
            }
        }),
        _ => false,
    }
}

fn rotate_refresh_token_at(
    data_dir: &Path,
    refresh_token: &str,
    client_auth_valid: bool,
    now: u64,
) -> Result<Value, (StatusCode, Value)> {
    if refresh_token.is_empty() {
        return Err((StatusCode::BAD_REQUEST, json!({ "error": "invalid_grant" })));
    }
    let token_hash = sha256_hex(refresh_token);
    let _guard = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".oauth_tokens.lock");
    let mut store = load_tokens(data_dir);

    if let Some(entry_ref) = store.refresh.get(&token_hash) {
        if !entry_ref.is_public_client && !client_auth_valid {
            return Err((StatusCode::UNAUTHORIZED, json!({ "error": "invalid_client" })));
        }
        let entry = store.refresh.remove(&token_hash).unwrap();
        if is_refresh_expired(entry.created_at, now) {
            save_tokens(data_dir, &mut store);
            return Err((
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_grant",
                    "error_description": "Refresh token expired"
                }),
            ));
        }
        let family_id = entry.family_id.unwrap_or_else(random_hex::<16>);
        store.consumed_refresh.insert(
            token_hash,
            ConsumedRefreshEntry {
                family_id: family_id.clone(),
                client_id: entry.client_id.clone(),
                consumed_at: now,
                expires_at: entry.created_at.saturating_add(REFRESH_TOKEN_TTL_MS),
            },
        );
        let pair = issue_token_pair_in_store(
            &mut store,
            &entry.client_id,
            &entry.scope,
            family_id,
            entry.is_public_client,
            now,
        );
        save_tokens(data_dir, &mut store);
        return Ok(pair);
    }

    if let Some(consumed) = store.consumed_refresh.get(&token_hash).cloned() {
        let before_refresh = store.refresh.len();
        store
            .refresh
            .retain(|_, v| v.family_id.as_deref() != Some(consumed.family_id.as_str()));
        let revoked_refresh = before_refresh - store.refresh.len();

        let before_access = store.access.len();
        store
            .access
            .retain(|_, v| v.family_id.as_deref() != Some(consumed.family_id.as_str()));
        let revoked_access = before_access - store.access.len();

        save_tokens(data_dir, &mut store);
        let alert = format!(
            "[{}] SECURITY ALERT: Refresh token reuse detected for client {} (family {}); revoked {} active refresh token(s) and {} access token(s)",
            now_iso(),
            sanitize_log(&consumed.client_id),
            sanitize_log(&consumed.family_id),
            revoked_refresh,
            revoked_access
        );
        println!("{alert}");
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_grant",
                "error_description": "Refresh token reuse detected; token family revoked"
            }),
        ));
    }

    Err((StatusCode::BAD_REQUEST, json!({ "error": "invalid_grant" })))
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn decode_uri_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn set_query_param(url: &mut Url, key: &str, value: &str) {
    let existing: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != key)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        for (k, v) in existing {
            qp.append_pair(&k, &v);
        }
        qp.append_pair(key, value);
    }
}

fn parse_form_params(raw: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect()
}

fn parse_token_params(raw: &str, content_type: &str) -> Result<HashMap<String, String>, ()> {
    if content_type.contains("application/json") {
        let src = if raw.is_empty() { "{}" } else { raw };
        let val: Value = serde_json::from_str(src).map_err(|_| ())?;
        let Some(obj) = val.as_object() else {
            return Err(());
        };
        let mut map = HashMap::new();
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Null => "null".to_string(),
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
        return Ok(map);
    }
    Ok(parse_form_params(raw))
}

fn render_authorize_html(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    scope: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    csrf_token: &str,
) -> String {
    let cid = escape_html(client_id);
    let ruri = escape_html(redirect_uri);
    let st = escape_html(state);
    let sc = escape_html(scope);
    let cc = escape_html(code_challenge);
    let ccm = escape_html(code_challenge_method);
    let csrf = escape_html(csrf_token);

    [
        "<!doctype html>",
        "<html lang=\"en\">",
        "<head>",
        "  <meta charset=\"utf-8\" />",
        "  <title>Authorize Antigravity Gemini MCP</title>",
        "  <style>",
        "    body { font-family: system-ui, sans-serif; background: #0f1117; color: #e6edf3; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }",
        "    .card { background: #161b22; border: 1px solid #30363d; border-radius: 14px; padding: 28px; max-width: 420px; width: 90%; box-shadow: 0 12px 32px rgba(0,0,0,0.45); }",
        "    h1 { font-size: 1.25rem; margin: 0 0 8px; }",
        "    p { color: #8b949e; font-size: 0.92rem; line-height: 1.5; }",
        "    code { background: #0d1117; padding: 2px 6px; border-radius: 6px; color: #79c0ff; }",
        "    .actions { display: flex; gap: 12px; margin-top: 22px; }",
        "    button { flex: 1; padding: 10px 16px; border-radius: 8px; border: none; font-weight: 600; cursor: pointer; font-size: 0.95rem; }",
        "    .approve { background: #238636; color: #fff; }",
        "    .deny { background: #21262d; color: #c9d1d9; }",
        "  </style>",
        "</head>",
        "<body>",
        "  <div class=\"card\">",
        "    <h1>Connect Client to Antigravity Gemini MCP</h1>",
        &format!("    <p>Client <code>{cid}</code> requests access to scope <code>{sc}</code> (Local workspace, two-way bridge, and configured agent tools).</p>"),
        "    <form method=\"POST\" action=\"/oauth/authorize\">",
        &format!("      <input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\" />"),
        &format!("      <input type=\"hidden\" name=\"client_id\" value=\"{cid}\" />"),
        &format!("      <input type=\"hidden\" name=\"redirect_uri\" value=\"{ruri}\" />"),
        &format!("      <input type=\"hidden\" name=\"state\" value=\"{st}\" />"),
        &format!("      <input type=\"hidden\" name=\"scope\" value=\"{sc}\" />"),
        &format!("      <input type=\"hidden\" name=\"code_challenge\" value=\"{cc}\" />"),
        &format!("      <input type=\"hidden\" name=\"code_challenge_method\" value=\"{ccm}\" />"),
        "      <div style=\"margin-top: 14px;\">",
        "        <label for=\"passcode\" style=\"display:block;font-size:0.85rem;color:#8b949e;margin-bottom:6px;\">MCP Endpoint Key</label>",
        "        <input id=\"passcode\" name=\"passcode\" type=\"password\" required autocomplete=\"off\" placeholder=\"Enter MCP_ENDPOINT_KEY\" style=\"width:100%;box-sizing:border-box;padding:9px 11px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font-size:0.92rem;\" />",
        "      </div>",
        "      <div class=\"actions\">",
        "        <button class=\"deny\" type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>",
        "        <button class=\"approve\" type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>",
        "      </div>",
        "    </form>",
        "  </div>",
        "</body>",
        "</html>",
    ]
    .join("\n")
}

fn validate_authorize_request(
    method: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    config: &AppConfig,
) -> Result<Url, Response> {
    if redirect_uri.is_empty() {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request", "error_description": "Missing redirect_uri" }),
        ));
    }
    let Ok(parsed_target) = Url::parse(redirect_uri) else {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request", "error_description": "Invalid redirect_uri" }),
        ));
    };
    if !is_allowed_redirect_uri(redirect_uri, &config.allowed_redirect_uris) {
        println!(
            "[{}] [OAuth-Audit] REJECT {} /oauth/authorize disallowed redirect_uri={} client_id={}",
            now_iso(),
            method,
            sanitize_log(redirect_uri),
            sanitize_log(client_id)
        );
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request", "error_description": "Disallowed redirect_uri" }),
        ));
    }
    if client_id.is_empty()
        || !constant_time_eq(client_id.as_bytes(), config.oauth_client_id.as_bytes())
    {
        println!(
            "[{}] [OAuth-Audit] REJECT {} /oauth/authorize unknown client_id={} redirect_uri={}",
            now_iso(),
            method,
            sanitize_log(client_id),
            sanitize_log(redirect_uri)
        );
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "unauthorized_client", "error_description": "Unknown client_id" }),
        ));
    }
    if code_challenge.is_empty() || code_challenge_method != "S256" {
        println!(
            "[{}] [OAuth-Audit] REJECT {} /oauth/authorize missing/non-S256 PKCE client_id={} redirect_uri={} method={}",
            now_iso(),
            method,
            sanitize_log(client_id),
            sanitize_log(redirect_uri),
            sanitize_log(code_challenge_method)
        );
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request", "error_description": "PKCE S256 code_challenge is required" }),
        ));
    }
    Ok(parsed_target)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_oauth_request(
    method: &str,
    pathname: &str,
    raw_query: &str,
    headers: &HeaderMap,
    raw_body: &str,
    config: &AppConfig,
    oauth: &OAuthState,
    client_key: &str,
) -> Option<Response> {
    let base_url = get_base_url(headers, config);

    if method == "GET" && pathname.starts_with("/.well-known/oauth-protected-resource") {
        return Some(json_no_store(
            StatusCode::OK,
            json!({
                "resource": format!("{base_url}/mcp"),
                "authorization_servers": [base_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            }),
        ));
    }

    if method == "GET"
        && (pathname.starts_with("/.well-known/oauth-authorization-server")
            || pathname.starts_with("/.well-known/openid-configuration"))
    {
        return Some(json_no_store(
            StatusCode::OK,
            json!({
                "issuer": base_url,
                "authorization_endpoint": format!("{base_url}/oauth/authorize"),
                "token_endpoint": format!("{base_url}/oauth/token"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["mcp:tools"],
            }),
        ));
    }

    if method == "POST" && pathname == "/oauth/register" {
        return Some(json_no_store(
            StatusCode::FORBIDDEN,
            json!({
                "error": "access_denied",
                "error_description": "Dynamic client registration is disabled. Use configured OAUTH_CLIENT_ID.",
            }),
        ));
    }

    if method == "GET" && pathname == "/oauth/authorize" {
        let p = parse_form_params(raw_query);
        let get_or = |k: &str, default: &str| -> String {
            p.get(k)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| default.to_string())
        };
        let client_id = get_or("client_id", "");
        let redirect_uri = get_or("redirect_uri", "");
        let state = get_or("state", "");
        let scope = get_or("scope", "mcp:tools");
        let code_challenge = get_or("code_challenge", "");
        let code_challenge_method = get_or("code_challenge_method", "");

        if let Err(err_resp) = validate_authorize_request(
            "GET",
            &client_id,
            &redirect_uri,
            &code_challenge,
            &code_challenge_method,
            config,
        ) {
            return Some(err_resp);
        }
        if let Err(err_resp) = validate_scope(&scope) {
            return Some(err_resp);
        }

        let csrf_nonce = random_base64url::<24>();
        let now = now_millis();
        {
            let mut csrf = oauth.csrf_tokens.lock().unwrap_or_else(|e| e.into_inner());
            csrf.retain(|_, exp| *exp >= now);
            while csrf.len() >= MAX_CSRF_TOKENS {
                let Some(oldest) = csrf.iter().min_by_key(|(_, exp)| *exp).map(|(k, _)| k.clone())
                else {
                    break;
                };
                csrf.remove(&oldest);
            }
            csrf.insert(csrf_nonce.clone(), now + CSRF_TOKEN_TTL_MS);
        }

        println!(
            "[{}] [OAuth-Audit] GET /oauth/authorize client_id={} redirect_uri={} pkce=S256",
            now_iso(),
            sanitize_log(&client_id),
            sanitize_log(&redirect_uri)
        );

        let html = render_authorize_html(
            &client_id,
            &redirect_uri,
            &state,
            &scope,
            &code_challenge,
            &code_challenge_method,
            &csrf_nonce,
        );
        let cookie_val =
            format!("mcp_csrf={csrf_nonce}; HttpOnly; SameSite=Strict; Path=/oauth/authorize");
        let mut resp = (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::X_FRAME_OPTIONS, "DENY"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                ),
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            html,
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
            resp.headers_mut().insert(header::SET_COOKIE, hv);
        }
        return Some(resp);
    }

    if method == "POST" && pathname == "/oauth/authorize" {
        if oauth.is_rate_limited(client_key) {
            return Some(too_many_requests_response());
        }
        let params = parse_form_params(raw_body);
        let form_csrf = params.get("csrf_token").map(String::as_str).unwrap_or("");
        let cookie_csrf = extract_cookie_value(headers, "mcp_csrf").unwrap_or("");
        let now = now_millis();
        let csrf_ok = !form_csrf.is_empty()
            && !cookie_csrf.is_empty()
            && constant_time_eq(form_csrf.as_bytes(), cookie_csrf.as_bytes())
            && {
                let mut csrf = oauth.csrf_tokens.lock().unwrap_or_else(|e| e.into_inner());
                csrf.retain(|_, exp| *exp >= now);
                csrf.remove(form_csrf).is_some_and(|exp| exp >= now)
            };
        if !csrf_ok {
            oauth.record_auth_failure(client_key);
            return Some(json_no_store(
                StatusCode::FORBIDDEN,
                json!({ "error": "invalid_request", "error_description": "Invalid or expired CSRF token" }),
            ));
        }

        let get_or = |k: &str, default: &str| -> String {
            params
                .get(k)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| default.to_string())
        };
        let decision = params.get("decision").map(String::as_str).unwrap_or("");
        let passcode = params.get("passcode").map(String::as_str).unwrap_or("");
        let redirect_uri = get_or("redirect_uri", "");
        let state = get_or("state", "");
        let client_id = get_or("client_id", "");
        let scope = get_or("scope", "mcp:tools");
        let code_challenge = get_or("code_challenge", "");
        let code_challenge_method = get_or("code_challenge_method", "");

        let mut target = match validate_authorize_request(
            "POST",
            &client_id,
            &redirect_uri,
            &code_challenge,
            &code_challenge_method,
            config,
        ) {
            Ok(u) => u,
            Err(err_resp) => {
                oauth.record_auth_failure(client_key);
                return Some(err_resp);
            }
        };
        if let Err(err_resp) = validate_scope(&scope) {
            oauth.record_auth_failure(client_key);
            return Some(err_resp);
        }

        println!(
            "[{}] [OAuth-Audit] POST /oauth/authorize decision={} client_id={} redirect_uri={} pkce=S256",
            now_iso(),
            sanitize_log(decision),
            sanitize_log(&client_id),
            sanitize_log(&redirect_uri)
        );

        if decision != "approve" {
            set_query_param(&mut target, "error", "access_denied");
            if !state.is_empty() {
                set_query_param(&mut target, "state", &state);
            }
            let mut resp = StatusCode::FOUND.into_response();
            if let Ok(loc) = HeaderValue::from_str(target.as_str()) {
                resp.headers_mut().insert(header::LOCATION, loc);
            }
            return Some(resp);
        }

        if !constant_time_eq(passcode.as_bytes(), config.mcp_endpoint_key.as_bytes()) {
            oauth.record_auth_failure(client_key);
            return Some(json_no_store(
                StatusCode::FORBIDDEN,
                json!({ "error": "access_denied", "error_description": "Invalid MCP Endpoint Key" }),
            ));
        }

        let code = random_base64url::<24>();
        {
            let mut codes = oauth.auth_codes.lock().unwrap_or_else(|e| e.into_inner());
            codes.retain(|_, v| v.expires_at >= now);
            if codes.len() >= MAX_AUTH_CODES {
                return Some(json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "temporarily_unavailable", "error_description": "Too many pending authorization requests" }),
                ));
            }
            codes.insert(
                code.clone(),
                AuthCodeRecord {
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    scope,
                    expires_at: now + 5 * 60 * 1000,
                },
            );
        }

        set_query_param(&mut target, "code", &code);
        if !state.is_empty() {
            set_query_param(&mut target, "state", &state);
        }
        let mut resp = StatusCode::FOUND.into_response();
        if let Ok(loc) = HeaderValue::from_str(target.as_str()) {
            resp.headers_mut().insert(header::LOCATION, loc);
        }
        return Some(resp);
    }

    if method == "POST" && pathname == "/oauth/token" {
        if oauth.is_rate_limited(client_key) {
            return Some(too_many_requests_response());
        }
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let Ok(params) = parse_token_params(raw_body, content_type) else {
            oauth.record_auth_failure(client_key);
            return Some(json_no_store(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request" }),
            ));
        };

        let mut client_id = params.get("client_id").cloned().unwrap_or_default();
        let mut client_secret = params.get("client_secret").cloned().unwrap_or_default();

        if let Some(auth_val) = headers.get(header::AUTHORIZATION) {
            let auth_bytes = auth_val.as_bytes();
            if auth_bytes.len() >= 6 && auth_bytes[..6].eq_ignore_ascii_case(b"basic ") {
                let Ok(auth_str) = auth_val.to_str() else {
                    oauth.record_auth_failure(client_key);
                    return Some(json_no_store(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_client" }),
                    ));
                };
                let b64 = &auth_str[6..];
                let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                let Ok(decoded_bytes) = STANDARD.decode(cleaned) else {
                    oauth.record_auth_failure(client_key);
                    return Some(json_no_store(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_client" }),
                    ));
                };
                let decoded = String::from_utf8_lossy(&decoded_bytes);
                let Some((cid, csec)) = decoded.split_once(':') else {
                    oauth.record_auth_failure(client_key);
                    return Some(json_no_store(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "invalid_client" }),
                    ));
                };
                client_id = decode_uri_component(cid);
                client_secret = decode_uri_component(csec);
            }
        }

        let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");

        if grant_type == "client_credentials" {
            if !verify_client_credentials(&client_id, &client_secret, config) {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_client" }),
                ));
            }
            let scope = params
                .get("scope")
                .filter(|s| !s.is_empty())
                .map(String::as_str)
                .unwrap_or("mcp:tools");
            if let Err(err_resp) = validate_scope(scope) {
                oauth.record_auth_failure(client_key);
                return Some(err_resp);
            }
            return Some(json_no_store(
                StatusCode::OK,
                issue_token_pair(&config.data_dir, &client_id, scope, false),
            ));
        }

        if grant_type == "authorization_code" {
            let code = params.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            let code_verifier = params
                .get("code_verifier")
                .map(String::as_str)
                .unwrap_or("");

            let record = {
                let mut codes = oauth.auth_codes.lock().unwrap_or_else(|e| e.into_inner());
                codes.remove(code)
            };

            let Some(record) = record else {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "Invalid or expired code" }),
                ));
            };
            if record.expires_at < now_millis() {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "Invalid or expired code" }),
                ));
            }
            if record.redirect_uri != redirect_uri {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "redirect_uri mismatch" }),
                ));
            }
            if !is_allowed_redirect_uri(&record.redirect_uri, &config.allowed_redirect_uris) {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "Disallowed redirect_uri" }),
                ));
            }
            let eff_client_id = if client_id.is_empty() {
                record.client_id.as_str()
            } else {
                client_id.as_str()
            };
            if !constant_time_eq(eff_client_id.as_bytes(), record.client_id.as_bytes())
                || !constant_time_eq(eff_client_id.as_bytes(), config.oauth_client_id.as_bytes())
            {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_client" }),
                ));
            }
            let is_loopback = is_loopback_redirect_uri(&record.redirect_uri);
            println!(
                "[{}] [OAuth-Audit] POST /oauth/token grant=authorization_code client_id={} redirect_uri={} loopback={} has_secret={} pkce_s256_ok={} has_verifier={}",
                now_iso(),
                sanitize_log(eff_client_id),
                sanitize_log(redirect_uri),
                is_loopback,
                !client_secret.is_empty(),
                !record.code_challenge.is_empty() && record.code_challenge_method == "S256",
                !code_verifier.is_empty()
            );
            // Confidential HTTPS clients must always present valid client credentials.
            // Loopback desktop harnesses may authenticate as public PKCE S256 clients without a secret.
            if (!is_loopback || !client_secret.is_empty())
                && !verify_client_credentials(eff_client_id, &client_secret, config)
            {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "invalid_client" }),
                ));
            }
            if !verify_pkce(
                code_verifier,
                &record.code_challenge,
                &record.code_challenge_method,
            ) {
                oauth.record_auth_failure(client_key);
                return Some(json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "invalid_grant", "error_description": "PKCE verification failed" }),
                ));
            }
            let is_public = is_loopback && client_secret.is_empty();
            return Some(json_no_store(
                StatusCode::OK,
                issue_token_pair(&config.data_dir, &record.client_id, &record.scope, is_public),
            ));
        }

        if grant_type == "refresh_token" {
            let refresh_token = params
                .get("refresh_token")
                .map(String::as_str)
                .unwrap_or("");
            let client_auth_valid = verify_client_credentials(&client_id, &client_secret, config);
            return Some(
                match rotate_refresh_token_at(
                    &config.data_dir,
                    refresh_token,
                    client_auth_valid,
                    now_millis(),
                ) {
                    Ok(pair) => json_no_store(StatusCode::OK, pair),
                    Err((status, err)) => {
                        oauth.record_auth_failure(client_key);
                        json_no_store(status, err)
                    }
                },
            );
        }

        oauth.record_auth_failure(client_key);
        return Some(json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "unsupported_grant_type" }),
        ));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce(verifier, challenge, "S256"));
        assert!(!verify_pkce("wrong", challenge, "S256"));
        assert!(!verify_pkce("", challenge, "S256"));
        assert!(!verify_pkce(verifier, "", "S256"));
        assert!(!verify_pkce("abc", "abc", "plain"));
    }

    #[test]
    fn redirect_uri_allowlist_checks_loopback_and_https_strictly() {
        let allowed: Vec<String> = crate::config::DEFAULT_ALLOWED_REDIRECT_URIS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert!(is_allowed_redirect_uri("https://agent.meta.ai/api/hatch/oauth/callback", &allowed));
        assert!(is_allowed_redirect_uri("https://oauth-redirect.googleusercontent.com/r/abc", &allowed));
        assert!(is_allowed_redirect_uri("https://oauth-redirect-sandbox.googleusercontent.com/r/abc", &allowed));
        assert!(is_allowed_redirect_uri("https://oauth-redirect-test.googleusercontent.com/r/abc", &allowed));
        assert!(is_allowed_redirect_uri("http://127.0.0.1:4567/cb", &allowed));
        assert!(is_allowed_redirect_uri("http://localhost:3000/callback", &allowed));
        assert!(is_loopback_redirect_uri("http://127.0.0.1:4567/cb"));
        assert!(!is_loopback_redirect_uri("https://agent.meta.ai/api/hatch/oauth/callback"));

        assert!(!is_allowed_redirect_uri("https://evil.example/cb", &allowed));
        assert!(!is_allowed_redirect_uri("https://oauth-redirect.googleusercontent.com/a/abc", &allowed));
        assert!(!is_allowed_redirect_uri("http://localhost.evil.com/cb", &allowed));
        assert!(!is_allowed_redirect_uri("http://user@127.0.0.1:8080/cb", &allowed));
        assert!(!is_allowed_redirect_uri("https://127.0.0.1:8080/cb", &allowed));
        assert!(!is_allowed_redirect_uri("javascript:alert(1)", &allowed));
    }

    #[test]
    fn refresh_token_expiry_and_reuse_revokes_only_compromised_family() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-rt-test-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let now = now_millis();

        let fam1 = issue_token_pair(&dir, "client-a", "mcp:tools", false);
        let fam2 = issue_token_pair(&dir, "client-a", "mcp:tools", false);
        let rt1 = fam1["refresh_token"].as_str().unwrap().to_string();
        let rt2 = fam2["refresh_token"].as_str().unwrap().to_string();
        let at2 = fam2["access_token"].as_str().unwrap().to_string();

        let rotated = rotate_refresh_token_at(&dir, &rt1, true, now + 1000).expect("rotation succeeds");
        let rt1_new = rotated["refresh_token"].as_str().unwrap().to_string();
        let at1_new = rotated["access_token"].as_str().unwrap().to_string();
        assert_ne!(rt1_new, rt1);

        let (status, err) = rotate_refresh_token_at(&dir, &rt1, true, now + 2000).unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_grant");

        {
            let _g = TOKEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let store = load_tokens(&dir);
            assert!(!store.refresh.contains_key(&sha256_hex(&rt1_new)));
            assert!(!store.access.contains_key(&sha256_hex(&at1_new)));
            assert!(!store.refresh.contains_key(&rt2));
            assert!(!store.access.contains_key(&at2));
            assert!(store.refresh.contains_key(&sha256_hex(&rt2)));
            assert!(store.access.contains_key(&sha256_hex(&at2)));
        }

        let (exp_status, expired_err) = rotate_refresh_token_at(
            &dir,
            &rt2,
            true,
            now_millis() + REFRESH_TOKEN_TTL_MS + 10_000,
        )
        .unwrap_err();
        assert_eq!(exp_status, StatusCode::BAD_REQUEST);
        assert_eq!(expired_err["error"], "invalid_grant");
        assert_eq!(expired_err["error_description"], "Refresh token expired");

        let _ = fs::remove_dir_all(&dir);
    }

    fn test_oauth_config(dir: &Path) -> AppConfig {
        AppConfig {
            env_path: dir.join(".env"),
            data_dir: dir.join("data"),
            protected_dir: dir.join("protected"),
            host_override: Some("127.0.0.1".to_string()),
            port: 3847,
            oauth_client_id: "cid-1".to_string(),
            oauth_client_secret: "csec-1".to_string(),
            mcp_endpoint_key: "key-1".to_string(),
            default_cwd: dir.to_path_buf(),
            app_data_dir: dir.to_path_buf(),
            allowed_redirect_uris: crate::config::DEFAULT_ALLOWED_REDIRECT_URIS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            public_base_url: None,
            allowed_hosts: vec!["mcp.example.com".to_string()],
            local_tailscale_ip: Some("100.64.0.10".to_string()),
            require_auth_ignored_env: false,
            agy_cli_bin: None,
            relay_target_client: None,
            relay_timeout_ms: 120_000,
            relay_offline_stale_secs: 30,
        }
    }

    async fn fetch_csrf_pair(
        cfg: &AppConfig,
        oauth: &OAuthState,
        redirect_uri: &str,
        challenge: &str,
    ) -> (HeaderMap, String) {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "cid-1")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let resp = handle_oauth_request(
            "GET",
            "/oauth/authorize",
            &query,
            &HeaderMap::new(),
            "",
            cfg,
            oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let csrf_val = cookie_pair.strip_prefix("mcp_csrf=").unwrap().to_string();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::COOKIE, HeaderValue::from_str(&cookie_pair).unwrap());
        (hdrs, csrf_val)
    }

    #[tokio::test]
    async fn oauth_h1_enforces_redirect_allowlist_pkce_s256_and_https_secret() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-h1-test-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let cfg = test_oauth_config(&dir);
        let oauth = OAuthState::new();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let https_cb = "https://agent.meta.ai/api/hatch/oauth/callback";

        // 1. Disallowed redirect_uri rejected on POST (with valid CSRF)
        let (csrf_hdr, csrf_tok) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
        let r_bad_redir = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_hdr,
            &format!("csrf_token={csrf_tok}&decision=approve&passcode=key-1&client_id=cid-1&redirect_uri=https%3A%2F%2Fevil.com%2Fcb&code_challenge={challenge}&code_challenge_method=S256"),
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_bad_redir.status(), StatusCode::BAD_REQUEST);

        // 2. Missing / plain PKCE rejected on POST /oauth/authorize
        let (csrf_hdr, csrf_tok) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
        let r_plain = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_hdr,
            &format!("csrf_token={csrf_tok}&decision=approve&passcode=key-1&client_id=cid-1&redirect_uri=https%3A%2F%2Fagent.meta.ai%2Fapi%2Fhatch%2Foauth%2Fcallback&code_challenge=abc&code_challenge_method=plain"),
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_plain.status(), StatusCode::BAD_REQUEST);

        // 3. HTTPS callback issues code, rejects empty client_secret at /oauth/token, accepts valid secret
        let (csrf_hdr, csrf_tok) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf_tok)
            .append_pair("decision", "approve")
            .append_pair("passcode", "key-1")
            .append_pair("client_id", "cid-1")
            .append_pair("redirect_uri", https_cb)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let r_ok = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_hdr,
            &form_body,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_ok.status(), StatusCode::FOUND);
        let loc = r_ok.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        let code = Url::parse(loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let tok_no_sec = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", https_cb)
            .append_pair("client_id", "cid-1")
            .append_pair("code_verifier", verifier)
            .finish();
        let r_unauth = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &tok_no_sec,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        let (csrf_hdr2, csrf_tok2) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
        let form_body2 = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf_tok2)
            .append_pair("decision", "approve")
            .append_pair("passcode", "key-1")
            .append_pair("client_id", "cid-1")
            .append_pair("redirect_uri", https_cb)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let r_ok2 = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_hdr2,
            &form_body2,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        let code2 = Url::parse(r_ok2.headers().get(header::LOCATION).unwrap().to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let tok_with_sec = format!("{tok_no_sec}&client_secret=csec-1").replace(&code, &code2);
        let r_tok_ok = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &tok_with_sec,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_tok_ok.status(), StatusCode::OK);

        // 4. Loopback public harness succeeds with PKCE S256 and empty client_secret
        let loop_uri = "http://127.0.0.1:4321/cb";
        let (csrf_hdr3, csrf_tok3) = fetch_csrf_pair(&cfg, &oauth, loop_uri, challenge).await;
        let loop_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf_tok3)
            .append_pair("decision", "approve")
            .append_pair("passcode", "key-1")
            .append_pair("client_id", "cid-1")
            .append_pair("redirect_uri", loop_uri)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let r_loop = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_hdr3,
            &loop_form,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_loop.status(), StatusCode::FOUND);
        let code_loop = Url::parse(r_loop.headers().get(header::LOCATION).unwrap().to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let loop_tok = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code_loop)
            .append_pair("redirect_uri", loop_uri)
            .append_pair("client_id", "cid-1")
            .append_pair("code_verifier", verifier)
            .finish();
        let r_loop_ok = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &loop_tok,
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        assert_eq!(r_loop_ok.status(), StatusCode::OK);

        // 5. POST /oauth/authorize rejects unknown and empty client_id on approve and deny
        for bad_cid in ["unknown-client", ""] {
            for dec in ["approve", "deny"] {
                let (csrf_h, csrf_t) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
                let bad_cid_form = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("csrf_token", &csrf_t)
                    .append_pair("decision", dec)
                    .append_pair("passcode", "key-1")
                    .append_pair("client_id", bad_cid)
                    .append_pair("redirect_uri", https_cb)
                    .append_pair("code_challenge", challenge)
                    .append_pair("code_challenge_method", "S256")
                    .finish();
                let r_bad_cid = handle_oauth_request(
                    "POST",
                    "/oauth/authorize",
                    "",
                    &csrf_h,
                    &bad_cid_form,
                    &cfg,
                    &oauth,
                    "127.0.0.1",
                )
                .await
                .unwrap();
                assert_eq!(r_bad_cid.status(), StatusCode::BAD_REQUEST, "POST {dec} cid={bad_cid}");
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_base_url_and_www_authenticate_reject_poisoned_forwarded_headers() {
        let dir = std::env::temp_dir();
        let mut cfg = AppConfig {
            env_path: dir.join(".env"),
            data_dir: dir.clone(),
            protected_dir: dir.join("protected"),
            host_override: None,
            port: 3847,
            oauth_client_id: "cid-1".to_string(),
            oauth_client_secret: "csec-1".to_string(),
            mcp_endpoint_key: "key-1".to_string(),
            default_cwd: dir.clone(),
            app_data_dir: dir,
            allowed_redirect_uris: vec![],
            public_base_url: None,
            allowed_hosts: vec!["mcp.example.com".to_string()],
            local_tailscale_ip: Some("100.64.0.10".to_string()),
            require_auth_ignored_env: false,
            agy_cli_bin: None,
            relay_target_client: None,
            relay_timeout_ms: 120_000,
            relay_offline_stale_secs: 30,
        };

        // Untrusted X-Forwarded-Host is ignored; allowlisted Host wins
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("mcp.example.com"));
        h.insert("x-forwarded-host", HeaderValue::from_static("evil.example"));
        h.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(get_base_url(&h, &cfg), "https://mcp.example.com");

        // Untrusted Host falls back to first allowlisted host when non-empty
        let mut h2 = HeaderMap::new();
        h2.insert("host", HeaderValue::from_static("evil.example:9999"));
        assert_eq!(get_base_url(&h2, &cfg), "https://mcp.example.com");

        // Loopback & Tailscale local requests keep http://{authority}
        let mut h3 = HeaderMap::new();
        h3.insert("host", HeaderValue::from_static("127.0.0.1:3847"));
        assert_eq!(get_base_url(&h3, &cfg), "http://127.0.0.1:3847");

        let mut h4 = HeaderMap::new();
        h4.insert("host", HeaderValue::from_static("100.64.0.10:3847"));
        assert_eq!(get_base_url(&h4, &cfg), "http://100.64.0.10:3847");

        // WWW-Authenticate emits valid RFC 9728 + RFC 6750 Bearer challenge without poisoned host
        let resp = send_unauthorized(&h, &cfg);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let www = resp.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap();
        assert_eq!(
            www,
            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\", realm=\"antigravity-gemini-mcp\", scope=\"mcp:tools\""
        );

        // When allowed_hosts is empty and no local host matches, falls back to http://127.0.0.1:<port>
        cfg.allowed_hosts.clear();
        assert_eq!(get_base_url(&h2, &cfg), "http://127.0.0.1:3847");
    }

    #[test]
    fn h1_tokens_hashed_at_rest_and_legacy_migrates_once() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-h1-mig-{}", random_hex::<4>()));
        let cfg = test_oauth_config(&dir);
        let _ = fs::create_dir_all(&cfg.data_dir);

        let now = now_millis();
        let legacy_json = json!({
            "access": {
                "plain-access-tok": {
                    "clientId": "cid-1",
                    "scope": "mcp:tools",
                    "expiresAt": now + 60_000
                }
            },
            "refresh": {
                "plain-refresh-tok": {
                    "clientId": "cid-1",
                    "scope": "mcp:tools",
                    "createdAt": now
                }
            }
        });
        fs::write(
            cfg.data_dir.join("oauth_tokens.json"),
            serde_json::to_string_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer plain-access-tok"),
        );
        let check = validate_bearer_token(&hdrs, &cfg);
        assert!(check.ok);
        assert_eq!(check.token_hash.as_deref(), Some(sha256_hex("plain-access-tok").as_str()));

        let disk = fs::read_to_string(cfg.data_dir.join("oauth_tokens.json")).unwrap();
        assert!(!disk.contains("plain-access-tok"));
        assert!(!disk.contains("plain-refresh-tok"));
        assert!(disk.contains(&sha256_hex("plain-access-tok")));
        assert!(disk.contains(&sha256_hex("plain-refresh-tok")));
        assert!(disk.contains("\"schemaVersion\": 2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h3_consent_headers_csrf_auth_code_cap_and_rate_limit() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-h3-test-{}", random_hex::<4>()));
        let cfg = test_oauth_config(&dir);
        let oauth = OAuthState::new();
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let https_cb = "https://agent.meta.ai/api/hatch/oauth/callback";

        let q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", "cid-1")
            .append_pair("redirect_uri", https_cb)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let get_resp = handle_oauth_request(
            "GET",
            "/oauth/authorize",
            &q,
            &HeaderMap::new(),
            "",
            &cfg,
            &oauth,
            "10.0.0.2",
        )
        .await
        .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert_eq!(get_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(get_resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(get_resp.headers().get(header::REFERRER_POLICY).unwrap(), "no-referrer");
        assert_eq!(get_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert!(get_resp.headers().get(header::CONTENT_SECURITY_POLICY).is_some());
        let set_cookie = get_resp.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));

        // POST without CSRF fails with 403 before approve/deny
        let no_csrf_post = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &HeaderMap::new(),
            &format!("decision=deny&client_id=cid-1&redirect_uri={https_cb}&code_challenge={challenge}&code_challenge_method=S256"),
            &cfg,
            &oauth,
            "10.0.0.3",
        )
        .await
        .unwrap();
        assert_eq!(no_csrf_post.status(), StatusCode::FORBIDDEN);

        // auth_codes cap at 64 returns 503
        {
            let mut codes = oauth.auth_codes.lock().unwrap();
            let exp = now_millis() + 60_000;
            for i in 0..MAX_AUTH_CODES {
                codes.insert(
                    format!("c-{i}"),
                    AuthCodeRecord {
                        client_id: "cid-1".into(),
                        redirect_uri: https_cb.into(),
                        code_challenge: challenge.into(),
                        code_challenge_method: "S256".into(),
                        scope: "mcp:tools".into(),
                        expires_at: exp,
                    },
                );
            }
        }
        let (csrf_h, csrf_t) = fetch_csrf_pair(&cfg, &oauth, https_cb, challenge).await;
        let full_post = handle_oauth_request(
            "POST",
            "/oauth/authorize",
            "",
            &csrf_h,
            &format!("csrf_token={csrf_t}&decision=approve&passcode=key-1&client_id=cid-1&redirect_uri={https_cb}&code_challenge={challenge}&code_challenge_method=S256"),
            &cfg,
            &oauth,
            "10.0.0.4",
        )
        .await
        .unwrap();
        assert_eq!(full_post.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Rate limit: 15 failed /oauth/token calls -> 16th returns 429 + Retry-After: 60
        for _ in 0..RATE_LIMIT_MAX_FAILURES {
            let r = handle_oauth_request(
                "POST",
                "/oauth/token",
                "",
                &HeaderMap::new(),
                "grant_type=client_credentials&client_id=cid-1&client_secret=wrong",
                &cfg,
                &oauth,
                "10.0.0.99",
            )
            .await
            .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let r_429 = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            "grant_type=client_credentials&client_id=cid-1&client_secret=wrong",
            &cfg,
            &oauth,
            "10.0.0.99",
        )
        .await
        .unwrap();
        assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r_429.headers().get(header::RETRY_AFTER).unwrap(), "60");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m3_and_l2_strict_refresh_scope_basic_auth_and_metadata() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-m3-test-{}", random_hex::<4>()));
        let cfg = test_oauth_config(&dir);
        let oauth = OAuthState::new();

        // metadata omits registration_endpoint
        let meta_resp = handle_oauth_request(
            "GET",
            "/.well-known/oauth-authorization-server",
            "",
            &HeaderMap::new(),
            "",
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        let meta_bytes = axum::body::to_bytes(meta_resp.into_body(), 64 * 1024).await.unwrap();
        let meta_str = String::from_utf8(meta_bytes.to_vec()).unwrap();
        assert!(!meta_str.contains("registration_endpoint"));

        // malformed Basic auth returns 401 invalid_client without falling back to body
        let mut bad_basic = HeaderMap::new();
        bad_basic.insert(header::AUTHORIZATION, HeaderValue::from_static("basic !!!notbase64!!!"));
        let r_bad_basic = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &bad_basic,
            "grant_type=client_credentials&client_id=cid-1&client_secret=csec-1",
            &cfg,
            &oauth,
            "10.0.0.10",
        )
        .await
        .unwrap();
        assert_eq!(r_bad_basic.status(), StatusCode::UNAUTHORIZED);

        // invalid scope on client_credentials rejected with 400
        let r_bad_scope = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            "grant_type=client_credentials&client_id=cid-1&client_secret=csec-1&scope=mcp:tools%20admin",
            &cfg,
            &oauth,
            "10.0.0.11",
        )
        .await
        .unwrap();
        assert_eq!(r_bad_scope.status(), StatusCode::BAD_REQUEST);

        // confidential refresh_token requires client credentials without consuming token
        let conf_pair = issue_token_pair(&cfg.data_dir, "cid-1", "mcp:tools", false);
        let conf_rt = conf_pair["refresh_token"].as_str().unwrap();
        let r_no_auth = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &format!("grant_type=refresh_token&refresh_token={conf_rt}"),
            &cfg,
            &oauth,
            "10.0.0.12",
        )
        .await
        .unwrap();
        assert_eq!(r_no_auth.status(), StatusCode::UNAUTHORIZED);
        let r_with_auth = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &format!("grant_type=refresh_token&refresh_token={conf_rt}&client_id=cid-1&client_secret=csec-1"),
            &cfg,
            &oauth,
            "10.0.0.12",
        )
        .await
        .unwrap();
        assert_eq!(r_with_auth.status(), StatusCode::OK);

        // Public loopback refresh_token works without secret
        let pub_pair = issue_token_pair(&cfg.data_dir, "cid-1", "mcp:tools", true);
        let pub_rt = pub_pair["refresh_token"].as_str().unwrap();
        let r_pub = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            &format!("grant_type=refresh_token&refresh_token={pub_rt}"),
            &cfg,
            &oauth,
            "10.0.0.13",
        )
        .await
        .unwrap();
        assert_eq!(r_pub.status(), StatusCode::OK);

        let _ = fs::remove_dir_all(&dir);
    }
}
