pub mod bridge;
pub mod config;
pub mod oauth;
pub mod platform;
pub mod tools;
pub mod worker;

pub use worker::run_worker;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use bridge::{normalize_client_id, register_bridge_client};
use config::{
    AppConfig, constant_time_eq, ensure_env_and_config, mask_secret, now_iso, now_millis,
    random_uuid_v4, sanitize_log, save_antigravity_connection,
};
use futures_util::stream;
use oauth::{
    OAuthState, ensure_tokens_migrated, handle_oauth_request, send_unauthorized,
    too_many_requests_response, validate_bearer_token,
};
use platform::{default_base_dir, discover_tailscale_ipv4, env_non_empty, home_dir, normalize_path};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, mpsc};
use tools::{ClientInfo, FallbackIdentity, ToolContext, call_tool, list_tools_json};

const SERVER_NAME: &str = "antigravity-gemini-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
];
const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const DEFAULT_SSE_KEEP_ALIVE_MS: u64 = 15_000;
const MAX_MCP_SESSIONS: usize = 256;
const SESSION_IDLE_TIMEOUT_MS: u64 = 60 * 60 * 1000;
const SESSION_PRUNE_INTERVAL_SECS: u64 = 300;
const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_OAUTH_BODY_BYTES: usize = 1024 * 1024;
const MAX_JSONRPC_BATCH_SIZE: usize = 50;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

struct SessionEntry {
    ctx: ToolContext,
    token_hash: Option<String>,
    get_stream_active: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

enum SessionLookup {
    NotFound,
    Forbidden,
    Found(Arc<SessionEntry>),
}

struct SessionRecord {
    entry: Arc<SessionEntry>,
    last_used_at: u64,
    last_used_seq: u64,
}

struct SessionStore {
    entries: HashMap<String, SessionRecord>,
    next_seq: u64,
    max_sessions: usize,
    idle_timeout_ms: u64,
}

impl SessionStore {
    fn new(max_sessions: usize, idle_timeout_ms: u64) -> Self {
        Self {
            entries: HashMap::new(),
            next_seq: 0,
            max_sessions: max_sessions.max(1),
            idle_timeout_ms,
        }
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn prune_expired(&mut self, now: u64) -> Vec<Arc<SessionEntry>> {
        let ttl = self.idle_timeout_ms;
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, rec)| now.saturating_sub(rec.last_used_at) > ttl)
            .map(|(k, _)| k.clone())
            .collect();
        let mut evicted = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(rec) = self.entries.remove(&k) {
                evicted.push(rec.entry);
            }
        }
        evicted
    }

    fn get_and_touch_authorized(
        &mut self,
        sid: &str,
        token_hash: Option<&str>,
        now: u64,
    ) -> (SessionLookup, Vec<Arc<SessionEntry>>) {
        let evicted = self.prune_expired(now);
        let Some(rec) = self.entries.get_mut(sid) else {
            return (SessionLookup::NotFound, evicted);
        };
        let owner_matches = match (rec.entry.token_hash.as_deref(), token_hash) {
            (Some(a), Some(b)) => constant_time_eq(a.as_bytes(), b.as_bytes()),
            (None, None) => true,
            _ => false,
        };
        if !owner_matches {
            return (SessionLookup::Forbidden, evicted);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        rec.last_used_at = now;
        rec.last_used_seq = self.next_seq;
        (SessionLookup::Found(rec.entry.clone()), evicted)
    }

    fn insert(&mut self, sid: String, entry: Arc<SessionEntry>, now: u64) -> Vec<Arc<SessionEntry>> {
        let mut evicted = self.prune_expired(now);
        if !self.entries.contains_key(&sid) {
            while self.entries.len() >= self.max_sessions {
                let lru_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, rec)| rec.last_used_seq)
                    .map(|(k, _)| k.clone());
                let Some(k) = lru_key else {
                    break;
                };
                if let Some(rec) = self.entries.remove(&k) {
                    evicted.push(rec.entry);
                }
            }
        }
        let seq = self.bump_seq();
        self.entries.insert(
            sid,
            SessionRecord {
                entry,
                last_used_at: now,
                last_used_seq: seq,
            },
        );
        evicted
    }

    fn remove(&mut self, sid: &str) -> Option<Arc<SessionEntry>> {
        self.entries.remove(sid).map(|rec| rec.entry)
    }
}

fn notify_evicted_sessions(evicted: Vec<Arc<SessionEntry>>) {
    for entry in evicted {
        entry.close_notify.notify_waiters();
    }
}

struct AppState {
    config: AppConfig,
    oauth: OAuthState,
    sessions: Mutex<SessionStore>,
}

fn json_error_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn jsonrpc_http_error(status: StatusCode, code: i64, message: &str) -> Response {
    json_error_response(
        status,
        json!({
            "jsonrpc": "2.0",
            "error": { "code": code, "message": message },
            "id": null
        }),
    )
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if raw == "application/json" {
        return true;
    }
    let (essence_part, rest) = raw.split_once(';').unwrap_or((raw, ""));
    let essence = essence_part.trim();
    if essence.is_empty() || rest.contains(',') {
        return false;
    }
    essence.eq_ignore_ascii_case("application/json")
}

fn validate_protocol_version(headers: &HeaderMap) -> Option<Response> {
    let ver = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())?;
    if !SUPPORTED_PROTOCOL_VERSIONS.contains(&ver) {
        let supported = SUPPORTED_PROTOCOL_VERSIONS.join(", ");
        return Some(jsonrpc_http_error(
            StatusCode::BAD_REQUEST,
            -32000,
            &format!("Bad Request: Unsupported protocol version: {ver} (supported versions: {supported})"),
        ));
    }
    None
}

fn is_valid_jsonrpc_message(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return false;
    }
    if obj.get("method").and_then(Value::as_str).is_some() {
        return true;
    }
    let has_valid_id = matches!(obj.get("id"), Some(Value::String(_)) | Some(Value::Number(_)));
    has_valid_id && (obj.contains_key("result") || obj.contains_key("error"))
}

fn is_jsonrpc_request(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("method").and_then(Value::as_str).is_some()
        && matches!(obj.get("id"), Some(Value::String(_)) | Some(Value::Number(_)))
}

fn is_initialize_msg(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("method").and_then(Value::as_str) == Some("initialize")
        && obj.get("params").and_then(Value::as_object).is_some()
}

fn get_request_fallback_identity(headers: &HeaderMap, client_id: Option<&str>) -> FallbackIdentity {
    if let Some(hid) = headers
        .get("x-client-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        return FallbackIdentity {
            id: normalize_client_id(hid),
            name: hid.to_string(),
            version: None,
        };
    }
    if let Some(ua) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        && !ua.starts_with("node")
        && !ua.starts_with("undici")
    {
        let short_ua = ua
            .split(|c: char| c == '/' || c.is_whitespace() || c == '(' || c == ';')
            .next()
            .unwrap_or("");
        if !short_ua.is_empty() {
            return FallbackIdentity {
                id: normalize_client_id(short_ua),
                name: ua.to_string(),
                version: None,
            };
        }
    }
    if let Some(cid) = client_id.filter(|s| !s.is_empty() && *s != "anonymous") {
        return FallbackIdentity {
            id: normalize_client_id(cid),
            name: cid.to_string(),
            version: None,
        };
    }
    FallbackIdentity {
        id: "http-client".to_string(),
        name: "HTTP Client".to_string(),
        version: None,
    }
}

fn negotiate_protocol_version(params: Option<&Value>) -> Result<&'static str, String> {
    let Some(ver_val) = params.and_then(|p| p.get("protocolVersion")) else {
        return Ok(LATEST_PROTOCOL_VERSION);
    };
    let Some(ver) = ver_val.as_str() else {
        return Err("Invalid params: protocolVersion must be a string".to_string());
    };
    if let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == ver) {
        Ok(matched)
    } else {
        Err(format!(
            "Invalid params: Unsupported protocol version: {ver} (supported versions: {})",
            SUPPORTED_PROTOCOL_VERSIONS.join(", ")
        ))
    }
}

async fn handle_jsonrpc_message(
    msg: Value,
    ctx: &ToolContext,
    server_name: &str,
) -> Option<Value> {
    let obj = msg.as_object()?;
    let method = obj.get("method").and_then(Value::as_str)?;
    let id = obj.get("id").cloned();
    let is_request = matches!(id, Some(Value::String(_)) | Some(Value::Number(_)));

    if !is_request {
        if method == "notifications/initialized" && ctx.transport == "http" {
            let info = ctx
                .client_info
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(info) = info
                && !info.name.is_empty()
            {
                let base_id = normalize_client_id(&info.name);
                let short_sid = ctx.session_id.as_deref().and_then(|s| {
                    let f: String = s
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .take(4)
                        .collect::<String>()
                        .to_ascii_lowercase();
                    if f.is_empty() { None } else { Some(f) }
                });
                let alias = ctx
                    .custom_alias
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let reg_id = match alias {
                    Some(a) => normalize_client_id(&a),
                    None => match short_sid {
                        Some(ss) => format!("{base_id}-{ss}"),
                        None => base_id,
                    },
                };
                register_bridge_client(
                    &ctx.config.data_dir,
                    &reg_id,
                    Some(&info.name),
                    info.version.as_deref(),
                    "http",
                );
            }
        }
        return None;
    }

    let req_id = id.unwrap();
    let params = obj.get("params");

    match method {
        "initialize" => {
            let proto = match negotiate_protocol_version(params) {
                Ok(p) => p,
                Err(msg) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": msg }
                    }));
                }
            };
            if let Some(ci) = params.and_then(|p| p.get("clientInfo")).and_then(Value::as_object) {
                let name = ci
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let version = ci
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if !name.is_empty() {
                    let mut guard = ctx.client_info.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(ClientInfo { name, version });
                }
            }
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": { "name": server_name, "version": SERVER_VERSION }
                }
            }))
        }

        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),

        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": list_tools_json(ctx.include_stdio_tools)
        })),

        "tools/call" => {
            let Some(p) = params.and_then(Value::as_object) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Invalid tools/call request" }
                }));
            };
            let Some(tool_name) = p.get("name").and_then(Value::as_str) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Invalid tools/call request" }
                }));
            };
            let args = p.get("arguments").cloned();
            let result = call_tool(ctx, tool_name, args).await;
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result
            }))
        }

        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": "Method not found" }
        })),
    }
}

fn sse_response(rx: mpsc::Receiver<Bytes>, session_id: Option<&str>) -> Response {
    let byte_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|chunk| (Ok::<Bytes, Infallible>(chunk), rx))
    });
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache, no-transform")
        .header(header::CONNECTION, "keep-alive")
        .header("X-Accel-Buffering", "no");
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    builder
        .body(Body::from_stream(byte_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_mcp_post(
    state: Arc<AppState>,
    headers: HeaderMap,
    raw_body: String,
    auth_client_id: Option<String>,
    auth_token_hash: Option<String>,
) -> Response {
    let parsed_body: Option<Value> = if raw_body.is_empty() {
        None
    } else {
        match serde_json::from_str::<Value>(&raw_body) {
            Ok(v) => Some(v),
            Err(_) => {
                return jsonrpc_http_error(StatusCode::BAD_REQUEST, -32700, "Parse error");
            }
        }
    };

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !accept.contains("application/json") || !accept.contains("text/event-stream") {
        return jsonrpc_http_error(
            StatusCode::NOT_ACCEPTABLE,
            -32000,
            "Not Acceptable: Client must accept both application/json and text/event-stream",
        );
    }
    if !is_json_content_type(&headers) {
        return jsonrpc_http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            -32000,
            "Unsupported Media Type: Content-Type must be application/json",
        );
    }

    let Some(raw_msg) = parsed_body else {
        return jsonrpc_http_error(
            StatusCode::BAD_REQUEST,
            -32700,
            "Parse error: Invalid JSON-RPC message",
        );
    };

    let messages: Vec<Value> = match raw_msg {
        Value::Array(arr) => {
            if arr.len() > MAX_JSONRPC_BATCH_SIZE {
                return jsonrpc_http_error(
                    StatusCode::BAD_REQUEST,
                    -32600,
                    "Invalid Request: Batch must not exceed 50 messages",
                );
            }
            arr
        }
        other => vec![other],
    };

    if messages.is_empty() || !messages.iter().all(is_valid_jsonrpc_message) {
        return jsonrpc_http_error(
            StatusCode::BAD_REQUEST,
            -32700,
            "Parse error: Invalid JSON-RPC message",
        );
    }

    let is_init = messages.iter().any(is_initialize_msg);
    let session_hdr = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (ctx, resp_session_id): (ToolContext, Option<String>) = if let Some(ref sid) = session_hdr {
        let (lookup, evicted) = state
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_and_touch_authorized(sid, auth_token_hash.as_deref(), now_millis());
        notify_evicted_sessions(evicted);
        let entry = match lookup {
            SessionLookup::Found(e) => e,
            SessionLookup::NotFound => {
                return jsonrpc_http_error(StatusCode::NOT_FOUND, -32000, "Session not found");
            }
            SessionLookup::Forbidden => {
                return jsonrpc_http_error(
                    StatusCode::FORBIDDEN,
                    -32000,
                    "Forbidden: Session belongs to a different token",
                );
            }
        };
        if is_init {
            return jsonrpc_http_error(
                StatusCode::BAD_REQUEST,
                -32600,
                "Invalid Request: Server already initialized",
            );
        }
        if let Some(err_resp) = validate_protocol_version(&headers) {
            return err_resp;
        }
        (entry.ctx.clone(), entry.ctx.session_id.clone())
    } else if is_init {
        if messages.len() > 1 {
            return jsonrpc_http_error(
                StatusCode::BAD_REQUEST,
                -32600,
                "Invalid Request: Only one initialization request is allowed",
            );
        }
        let init_valid = negotiate_protocol_version(messages[0].get("params")).is_ok();
        if !init_valid {
            let ctx = ToolContext {
                config: state.config.clone(),
                transport: "http",
                session_id: None,
                client_info: Arc::new(Mutex::new(None)),
                custom_alias: Arc::new(Mutex::new(None)),
                fallback: get_request_fallback_identity(&headers, auth_client_id.as_deref()),
                include_stdio_tools: false,
            };
            (ctx, None)
        } else {
            let sid = random_uuid_v4();
            let ctx = ToolContext {
                config: state.config.clone(),
                transport: "http",
                session_id: Some(sid.clone()),
                client_info: Arc::new(Mutex::new(None)),
                custom_alias: Arc::new(Mutex::new(None)),
                fallback: get_request_fallback_identity(&headers, auth_client_id.as_deref()),
                include_stdio_tools: false,
            };
            let entry = Arc::new(SessionEntry {
                ctx: ctx.clone(),
                token_hash: auth_token_hash,
                get_stream_active: Arc::new(AtomicBool::new(false)),
                close_notify: Arc::new(Notify::new()),
            });
            let evicted = state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(sid.clone(), entry, now_millis());
            notify_evicted_sessions(evicted);
            (ctx, Some(sid))
        }
    } else {
        if let Some(err_resp) = validate_protocol_version(&headers) {
            return err_resp;
        }
        let ctx = ToolContext {
            config: state.config.clone(),
            transport: "http",
            session_id: None,
            client_info: Arc::new(Mutex::new(None)),
            custom_alias: Arc::new(Mutex::new(None)),
            fallback: get_request_fallback_identity(&headers, auth_client_id.as_deref()),
            include_stdio_tools: false,
        };
        (ctx, None)
    };

    let has_requests = messages.iter().any(is_jsonrpc_request);
    if !has_requests {
        for m in messages {
            let _ = handle_jsonrpc_message(m, &ctx, SERVER_NAME).await;
        }
        return StatusCode::ACCEPTED.into_response();
    }

    let (tx, rx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        for m in messages {
            if let Some(resp) = handle_jsonrpc_message(m, &ctx, SERVER_NAME).await {
                let line = format!("event: message\ndata: {resp}\n\n");
                if tx.send(Bytes::from(line)).await.is_err() {
                    break;
                }
            }
        }
    });

    sse_response(rx, resp_session_id.as_deref())
}

struct StreamActiveGuard(Arc<AtomicBool>);
impl Drop for StreamActiveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn handle_mcp_get_or_delete(
    state: Arc<AppState>,
    method: &Method,
    headers: &HeaderMap,
    auth_token_hash: Option<&str>,
) -> Response {
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    let Some(sid) = session_id else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Invalid or missing mcp-session-id" }),
        );
    };

    let (lookup, evicted) = state
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_and_touch_authorized(sid, auth_token_hash, now_millis());
    notify_evicted_sessions(evicted);
    let entry = match lookup {
        SessionLookup::Found(e) => e,
        SessionLookup::NotFound => {
            return jsonrpc_http_error(StatusCode::NOT_FOUND, -32000, "Session not found");
        }
        SessionLookup::Forbidden => {
            return jsonrpc_http_error(
                StatusCode::FORBIDDEN,
                -32000,
                "Forbidden: Session belongs to a different token",
            );
        }
    };

    if method == Method::GET {
        let accept = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !accept.contains("text/event-stream") {
            return jsonrpc_http_error(
                StatusCode::NOT_ACCEPTABLE,
                -32000,
                "Not Acceptable: Client must accept text/event-stream",
            );
        }
        if let Some(err_resp) = validate_protocol_version(headers) {
            return err_resp;
        }
        if entry
            .get_stream_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return jsonrpc_http_error(
                StatusCode::CONFLICT,
                -32000,
                "Conflict: Only one SSE stream is allowed per session",
            );
        }

        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let active_flag = entry.get_stream_active.clone();
        let notify = entry.close_notify.clone();
        tokio::spawn(async move {
            let _guard = StreamActiveGuard(active_flag);
            loop {
                tokio::select! {
                    _ = notify.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(DEFAULT_SSE_KEEP_ALIVE_MS)) => {
                        if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        return sse_response(rx, Some(sid));
    }

    if let Some(err_resp) = validate_protocol_version(headers) {
        return err_resp;
    }
    state
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(sid);
    entry.close_notify.notify_waiters();
    StatusCode::OK.into_response()
}

async fn request_log_middleware(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = sanitize_log(req.uri().path());
    let resp = next.run(req).await;
    println!("[{}] {} {} -> {}", now_iso(), method, path, resp.status().as_u16());
    resp
}

fn is_oauth_path(pathname: &str) -> bool {
    pathname.starts_with("/.well-known/oauth-protected-resource")
        || pathname.starts_with("/.well-known/oauth-authorization-server")
        || pathname.starts_with("/.well-known/openid-configuration")
        || pathname == "/oauth/register"
        || pathname == "/oauth/authorize"
        || pathname == "/oauth/token"
}

fn extract_client_key(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if let Some(addr) = peer
        && !addr.ip().is_loopback()
    {
        return addr.ip().to_string();
    }
    if let Some(cf) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return cf.to_string();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_string();
    }
    peer.map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn read_body_string_with_timeout(
    body: Body,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, Response> {
    match tokio::time::timeout(timeout, axum::body::to_bytes(body, max_bytes)).await {
        Ok(Ok(b)) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Ok(Err(_)) => Err(json_error_response(
            StatusCode::BAD_REQUEST,
            json!({ "error": "Failed to read request body" }),
        )),
        Err(_) => Err(json_error_response(
            StatusCode::REQUEST_TIMEOUT,
            json!({ "error": "Request body read timed out" }),
        )),
    }
}

async fn read_body_string(body: Body, max_bytes: usize) -> Result<String, Response> {
    read_body_string_with_timeout(body, max_bytes, BODY_READ_TIMEOUT).await
}

async fn dispatch_http(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str();
    let pathname = parts.uri.path();
    let raw_query = parts.uri.query().unwrap_or("");
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let client_key = extract_client_key(&parts.headers, peer);

    if method == "GET" && pathname == "/health" {
        return json_error_response(
            StatusCode::OK,
            json!({ "status": "ok", "authRequired": true }),
        );
    }

    if pathname == "/mcp" {
        let auth = validate_bearer_token(&parts.headers, &state.config);
        if !auth.ok {
            if state.oauth.is_rate_limited(&client_key) {
                return too_many_requests_response();
            }
            state.oauth.record_auth_failure(&client_key);
            return send_unauthorized(&parts.headers, &state.config);
        }
        if parts.method == Method::GET || parts.method == Method::DELETE {
            return handle_mcp_get_or_delete(
                state,
                &parts.method,
                &parts.headers,
                auth.token_hash.as_deref(),
            )
            .await;
        }
        if parts.method == Method::POST {
            let raw_body = match read_body_string(body, MAX_MCP_BODY_BYTES).await {
                Ok(s) => s,
                Err(resp) => return resp,
            };
            return handle_mcp_post(state, parts.headers, raw_body, auth.client_id, auth.token_hash)
                .await;
        }
        return json_error_response(StatusCode::NOT_FOUND, json!({ "error": "Not found" }));
    }

    if is_oauth_path(pathname) {
        let raw_body = if parts.method == Method::POST
            && (pathname == "/oauth/authorize" || pathname == "/oauth/token")
        {
            match read_body_string(body, MAX_OAUTH_BODY_BYTES).await {
                Ok(s) => s,
                Err(resp) => return resp,
            }
        } else {
            String::new()
        };
        if let Some(resp) = handle_oauth_request(
            method,
            pathname,
            raw_query,
            &parts.headers,
            &raw_body,
            &state.config,
            &state.oauth,
            &client_key,
        )
        .await
        {
            return resp;
        }
    }

    json_error_response(StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
}

pub async fn run_stdio() -> Result<(), String> {
    let ls_addr = std::env::var("ANTIGRAVITY_LS_ADDRESS").ok();
    let csrf = std::env::var("ANTIGRAVITY_CSRF_TOKEN").ok();
    let proj = std::env::var("ANTIGRAVITY_PROJECT_ID").ok();
    let config = ensure_env_and_config();
    if config.require_auth_ignored_env {
        eprintln!(
            "[{}] SECURITY WARNING: REQUIRE_AUTH=false is no longer supported and was ignored; authentication remains enforced.",
            now_iso()
        );
    }
    if ls_addr.as_deref().is_some_and(|s| !s.is_empty())
        && csrf.as_deref().is_some_and(|s| !s.is_empty())
    {
        save_antigravity_connection(
            &config.data_dir,
            ls_addr.as_deref(),
            csrf.as_deref(),
            proj.as_deref(),
        );
    }

    register_bridge_client(
        &config.data_dir,
        "antigravity",
        Some("Antigravity"),
        None,
        "stdio",
    );

    let ctx = ToolContext {
        config,
        transport: "stdio",
        session_id: None,
        client_info: Arc::new(Mutex::new(None)),
        custom_alias: Arc::new(Mutex::new(None)),
        fallback: FallbackIdentity {
            id: "antigravity".to_string(),
            name: "Antigravity".to_string(),
            version: None,
        },
        include_stdio_tools: true,
    };

    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);
    let writer_task = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = out_rx.recv().await {
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.write_all(b"\n").await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !is_valid_jsonrpc_message(&msg) {
            continue;
        }
        let is_tool_call = msg.get("method").and_then(Value::as_str) == Some("tools/call");
        if is_tool_call {
            let ctx_clone = ctx.clone();
            let tx_clone = out_tx.clone();
            tokio::spawn(async move {
                if let Some(resp) = handle_jsonrpc_message(msg, &ctx_clone, SERVER_NAME).await {
                    let _ = tx_clone.send(resp.to_string()).await;
                }
            });
        } else if let Some(resp) = handle_jsonrpc_message(msg, &ctx, SERVER_NAME).await {
            let _ = out_tx.send(resp.to_string()).await;
        }
    }

    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}

pub async fn run_server() -> Result<(), String> {
    let config = ensure_env_and_config();
    run_server_with_config(config).await
}

pub async fn run_server_with_config(mut config: AppConfig) -> Result<(), String> {
    ensure_tokens_migrated(&config.data_dir);
    if config.require_auth_ignored_env {
        println!(
            "[{}] SECURITY WARNING: REQUIRE_AUTH=false is no longer supported and was ignored; authentication remains enforced.",
            now_iso()
        );
    }
    let listen_port = config.port;
    let client_id = config.oauth_client_id.clone();
    let client_secret = mask_secret(&config.oauth_client_secret);
    let env_file_str = config.env_path.display().to_string();
    let default_cwd = config.default_cwd.display().to_string();
    let data_dir_str = config.data_dir.display().to_string();

    let mut bind_addrs = Vec::new();
    if let Some(ref host) = config.host_override {
        bind_addrs.push(format!("{host}:{listen_port}"));
    } else {
        bind_addrs.push(format!("127.0.0.1:{listen_port}"));
        if let Some(ts_ip) = discover_tailscale_ipv4() {
            if !ts_ip.is_loopback() {
                config.local_tailscale_ip = Some(ts_ip.to_string());
                bind_addrs.push(format!("{ts_ip}:{listen_port}"));
            }
        } else {
            println!(
                "[{}] INFO: Tailscale IPv4 not detected; binding loopback (127.0.0.1:{listen_port}) only",
                now_iso()
            );
        }
    }

    let state = Arc::new(AppState {
        config,
        oauth: OAuthState::new(),
        sessions: Mutex::new(SessionStore::new(MAX_MCP_SESSIONS, SESSION_IDLE_TIMEOUT_MS)),
    });

    let reaper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(SESSION_PRUNE_INTERVAL_SECS));
        loop {
            interval.tick().await;
            let evicted = reaper_state
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .prune_expired(now_millis());
            notify_evicted_sessions(evicted);
        }
    });

    let app = Router::new()
        .fallback(dispatch_http)
        .layer(middleware::from_fn(request_log_middleware))
        .with_state(state);

    let mut listeners = Vec::new();
    let mut active_addrs = Vec::new();
    for (idx, addr) in bind_addrs.iter().enumerate() {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                listeners.push(listener);
                active_addrs.push(addr.clone());
            }
            Err(e) if idx == 0 => return Err(format!("Failed to bind {addr}: {e}")),
            Err(e) => {
                println!(
                    "[{}] WARNING: Failed to bind secondary listener {addr}: {e}; continuing on loopback only",
                    now_iso()
                );
            }
        }
    }

    for addr in &active_addrs {
        println!("Antigravity Gemini MCP Server listening on http://{addr}/mcp");
    }
    println!("OAuth Client ID     : {client_id}");
    println!("OAuth Client Secret : {client_secret}");
    println!("Env File            : {env_file_str}");
    println!("Data Directory      : {data_dir_str}");
    println!("Default CWD         : {default_cwd}");

    let mut handles = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let app_clone = app.clone();
        handles.push(tokio::spawn(async move {
            axum::serve(
                listener,
                app_clone.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        }));
    }
    for handle in handles {
        handle
            .await
            .map_err(|e| format!("HTTP listener task panicked: {e}"))?
            .map_err(|e| format!("HTTP server failed: {e}"))?;
    }
    Ok(())
}

pub fn sync_env() -> Result<PathBuf, String> {
    let ls_address = env_non_empty("ANTIGRAVITY_LS_ADDRESS");
    let csrf_token = env_non_empty("ANTIGRAVITY_CSRF_TOKEN");
    let project_id = env_non_empty("ANTIGRAVITY_PROJECT_ID");
    if ls_address.is_none() || csrf_token.is_none() {
        return Err(
            "Missing ANTIGRAVITY_LS_ADDRESS or ANTIGRAVITY_CSRF_TOKEN in environment.".to_string(),
        );
    }
    let config = ensure_env_and_config();
    if save_antigravity_connection(
        &config.data_dir,
        ls_address.as_deref(),
        csrf_token.as_deref(),
        project_id.as_deref(),
    ) {
        Ok(config.data_dir.join("antigravity_state.json"))
    } else {
        Err("Failed to persist antigravity_state.json.".to_string())
    }
}

pub fn format_plugin_config() -> String {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| SERVER_NAME.to_string());
    let base = default_base_dir();
    let data_dir = env_non_empty("DATA_DIR")
        .map(|s| normalize_path(&s))
        .unwrap_or_else(|| base.join("data"));
    let app_data_dir = env_non_empty("ANTIGRAVITY_APP_DATA_DIR")
        .map(|s| normalize_path(&s))
        .unwrap_or_else(|| {
            home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".gemini")
                .join("antigravity")
        });

    let payload = json!({
        "mcpServers": {
            "antigravity-gemini-mcp": {
                "command": exe,
                "args": ["--stdio"],
                "env": {
                    "DATA_DIR": data_dir.to_string_lossy(),
                    "ANTIGRAVITY_APP_DATA_DIR": app_data_dir.to_string_lossy()
                }
            }
        }
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::random_hex;

    fn test_app_config(dir: PathBuf) -> AppConfig {
        AppConfig {
            env_path: dir.join(".env"),
            data_dir: dir.join("data"),
            protected_dir: dir.join("protected"),
            host_override: Some("127.0.0.1".to_string()),
            port: 3847,
            oauth_client_id: "cid-1".to_string(),
            oauth_client_secret: "csec-1".to_string(),
            mcp_endpoint_key: "key-1".to_string(),
            default_cwd: dir.clone(),
            app_data_dir: dir,
            allowed_redirect_uris: vec![],
            public_base_url: None,
            allowed_hosts: vec!["mcp.example.com".to_string()],
            local_tailscale_ip: None,
            require_auth_ignored_env: false,
            agy_cli_bin: None,
            relay_target_client: None,
            relay_timeout_ms: 120_000,
            relay_offline_stale_secs: 30,
        }
    }

    fn test_session_entry(cfg: &AppConfig, sid: &str, token_hash: Option<&str>) -> Arc<SessionEntry> {
        Arc::new(SessionEntry {
            ctx: ToolContext {
                config: cfg.clone(),
                transport: "http",
                session_id: Some(sid.to_string()),
                client_info: Arc::new(Mutex::new(None)),
                custom_alias: Arc::new(Mutex::new(None)),
                fallback: FallbackIdentity {
                    id: "test".to_string(),
                    name: "Test".to_string(),
                    version: None,
                },
                include_stdio_tools: false,
            },
            token_hash: token_hash.map(str::to_string),
            get_stream_active: Arc::new(AtomicBool::new(false)),
            close_notify: Arc::new(Notify::new()),
        })
    }

    #[test]
    fn format_plugin_config_produces_valid_json() {
        let raw = format_plugin_config();
        let parsed: Value = serde_json::from_str(&raw).expect("valid plugin config JSON");
        let srv = &parsed["mcpServers"]["antigravity-gemini-mcp"];
        assert_eq!(srv["args"], json!(["--stdio"]));
        assert!(srv["command"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(srv["env"]["DATA_DIR"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn session_store_enforces_lru_eviction_and_idle_expiry() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-sess-test-{}", random_hex::<4>()));
        let cfg = test_app_config(dir);
        let mut store = SessionStore::new(2, 1_000);

        let e1 = test_session_entry(&cfg, "s1", Some("h1"));
        let e2 = test_session_entry(&cfg, "s2", Some("h1"));
        let e3 = test_session_entry(&cfg, "s3", Some("h1"));

        assert!(store.insert("s1".into(), e1, 100).is_empty());
        assert!(store.insert("s2".into(), e2, 100).is_empty());

        let (found, evicted) = store.get_and_touch_authorized("s1", Some("h1"), 200);
        assert!(matches!(found, SessionLookup::Found(_)));
        assert!(evicted.is_empty());

        let (forb, _) = store.get_and_touch_authorized("s1", Some("h2"), 200);
        assert!(matches!(forb, SessionLookup::Forbidden));

        let evicted = store.insert("s3".into(), e3, 200);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].ctx.session_id.as_deref(), Some("s2"));
        assert!(store.entries.contains_key("s1"));
        assert!(store.entries.contains_key("s3"));

        let (found_expired, expired_list) = store.get_and_touch_authorized("s1", Some("h1"), 1_300);
        assert!(matches!(found_expired, SessionLookup::NotFound));
        assert_eq!(expired_list.len(), 2);
        assert!(store.entries.is_empty());
    }

    #[tokio::test]
    async fn dispatch_http_rejects_unauth_before_body_and_omits_cors() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-http-test-{}", random_hex::<4>()));
        let _ = std::fs::create_dir_all(&dir);
        let state = Arc::new(AppState {
            config: test_app_config(dir.clone()),
            oauth: OAuthState::new(),
            sessions: Mutex::new(SessionStore::new(MAX_MCP_SESSIONS, SESSION_IDLE_TIMEOUT_MS)),
        });

        let huge_stream = stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from(vec![
            b'x';
            MAX_MCP_BODY_BYTES + 1024
        ]))]);
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .body(Body::from_stream(huge_stream))
            .unwrap();
        let resp = dispatch_http(State(state.clone()), req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());

        let app = Router::new()
            .fallback(dispatch_http)
            .layer(middleware::from_fn(request_log_middleware))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let opt_req = hyper::Request::builder()
            .method("OPTIONS")
            .uri("/mcp")
            .header("Host", addr.to_string())
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let opt_resp = sender.send_request(opt_req).await.unwrap();
        assert_eq!(opt_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(opt_resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        let opt_health_req = hyper::Request::builder()
            .method("OPTIONS")
            .uri("/health")
            .header("Host", addr.to_string())
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let opt_health_resp = sender.send_request(opt_health_req).await.unwrap();
        assert_eq!(opt_health_resp.status(), StatusCode::NOT_FOUND);
        assert!(opt_health_resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        srv.abort();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn initialize_rejects_unsupported_protocol_version_with_32602() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-proto-test-{}", random_hex::<4>()));
        let _ = std::fs::create_dir_all(&dir);
        let state = Arc::new(AppState {
            config: test_app_config(dir.clone()),
            oauth: OAuthState::new(),
            sessions: Mutex::new(SessionStore::new(MAX_MCP_SESSIONS, SESSION_IDLE_TIMEOUT_MS)),
        });

        let ctx = ToolContext {
            config: state.config.clone(),
            transport: "http",
            session_id: None,
            client_info: Arc::new(Mutex::new(None)),
            custom_alias: Arc::new(Mutex::new(None)),
            fallback: FallbackIdentity {
                id: "t".to_string(),
                name: "t".to_string(),
                version: None,
            },
            include_stdio_tools: false,
        };
        let resp = handle_jsonrpc_message(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "1999-01-01" }
            }),
            &ctx,
            "srv",
        )
        .await
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            "application/json, text/event-stream".parse().unwrap(),
        );
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let http_resp = handle_mcp_post(
            state.clone(),
            headers,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "1999-01-01" }
            })
            .to_string(),
            None,
            None,
        )
        .await;
        assert!(http_resp.headers().get("mcp-session-id").is_none());
        assert!(state.sessions.lock().unwrap().entries.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn l1_session_binding_404_403_batch_50_body_timeout_and_mcp_rate_limit() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-l1-test-{}", random_hex::<4>()));
        let cfg = test_app_config(dir.clone());
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let oauth = OAuthState::new();

        let t1 = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            "grant_type=client_credentials&client_id=cid-1&client_secret=csec-1",
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        let t1_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(t1.into_body(), 16384).await.unwrap(),
        )
        .unwrap();
        let tok1 = t1_json["access_token"].as_str().unwrap().to_string();

        let t2 = handle_oauth_request(
            "POST",
            "/oauth/token",
            "",
            &HeaderMap::new(),
            "grant_type=client_credentials&client_id=cid-1&client_secret=csec-1",
            &cfg,
            &oauth,
            "127.0.0.1",
        )
        .await
        .unwrap();
        let t2_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(t2.into_body(), 16384).await.unwrap(),
        )
        .unwrap();
        let tok2 = t2_json["access_token"].as_str().unwrap().to_string();

        let state = Arc::new(AppState {
            config: cfg,
            oauth,
            sessions: Mutex::new(SessionStore::new(MAX_MCP_SESSIONS, SESSION_IDLE_TIMEOUT_MS)),
        });

        let init_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": LATEST_PROTOCOL_VERSION }
                })
                .to_string(),
            ))
            .unwrap();
        let init_resp = dispatch_http(State(state.clone()), init_req).await;
        assert_eq!(init_resp.status(), StatusCode::OK);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        for method in ["POST", "GET", "DELETE"] {
            let mut b = Request::builder()
                .method(method)
                .uri("/mcp")
                .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
                .header("mcp-session-id", "nonexistent-session");
            if method == "POST" {
                b = b
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header(header::CONTENT_TYPE, "application/json");
            }
            let r = dispatch_http(
                State(state.clone()),
                b.body(Body::from(
                    json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }).to_string(),
                ))
                .unwrap(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "method {method}");
        }

        let hijacked_post = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {tok2}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .header("mcp-session-id", &sid)
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }).to_string(),
            ))
            .unwrap();
        assert_eq!(
            dispatch_http(State(state.clone()), hijacked_post).await.status(),
            StatusCode::FORBIDDEN
        );
        let hijacked_del = Request::builder()
            .method("DELETE")
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {tok2}"))
            .header("mcp-session-id", &sid)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            dispatch_http(State(state.clone()), hijacked_del).await.status(),
            StatusCode::FORBIDDEN
        );

        let batch: Vec<Value> = (0..51)
            .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "ping" }))
            .collect();
        let batch_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(Value::Array(batch).to_string()))
            .unwrap();
        assert_eq!(
            dispatch_http(State(state.clone()), batch_req).await.status(),
            StatusCode::BAD_REQUEST
        );

        for _ in 0..15 {
            let bad = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("cf-connecting-ip", "203.0.113.5")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                dispatch_http(State(state.clone()), bad).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let limited = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("cf-connecting-ip", "203.0.113.5")
            .body(Body::empty())
            .unwrap();
        let lim_resp = dispatch_http(State(state.clone()), limited).await;
        assert_eq!(lim_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(lim_resp.headers().get(header::RETRY_AFTER).unwrap(), "60");

        let valid_after_limit = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("cf-connecting-ip", "203.0.113.5")
            .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header(header::CONTENT_TYPE, "application/json")
            .header("mcp-session-id", &sid)
            .body(Body::from(
                json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }).to_string(),
            ))
            .unwrap();
        assert_eq!(
            dispatch_http(State(state.clone()), valid_after_limit).await.status(),
            StatusCode::OK
        );

        let stalled_stream = stream::pending::<Result<Bytes, std::io::Error>>();
        let err_resp = read_body_string_with_timeout(
            Body::from_stream(stalled_stream),
            1024,
            Duration::from_millis(30),
        )
        .await
        .unwrap_err();
        assert_eq!(err_resp.status(), StatusCode::REQUEST_TIMEOUT);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
