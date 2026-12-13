use crate::bridge::normalize_client_id;
use crate::config::{AppConfig, ensure_env_and_config, now_iso, now_millis};
use crate::platform::env_non_empty;
use crate::tools::{ClientInfo, FallbackIdentity, ToolContext, call_tool};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use url::Url;

const MAX_WORKER_REPLY_BYTES: usize = 60_000;

#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub bridge_url: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    pub worker_id: String,
    pub poll_interval: Duration,
}

pub fn default_worker_id_for_os(os: &str) -> String {
    format!("{}-worker", normalize_client_id(os))
}

fn parse_simple_env_file(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(raw) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let mut val = v.trim();
            if ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
                && val.len() >= 2
            {
                val = &val[1..val.len() - 1];
            }
            if !key.is_empty() && !val.is_empty() {
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

pub fn load_worker_config(app_cfg: &AppConfig) -> Result<WorkerConfig, String> {
    let local_env = parse_simple_env_file(&app_cfg.env_path);
    let hub_env = parse_simple_env_file(&app_cfg.protected_dir.join("vps.env"));

    let bridge_url = env_non_empty("BRIDGE_URL")
        .or_else(|| local_env.get("BRIDGE_URL").cloned())
        .or_else(|| app_cfg.public_base_url.clone())
        .ok_or_else(|| {
            "BRIDGE_URL is required for --worker mode (e.g. BRIDGE_URL=https://mcp.example.com or http://100.x.x.x:3847).".to_string()
        })?
        .trim_end_matches('/')
        .to_string();

    let oauth_client_id = env_non_empty("BRIDGE_OAUTH_CLIENT_ID")
        .or_else(|| hub_env.get("OAUTH_CLIENT_ID").cloned())
        .or_else(|| local_env.get("BRIDGE_OAUTH_CLIENT_ID").cloned())
        .unwrap_or_else(|| app_cfg.oauth_client_id.clone());

    let oauth_client_secret = env_non_empty("BRIDGE_OAUTH_CLIENT_SECRET")
        .or_else(|| hub_env.get("OAUTH_CLIENT_SECRET").cloned())
        .or_else(|| local_env.get("BRIDGE_OAUTH_CLIENT_SECRET").cloned())
        .unwrap_or_else(|| app_cfg.oauth_client_secret.clone());

    let worker_id = env_non_empty("WORKER_ID")
        .or_else(|| local_env.get("WORKER_ID").cloned())
        .map(|s| normalize_client_id(&s))
        .unwrap_or_else(|| default_worker_id_for_os(std::env::consts::OS));

    let poll_ms = env_non_empty("WORKER_POLL_MS")
        .or_else(|| local_env.get("WORKER_POLL_MS").cloned())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2_500)
        .clamp(500, 60_000);

    Ok(WorkerConfig {
        bridge_url,
        oauth_client_id,
        oauth_client_secret,
        worker_id,
        poll_interval: Duration::from_millis(poll_ms),
    })
}

pub fn parse_sse_or_json(text: &str) -> Option<Value> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("data:") {
            let payload = rest.trim();
            if !payload.is_empty()
                && let Ok(v) = serde_json::from_str::<Value>(payload)
            {
                return Some(v);
            }
        }
    }
    serde_json::from_str::<Value>(text.trim()).ok()
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n...(truncated)", &s[..end])
}

async fn post_http_plain(
    parsed: &Url,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Option<String>, String), String> {
    let host = parsed
        .host_str()
        .ok_or_else(|| "Missing host in URL".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addr = format!("{host}:{port}");
    let path_q = match parsed.query() {
        Some(q) => format!("{}?{}", parsed.path(), q),
        None => parsed.path().to_string(),
    };

    let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("Timed out connecting to {addr}"))?
        .map_err(|e| format!("Connect to {addr} failed: {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP handshake to {addr} failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = hyper::Request::builder()
        .method("POST")
        .uri(&path_q)
        .header("Host", format!("{host}:{port}"));
    for (k, v) in headers {
        req_builder = req_builder.header(*k, v.as_str());
    }
    let req = req_builder
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .map_err(|e| format!("Build request failed: {e}"))?;

    let res = tokio::time::timeout(Duration::from_secs(30), sender.send_request(req))
        .await
        .map_err(|_| format!("HTTP request to {path_q} timed out"))?
        .map_err(|e| format!("HTTP request to {path_q} failed: {e}"))?;

    let status = res.status().as_u16();
    let sid = res
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = res
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("Read response body failed: {e}"))?
        .to_bytes();
    Ok((status, sid, String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(not(target_os = "ios"))]
async fn post_https_via_curl(
    url: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Option<String>, String), String> {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-X",
        "POST",
        "-m",
        "30",
        "-D",
        "-",
        "--data-binary",
        "@-",
    ]);
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    cmd.arg(url);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn curl for HTTPS request: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let output = tokio::time::timeout(Duration::from_secs(35), child.wait_with_output())
        .await
        .map_err(|_| "curl HTTPS request timed out".to_string())?
        .map_err(|e| format!("curl wait failed: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("curl failed: {err}"));
    }

    let raw = String::from_utf8_lossy(&output.stdout).into_owned();
    let (head_block, resp_body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or(("", raw.as_str()));

    let mut status = 0u16;
    let mut sid = None;
    for line in head_block.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("HTTP/")
            && let Some(code_str) = rest.split_whitespace().nth(1)
            && let Ok(code) = code_str.parse::<u16>()
        {
            status = code;
        } else if let Some((hk, hv)) = l.split_once(':')
            && hk.trim().eq_ignore_ascii_case("mcp-session-id")
        {
            sid = Some(hv.trim().to_string());
        }
    }
    Ok((status, sid, resp_body.to_string()))
}

#[cfg(target_os = "ios")]
async fn post_https_via_curl(
    _url: &str,
    _headers: &[(&str, String)],
    _body: &str,
) -> Result<(u16, Option<String>, String), String> {
    Err("HTTPS worker transport is unavailable in iOS sandbox without URLSession; use Tailscale http:// BRIDGE_URL.".to_string())
}

async fn http_post(
    url_str: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Result<(u16, Option<String>, String), String> {
    let parsed = Url::parse(url_str).map_err(|e| format!("Invalid BRIDGE_URL '{url_str}': {e}"))?;
    match parsed.scheme() {
        "http" => post_http_plain(&parsed, headers, body).await,
        "https" => post_https_via_curl(url_str, headers, body).await,
        other => Err(format!("Unsupported BRIDGE_URL scheme: {other}")),
    }
}

struct WorkerClient {
    cfg: WorkerConfig,
    access_token: Option<String>,
    token_expires_at_ms: u64,
    session_id: Option<String>,
    req_seq: u64,
}

impl WorkerClient {
    fn new(cfg: WorkerConfig) -> Self {
        Self {
            cfg,
            access_token: None,
            token_expires_at_ms: 0,
            session_id: None,
            req_seq: 1,
        }
    }

    async fn get_token(&mut self) -> Result<String, String> {
        let now = now_millis();
        if let Some(ref tok) = self.access_token
            && now + 30_000 < self.token_expires_at_ms
        {
            return Ok(tok.clone());
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "client_credentials")
            .append_pair("client_id", &self.cfg.oauth_client_id)
            .append_pair("client_secret", &self.cfg.oauth_client_secret)
            .finish();
        let headers = vec![(
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        )];
        let (status, _, text) =
            http_post(&format!("{}/oauth/token", self.cfg.bridge_url), &headers, &body).await?;
        if !(200..300).contains(&status) {
            return Err(format!("OAuth token request failed ({status}): {text}"));
        }
        let json: Value =
            serde_json::from_str(&text).map_err(|e| format!("Invalid OAuth token JSON: {e}"))?;
        let token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing access_token in /oauth/token response".to_string())?
            .to_string();
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        self.access_token = Some(token.clone());
        self.token_expires_at_ms = now.saturating_add(expires_in.saturating_mul(1000));
        Ok(token)
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: Value,
        is_notif: bool,
    ) -> Result<Option<Value>, String> {
        let token = self.get_token().await?;
        let mut headers = vec![
            ("Authorization", format!("Bearer {token}")),
            ("Accept", "application/json, text/event-stream".to_string()),
            ("Content-Type", "application/json".to_string()),
        ];
        if let Some(ref sid) = self.session_id {
            headers.push(("mcp-session-id", sid.clone()));
        }
        let payload = if is_notif {
            json!({ "jsonrpc": "2.0", "method": method, "params": params })
        } else {
            let id = self.req_seq;
            self.req_seq += 1;
            json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        };
        let (status, new_sid, text) = http_post(
            &format!("{}/mcp", self.cfg.bridge_url),
            &headers,
            &payload.to_string(),
        )
        .await?;
        if let Some(sid) = new_sid {
            self.session_id = Some(sid);
        }
        if status == 401 {
            self.access_token = None;
            self.session_id = None;
            return Err("MCP hub returned 401; clearing cached token".to_string());
        }
        if status == 404 && self.session_id.is_some() {
            self.session_id = None;
            return Err("MCP session expired (404); will re-initialize".to_string());
        }
        if !(200..300).contains(&status) {
            return Err(format!("Hub RPC {method} failed ({status}): {text}"));
        }
        if is_notif {
            return Ok(None);
        }
        Ok(parse_sse_or_json(&text))
    }

    async fn init_session(&mut self) -> Result<(), String> {
        self.session_id = None;
        let _ = self
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": self.cfg.worker_id,
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
                false,
            )
            .await?;
        let _ = self
            .rpc("notifications/initialized", json!({}), true)
            .await?;
        let _ = self
            .rpc(
                "tools/call",
                json!({
                    "name": "bridge_set_identity",
                    "arguments": { "name": self.cfg.worker_id }
                }),
                false,
            )
            .await?;
        println!(
            "[{}] Registered {} on {}",
            now_iso(),
            self.cfg.worker_id,
            self.cfg.bridge_url
        );
        Ok(())
    }
}

pub fn build_worker_tool_context(mut app_cfg: AppConfig, worker_id: &str) -> ToolContext {
    // Worker always executes locally; never relay back to itself.
    app_cfg.relay_target_client = None;
    ToolContext {
        config: app_cfg,
        transport: "worker",
        session_id: None,
        client_info: Arc::new(Mutex::new(Some(ClientInfo {
            name: worker_id.to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
        }))),
        custom_alias: Arc::new(Mutex::new(Some(worker_id.to_string()))),
        fallback: FallbackIdentity {
            id: worker_id.to_string(),
            name: worker_id.to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
        },
        include_stdio_tools: true,
    }
}

async fn execute_worker_message(local_ctx: &ToolContext, raw_body: &str) -> String {
    let parsed = serde_json::from_str::<Value>(raw_body);
    let reply = match parsed {
        Ok(val) => {
            let tool_name = val
                .get("tool")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(name) = tool_name {
                let args = val.get("arguments").cloned();
                let res = call_tool(local_ctx, name, args).await;
                res.to_string()
            } else {
                json!({
                    "ok": false,
                    "error": "Expected JSON payload with {\"tool\": \"...\", \"arguments\": {...}}",
                    "received": raw_body
                })
                .to_string()
            }
        }
        Err(_) => json!({
            "ok": false,
            "error": "Expected JSON payload with {\"tool\": \"...\", \"arguments\": {...}}",
            "received": raw_body
        })
        .to_string(),
    };
    truncate_utf8(&reply, MAX_WORKER_REPLY_BYTES)
}

pub async fn run_worker() -> Result<(), String> {
    let app_cfg = ensure_env_and_config();
    let worker_cfg = load_worker_config(&app_cfg)?;
    let local_ctx = build_worker_tool_context(app_cfg, &worker_cfg.worker_id);
    let poll_interval = worker_cfg.poll_interval;
    let mut client = WorkerClient::new(worker_cfg);

    loop {
        if let Err(err) = client.init_session().await {
            eprintln!(
                "[{}] Worker connect failed ({err}); retrying in 5s...",
                now_iso()
            );
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = tokio::signal::ctrl_c() => return Ok(()),
            }
        }
        break;
    }

    let mut tick: u64 = 0;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("[{}] Worker shutting down.", now_iso());
                return Ok(());
            }
            _ = tokio::time::sleep(poll_interval) => {}
        }

        tick = tick.wrapping_add(1);
        if tick.is_multiple_of(12) {
            let _ = client
                .rpc(
                    "tools/call",
                    json!({
                        "name": "bridge_set_identity",
                        "arguments": { "name": client.cfg.worker_id }
                    }),
                    false,
                )
                .await;
        }

        let resp = match client
            .rpc(
                "tools/call",
                json!({
                    "name": "bridge_read_messages",
                    "arguments": {
                        "as": client.cfg.worker_id,
                        "unread_only": true,
                        "mark_as_read": true
                    }
                }),
                false,
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                eprintln!("[{}] Poll error: {err}", now_iso());
                let _ = client.init_session().await;
                continue;
            }
        };

        let raw_text = resp
            .as_ref()
            .and_then(|v| v.pointer("/result/content/0/text"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !raw_text.trim_start().starts_with('[') {
            continue;
        }
        let Ok(msgs) = serde_json::from_str::<Vec<Value>>(raw_text) else {
            continue;
        };

        for msg in msgs {
            let msg_id = msg.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let from = msg.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let subject = msg
                .get("subject")
                .and_then(|v| v.as_str())
                .unwrap_or("task");
            let body = msg.get("body").and_then(|v| v.as_str()).unwrap_or("");
            if msg_id.is_empty() || from.is_empty() {
                continue;
            }

            let reply_body = execute_worker_message(&local_ctx, body).await;
            match client
                .rpc(
                    "tools/call",
                    json!({
                        "name": "bridge_send_message",
                        "arguments": {
                            "to": from,
                            "as": client.cfg.worker_id,
                            "subject": format!("Re: {subject}"),
                            "reply_to_id": msg_id,
                            "message": reply_body
                        }
                    }),
                    false,
                )
                .await
            {
                Ok(Some(res)) if res.pointer("/result/isError") == Some(&Value::Bool(true)) => {
                    eprintln!(
                        "[{}] bridge_send_message error for {msg_id}: {}",
                        now_iso(),
                        res
                    );
                }
                Ok(_) => {
                    println!(
                        "[{}] Replied to {from} (reply_to_id: {msg_id})",
                        now_iso()
                    );
                }
                Err(err) => {
                    eprintln!(
                        "[{}] Failed to send reply for {msg_id}: {err}",
                        now_iso()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::random_hex;

    #[test]
    fn default_worker_id_uses_os_prefix() {
        assert_eq!(default_worker_id_for_os("windows"), "windows-worker");
        assert_eq!(default_worker_id_for_os("linux"), "linux-worker");
        assert_eq!(default_worker_id_for_os("macos"), "macos-worker");
        assert_eq!(default_worker_id_for_os("android"), "android-worker");
        assert_eq!(default_worker_id_for_os("ios"), "ios-worker");
    }

    #[test]
    fn parse_sse_or_json_handles_both_formats() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n";
        let v = parse_sse_or_json(sse).unwrap();
        assert_eq!(v["result"]["ok"], true);

        let raw = "{\"jsonrpc\":\"2.0\",\"id\":2}";
        let v2 = parse_sse_or_json(raw).unwrap();
        assert_eq!(v2["id"], 2);
    }

    #[tokio::test]
    async fn execute_worker_message_runs_tool_and_formats_invalid_json_error() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-wrk-{}", random_hex::<4>()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("hello.txt"), "hi").unwrap();
        let cfg = AppConfig {
            env_path: dir.join(".env"),
            data_dir: dir.join("data"),
            protected_dir: dir.clone(),
            host_override: None,
            port: 3847,
            oauth_client_id: "c".to_string(),
            oauth_client_secret: "s".to_string(),
            mcp_endpoint_key: "k".to_string(),
            default_cwd: dir.clone(),
            app_data_dir: dir.clone(),
            allowed_redirect_uris: Vec::new(),
            public_base_url: None,
            allowed_hosts: Vec::new(),
            local_tailscale_ip: None,
            require_auth_ignored_env: false,
            agy_cli_bin: None,
            relay_target_client: Some("windows-worker".to_string()),
            relay_timeout_ms: 5_000,
            relay_offline_stale_secs: 30,
        };
        let ctx = build_worker_tool_context(cfg, "linux-worker");
        assert!(ctx.config.relay_target_client.is_none());

        let ok_reply = execute_worker_message(
            &ctx,
            &json!({ "tool": "list_directory", "arguments": {} }).to_string(),
        )
        .await;
        assert!(ok_reply.contains("hello.txt"));

        let err_reply = execute_worker_message(&ctx, "not-json").await;
        assert!(err_reply.contains("\"ok\":false"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
