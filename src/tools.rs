use crate::bridge::{
    ensure_bridge_client, is_bridge_client_online, list_bridge_clients, normalize_client_id,
    post_bridge_message, read_bridge_messages, register_bridge_client, take_bridge_reply,
};
#[cfg(feature = "antigravity")]
use crate::config::load_antigravity_connection;
use crate::config::{AppConfig, now_iso, sanitize_log};
#[cfg(feature = "antigravity")]
use http_body_util::{BodyExt, Full, Limited};
#[cfg(feature = "antigravity")]
use hyper::body::Bytes;
#[cfg(feature = "antigravity")]
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Read;
#[cfg(feature = "antigravity")]
use std::io::{Seek, SeekFrom};
#[cfg(feature = "antigravity")]
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(any(feature = "shell", feature = "antigravity"))]
use std::time::Duration;
#[cfg(feature = "shell")]
use tokio::io::AsyncReadExt;
#[cfg(feature = "antigravity")]
use tokio::net::{TcpStream, lookup_host};
#[cfg(feature = "shell")]
use tokio::process::Command;
#[cfg(feature = "shell")]
use tokio::sync::Semaphore;

#[cfg(feature = "shell")]
static TERMINAL_SEMAPHORE: Semaphore = Semaphore::const_new(4);

#[cfg(feature = "antigravity")]
const STALE_HINT: &str = " Antigravity connection (port/CSRF token) may be stale after an Antigravity restart. Run `antigravity-gemini-mcp --sync-env` from an Antigravity session or restart the MCP bridge, then retry.";

#[derive(Clone, Debug)]
pub struct FallbackIdentity {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ClientInfo {
    pub name: String,
    pub version: Option<String>,
}

#[derive(Clone)]
pub struct ToolContext {
    pub config: AppConfig,
    pub transport: &'static str,
    pub session_id: Option<String>,
    pub client_info: Arc<Mutex<Option<ClientInfo>>>,
    pub custom_alias: Arc<Mutex<Option<String>>>,
    pub fallback: FallbackIdentity,
    pub include_stdio_tools: bool,
}

#[derive(Clone, Debug)]
struct CallerIdentity {
    id: String,
    base_id: String,
    name: String,
}

pub fn text_result(text: impl Into<String>, is_error: bool) -> Value {
    if is_error {
        json!({
            "content": [{ "type": "text", "text": text.into() }],
            "isError": true
        })
    } else {
        json!({
            "content": [{ "type": "text", "text": text.into() }]
        })
    }
}

fn resolve_caller_identity(ctx: &ToolContext) -> CallerIdentity {
    let sid = ctx.session_id.as_deref();
    let short_sid: Option<String> = sid.and_then(|s| {
        let filtered: String = s
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(4)
            .collect::<String>()
            .to_ascii_lowercase();
        if filtered.is_empty() {
            None
        } else {
            Some(filtered)
        }
    });
    let custom_alias = ctx
        .custom_alias
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let client_info = ctx
        .client_info
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Some(info) = client_info
        && !info.name.is_empty()
    {
        let base_id = normalize_client_id(&info.name);
        let auto_id = match &short_sid {
            Some(ss) => format!("{base_id}-{ss}"),
            None => base_id.clone(),
        };
        let id = match &custom_alias {
            Some(alias) => normalize_client_id(alias),
            None => auto_id,
        };
        let reg_name = match &custom_alias {
            Some(alias) => format!("{} ({alias})", info.name),
            None => info.name.clone(),
        };
        register_bridge_client(
            &ctx.config.data_dir,
            &id,
            Some(&reg_name),
            info.version.as_deref(),
            ctx.transport,
        );
        return CallerIdentity {
            id,
            base_id,
            name: info.name,
        };
    }

    if !ctx.fallback.id.is_empty() {
        let base_id = normalize_client_id(&ctx.fallback.id);
        let auto_id = match &short_sid {
            Some(ss) => format!("{base_id}-{ss}"),
            None => base_id.clone(),
        };
        let id = match &custom_alias {
            Some(alias) => normalize_client_id(alias),
            None => auto_id,
        };
        let reg_name = if ctx.fallback.name.is_empty() {
            ctx.fallback.id.as_str()
        } else {
            ctx.fallback.name.as_str()
        };
        register_bridge_client(
            &ctx.config.data_dir,
            &id,
            Some(reg_name),
            ctx.fallback.version.as_deref(),
            ctx.transport,
        );
        return CallerIdentity {
            id,
            base_id,
            name: reg_name.to_string(),
        };
    }

    let fallback_id = match &custom_alias {
        Some(alias) => normalize_client_id(alias),
        None => match &short_sid {
            Some(ss) => format!("client-{ss}"),
            None => "unknown-client".to_string(),
        },
    };
    CallerIdentity {
        id: fallback_id.clone(),
        base_id: fallback_id,
        name: "Unknown Client".to_string(),
    }
}

fn resolve_caller_identity_with_as(
    ctx: &ToolContext,
    as_override: Option<&str>,
) -> CallerIdentity {
    if let Some(raw) = as_override.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = normalize_client_id(raw);
        if let Some(client) = ensure_bridge_client(&ctx.config.data_dir, &normalized, raw, "http") {
            return CallerIdentity {
                id: client.id.clone(),
                base_id: client.id,
                name: client.name,
            };
        }
        return CallerIdentity {
            id: normalized.clone(),
            base_id: normalized,
            name: raw.to_string(),
        };
    }
    resolve_caller_identity(ctx)
}

pub fn list_tools_json(include_stdio_tools: bool) -> Value {
    let mut tools = Vec::new();

    #[cfg(feature = "shell")]
    tools.push(json!({
        "name": "run_terminal_command",
        "description": format!(
            "Execute a {} command on the local {} machine and return stdout, stderr, and exit code.",
            crate::platform::shell_label(),
            crate::platform::os_label()
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": format!("The {} command to execute.", crate::platform::shell_label())
                },
                "cwd": {
                    "type": "string",
                    "description": "Working directory (defaults to configured workspace)."
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 1000,
                    "maximum": 120000,
                    "description": "Timeout in ms (default 30000, max 120000)."
                }
            },
            "required": ["command"],
            "additionalProperties": false,
            "$schema": "http://json-schema.org/draft-07/schema#"
        },
        "execution": { "taskSupport": "forbidden" }
    }));

    tools.extend([
        json!({
            "name": "read_local_file",
            "description": "Read a local text file from the machine.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Absolute path to the file."
                    },
                    "start_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based start line."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based end line."
                    }
                },
                "required": ["file_path"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "write_local_file",
            "description": "Create or overwrite a local text file on the machine.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Absolute path to the file."
                    },
                    "content": {
                        "type": "string",
                        "description": "Content to write."
                    }
                },
                "required": ["file_path", "content"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "list_directory",
            "description": "List files and subdirectories in a local directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dir_path": {
                        "type": "string",
                        "description": "Directory path (defaults to configured workspace)."
                    }
                },
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
    ]);

    #[cfg(feature = "antigravity")]
    tools.extend([
        json!({
            "name": "antigravity_create_conversation",
            "description": "Start a new Antigravity agent conversation with a prompt/task so Antigravity executes it autonomously.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "Task or prompt to send to Antigravity."
                    },
                    "title": {
                        "type": "string",
                        "description": "Optional conversation title."
                    },
                    "model": {
                        "type": "string",
                        "enum": ["flash_lite", "flash", "pro"],
                        "description": "Model tier (default: flash)."
                    },
                    "project_id": {
                        "type": "string",
                        "description": "Optional projectId (defaults to active Antigravity project if synced)."
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "antigravity_list_conversations",
            "description": "List recent Antigravity conversations and their run states.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "page_size": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Number of conversations to return (default 10)."
                    }
                },
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "antigravity_get_conversation",
            "description": "Get status (RUN_STATE_IDLE, RUN_STATE_RUNNING) and summary of a specific Antigravity conversation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "conversation_id": {
                        "type": "string",
                        "description": "Antigravity conversation ID."
                    }
                },
                "required": ["conversation_id"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "antigravity_read_transcript",
            "description": "Read the recent transcript entries of an Antigravity conversation to see its full response/output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "conversation_id": {
                        "type": "string",
                        "description": "Antigravity conversation ID."
                    },
                    "tail_lines": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Number of recent transcript entries to return (default 20)."
                    }
                },
                "required": ["conversation_id"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
    ]);

    tools.extend([
        json!({
            "name": "bridge_send_to_antigravity",
            "description": "Send a message or task request from this MCP client to Antigravity via the two-way bridge inbox (sender ID is derived from this session).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subject": {
                        "type": "string",
                        "description": "Short subject or topic."
                    },
                    "message": {
                        "type": "string",
                        "description": "Message body or instruction for Antigravity."
                    },
                    "reply_to_id": {
                        "type": "string",
                        "description": "Optional message ID being replied to."
                    }
                },
                "required": ["message"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "bridge_read_from_antigravity",
            "description": "Read messages sent by Antigravity to this MCP client from the two-way bridge inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "unread_only": {
                        "type": "boolean",
                        "description": "Only return unread messages (default true)."
                    },
                    "mark_as_read": {
                        "type": "boolean",
                        "description": "Mark returned messages as read (default true)."
                    }
                },
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "bridge_list_clients",
            "description": "List all known MCP clients that have connected to the bridge (with their normalized IDs for messaging).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "bridge_send_message",
            "description": "Send a message from this MCP client (auto-detected ID) to any target client ID (e.g. \"antigravity\", \"gemini-desktop\", or \"all\").",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Target client ID (use bridge_list_clients to see connected clients, or \"all\" to broadcast)."
                    },
                    "message": {
                        "type": "string",
                        "description": "Message body."
                    },
                    "subject": {
                        "type": "string",
                        "description": "Short subject or topic."
                    },
                    "reply_to_id": {
                        "type": "string",
                        "description": "Optional message ID being replied to."
                    },
                    "as": {
                        "type": "string",
                        "description": "Optional sender client ID override (e.g. \"gemini-web\") for stateless HTTP clients that do not persist mcp-session-id."
                    }
                },
                "required": ["to", "message"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "bridge_read_messages",
            "description": "Read messages addressed to this MCP client (or filtered by sender) from the bridge inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "Optional sender client ID filter."
                    },
                    "unread_only": {
                        "type": "boolean",
                        "description": "Only return unread messages (default true)."
                    },
                    "mark_as_read": {
                        "type": "boolean",
                        "description": "Mark returned messages as read (default true)."
                    },
                    "as": {
                        "type": "string",
                        "description": "Optional recipient client ID override (e.g. \"gemini-web\") to read messages addressed to this alias in stateless HTTP mode."
                    }
                },
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
        json!({
            "name": "bridge_set_identity",
            "description": "Set a custom alias for the current MCP session (e.g. \"desktop-work\" or \"mobile-client\") to distinguish multiple instances.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Custom client ID / alias for this session."
                    }
                },
                "required": ["name"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }),
    ]);

    if include_stdio_tools {
        tools.push(json!({
            "name": "bridge_send_to_gemini_desktop",
            "description": "Send a message or reply from Antigravity to a connected client (defaults to \"gemini-desktop\", or specify \"all\").",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subject": {
                        "type": "string",
                        "description": "Short subject or topic."
                    },
                    "message": {
                        "type": "string",
                        "description": "Message body or reply for the target client."
                    },
                    "to": {
                        "type": "string",
                        "description": "Target client ID (default: \"gemini-desktop\"; use bridge_list_clients to see connected IDs, or \"all\")."
                    },
                    "reply_to_id": {
                        "type": "string",
                        "description": "Optional message ID being replied to."
                    }
                },
                "required": ["message"],
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }));
        tools.push(json!({
            "name": "bridge_read_from_gemini_desktop",
            "description": "Read messages sent to Antigravity from connected clients (optionally filtered by sender ID).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "Optional sender client ID filter (e.g. \"gemini-desktop\")."
                    },
                    "unread_only": {
                        "type": "boolean",
                        "description": "Only return unread messages (default true)."
                    },
                    "mark_as_read": {
                        "type": "boolean",
                        "description": "Mark returned messages as read (default true)."
                    }
                },
                "additionalProperties": false,
                "$schema": "http://json-schema.org/draft-07/schema#"
            },
            "execution": { "taskSupport": "forbidden" }
        }));
    }

    json!({ "tools": tools })
}

fn req_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
    errs: &mut Vec<String>,
) -> Option<&'a str> {
    match args.get(key) {
        None => {
            errs.push(format!("Required at {key}"));
            None
        }
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            errs.push(format!("Expected string at {key}"));
            None
        }
    }
}

fn opt_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
    errs: &mut Vec<String>,
) -> Option<&'a str> {
    match args.get(key) {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            errs.push(format!("Expected string at {key}"));
            None
        }
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str, errs: &mut Vec<String>) -> Option<bool> {
    match args.get(key) {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            errs.push(format!("Expected boolean at {key}"));
            None
        }
    }
}

fn opt_int_range(
    args: &Map<String, Value>,
    key: &str,
    min: i64,
    max: Option<i64>,
    errs: &mut Vec<String>,
) -> Option<i64> {
    let val = args.get(key)?;
    let Some(n) = val.as_i64() else {
        errs.push(format!("Expected integer at {key}"));
        return None;
    };
    if n < min {
        errs.push(format!(
            "Number must be greater than or equal to {min} at {key}"
        ));
        return None;
    }
    if let Some(mx) = max
        && n > mx
    {
        errs.push(format!(
            "Number must be less than or equal to {mx} at {key}"
        ));
        return None;
    }
    Some(n)
}

fn validation_err(tool: &str, errs: Vec<String>) -> Value {
    text_result(
        format!(
            "MCP error -32602: Input validation error: Invalid arguments for tool {tool}: {}",
            errs.join("\n")
        ),
        true,
    )
}

const MAX_READ_CHARS: usize = 48_000;
const MAX_WRITE_BYTES: usize = 8 * 1024 * 1024;
#[cfg(feature = "antigravity")]
const MAX_TRANSCRIPT_TAIL_BYTES: u64 = 512 * 1024;
const MAX_LIST_DIR_ENTRIES: usize = 1_000;
#[cfg(feature = "antigravity")]
const MAX_ANTIGRAVITY_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
#[cfg(feature = "antigravity")]
const ANTIGRAVITY_RPC_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "shell")]
const PIPE_DRAIN_GRACE: Duration = Duration::from_secs(2);

#[cfg(windows)]
fn is_windows_reserved_device_name(comp: &str) -> bool {
    let check_part = |part: &str| -> bool {
        let trimmed = part.trim_end_matches([' ', '.']);
        let stem = trimmed.split('.').next().unwrap_or("").trim_end_matches(' ');
        if stem.is_empty() {
            return false;
        }
        matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    };
    if check_part(comp) {
        return true;
    }
    let bytes = comp.as_bytes();
    if bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return check_part(&comp[2..]);
    }
    false
}

fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
        p.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        p.to_path_buf()
    }
}

fn resolve_lexical_and_canonical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };

    let mut existing_ancestor: Option<PathBuf> = None;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if cur.exists()
            && let Ok(canon) = fs::canonicalize(cur)
        {
            existing_ancestor = Some(strip_windows_verbatim_prefix(&canon));
            break;
        }
        match cur.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p,
                    _ => break,
                }
            }
            None => break,
        }
    }

    let Some(mut base) = existing_ancestor else {
        return abs;
    };
    for part in tail.into_iter().rev() {
        let s = part.to_string_lossy();
        if s == "." {
            continue;
        }
        if s == ".." {
            base.pop();
        } else {
            base.push(part);
        }
    }
    base
}

fn normalized_components(path: &Path) -> Vec<String> {
    let resolved = resolve_lexical_and_canonical(path);
    let mut out = Vec::new();
    for comp in resolved.components() {
        match comp {
            Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                #[cfg(windows)]
                out.push(s.to_ascii_lowercase());
                #[cfg(not(windows))]
                out.push(s.into_owned());
            }
            Component::RootDir => out.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => {
                let txt = s.to_string_lossy();
                #[cfg(windows)]
                out.push(txt.to_ascii_lowercase());
                #[cfg(not(windows))]
                out.push(txt.into_owned());
            }
        }
    }
    out
}

pub fn validate_local_path(raw: &str, config: &AppConfig) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("Invalid local path: empty or contains NUL byte".to_string());
    }

    #[cfg(windows)]
    {
        if raw.starts_with("\\\\")
            || raw.starts_with("//")
            || raw.starts_with("\\/")
            || raw.starts_with("/\\")
        {
            return Err(format!(
                "Refusing UNC or Windows device path: {}",
                sanitize_log(raw)
            ));
        }
        for comp in raw.split(['\\', '/']) {
            if comp.is_empty() {
                continue;
            }
            if is_windows_reserved_device_name(comp) {
                return Err(format!(
                    "Refusing Windows reserved DOS device name in path: {}",
                    sanitize_log(raw)
                ));
            }
        }
    }

    let candidate = Path::new(raw);
    let target_comps = normalized_components(candidate);
    for protected in [&config.data_dir, &config.protected_dir] {
        if protected.as_os_str().is_empty() {
            continue;
        }
        let prot_comps = normalized_components(protected);
        if !prot_comps.is_empty() && target_comps.starts_with(&prot_comps) {
            return Err(
                "Access denied: path is inside MCP protected configuration/data directory"
                    .to_string(),
            );
        }
    }

    Ok(PathBuf::from(raw))
}

#[cfg(feature = "antigravity")]
fn read_transcript_tail(path: &Path, tail_lines: usize, max_chars: usize) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("Failed to read transcript: {e}"))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("Failed to read transcript: {e}"))?
        .len();
    let offset = file_len.saturating_sub(MAX_TRANSCRIPT_TAIL_BYTES);
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Failed to read transcript: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_TRANSCRIPT_TAIL_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read transcript: {e}"))?;

    let slice = if offset > 0 {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            &buf[pos + 1..]
        } else {
            let skip = buf
                .iter()
                .position(|&b| (b & 0xC0) != 0x80)
                .unwrap_or(buf.len());
            &buf[skip..]
        }
    } else {
        &buf[..]
    };

    let raw = String::from_utf8_lossy(slice);
    let lines: Vec<&str> = raw
        .trim()
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(tail_lines);
    let joined = lines[start..].join("\n");
    Ok(joined.chars().take(max_chars).collect())
}

fn validate_bridge_lengths(
    subject: Option<&str>,
    message: Option<&str>,
    errs: &mut Vec<String>,
) {
    if let Some(s) = subject
        && s.chars().count() > crate::bridge::MAX_BRIDGE_SUBJECT_CHARS
    {
        errs.push(format!(
            "Subject exceeds maximum length of {} characters at subject",
            crate::bridge::MAX_BRIDGE_SUBJECT_CHARS
        ));
    }
    if let Some(m) = message
        && m.len() > crate::bridge::MAX_BRIDGE_BODY_BYTES
    {
        errs.push(format!(
            "Message exceeds maximum size of {} bytes at message",
            crate::bridge::MAX_BRIDGE_BODY_BYTES
        ));
    }
}

#[cfg(feature = "antigravity")]
fn is_valid_conversation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(feature = "antigravity")]
fn validate_loopback_ls_address(addr: &str) -> Result<(Option<SocketAddr>, String), String> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        if sa.ip().is_loopback() && sa.port() != 0 {
            return Ok((Some(sa), addr.to_string()));
        }
        return Err(format!(
            "Refusing non-loopback Antigravity ls_address: {addr}"
        ));
    }
    if let Some((host, port_str)) = addr.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    {
        return Ok((None, addr.to_string()));
    }
    Err(format!(
        "Refusing non-loopback or invalid Antigravity ls_address: {addr}"
    ))
}

fn read_file_capped(
    path: &Path,
    start_line: Option<i64>,
    end_line: Option<i64>,
    max_chars: usize,
) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("Failed to read file: {e}"))?;
    let range_mode = start_line.is_some() || end_line.is_some();
    let (s, e) = if range_mode {
        let s = usize::try_from(start_line.unwrap_or(1).max(1) - 1).unwrap_or(usize::MAX);
        let e = match end_line {
            Some(v) => usize::try_from(v.max(0)).unwrap_or(usize::MAX),
            None => usize::MAX,
        };
        if s >= e {
            return Ok(String::new());
        }
        (s, e)
    } else {
        (0, usize::MAX)
    };

    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut line_idx = 0usize;
    let mut pending_cr = false;
    let mut buf = [0u8; 16_384];
    let mut carry_len = 0usize;

    loop {
        let n = file
            .read(&mut buf[carry_len..])
            .map_err(|e| format!("Failed to read file: {e}"))?;
        let total = carry_len + n;
        let eof = n == 0;

        if total == 0 {
            break;
        }

        let valid_up_to = match std::str::from_utf8(&buf[..total]) {
            Ok(_) => total,
            Err(err) => {
                if err.error_len().is_some() || eof {
                    return Err("Failed to read file: stream did not contain valid UTF-8".to_string());
                }
                err.valid_up_to()
            }
        };

        let chunk = std::str::from_utf8(&buf[..valid_up_to])
            .map_err(|e| format!("Failed to read file: {e}"))?;

        if !range_mode {
            for ch in chunk.chars() {
                if out_chars >= max_chars {
                    return Ok(out);
                }
                out.push(ch);
                out_chars += 1;
            }
        } else {
            for ch in chunk.chars() {
                if line_idx < s {
                    if ch == '\n' {
                        line_idx += 1;
                    }
                    continue;
                }
                if ch == '\n' {
                    pending_cr = false;
                    line_idx += 1;
                    if line_idx >= e || out_chars >= max_chars {
                        return Ok(out);
                    }
                    out.push('\n');
                    out_chars += 1;
                    if out_chars >= max_chars {
                        return Ok(out);
                    }
                } else {
                    if pending_cr {
                        if out_chars >= max_chars {
                            return Ok(out);
                        }
                        out.push('\r');
                        out_chars += 1;
                        pending_cr = false;
                        if out_chars >= max_chars {
                            return Ok(out);
                        }
                    }
                    if ch == '\r' {
                        pending_cr = true;
                    } else {
                        if out_chars >= max_chars {
                            return Ok(out);
                        }
                        out.push(ch);
                        out_chars += 1;
                        if out_chars >= max_chars {
                            return Ok(out);
                        }
                    }
                }
            }
        }

        carry_len = total - valid_up_to;
        if carry_len > 0 {
            buf.copy_within(valid_up_to..total, 0);
        }
        if eof {
            break;
        }
    }

    if range_mode && pending_cr && out_chars < max_chars {
        out.push('\r');
    }
    Ok(out)
}

#[cfg(feature = "shell")]
async fn read_capped_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    out: Arc<Mutex<Vec<u8>>>,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut captured = out.lock().unwrap_or_else(|e| e.into_inner());
                if captured.len() < max_bytes {
                    let take = (max_bytes - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
}

#[cfg(feature = "shell")]
async fn drain_pipe(
    handle: Option<tokio::task::JoinHandle<()>>,
    buf: Arc<Mutex<Vec<u8>>>,
    grace: Duration,
) -> String {
    if let Some(h) = handle {
        let abort_handle = h.abort_handle();
        if tokio::time::timeout(grace, h).await.is_err() {
            abort_handle.abort();
        }
    }
    let bytes = buf.lock().unwrap_or_else(|e| e.into_inner()).clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(feature = "shell")]
async fn exec_shell_with_grace(
    command: &str,
    cwd: &Path,
    timeout_ms: u64,
    drain_grace: Duration,
) -> (Option<i32>, String, String, bool) {
    let Some((bin, flag, pre_args)) = crate::platform::resolve_shell() else {
        return (
            Some(-1),
            String::new(),
            "Shell command execution is not supported in the iOS sandbox.".to_string(),
            false,
        );
    };
    let mut cmd = Command::new(&bin);
    cmd.args(&pre_args)
        .arg(flag)
        .arg(command)
        .current_dir(cwd)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(crate::platform::CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (Some(-1), String::new(), e.to_string(), false),
    };

    let stdout_buf = Arc::new(Mutex::new(Vec::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::new()));
    let stdout_handle = child.stdout.take().map(|r| {
        let b = stdout_buf.clone();
        tokio::spawn(read_capped_pipe(r, 64 * 1024, b))
    });
    let stderr_handle = child.stderr.take().map(|r| {
        let b = stderr_buf.clone();
        tokio::spawn(read_capped_pipe(r, 64 * 1024, b))
    });

    let (code, timed_out) =
        match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) => (status.code(), false),
            Ok(Err(_)) => (Some(-1), false),
            Err(_) => {
                if let Some(pid) = child.id() {
                    crate::platform::kill_process_tree(pid).await;
                }
                let _ = child.kill().await;
                let _ = tokio::time::timeout(drain_grace, child.wait()).await;
                (None, true)
            }
        };

    let (stdout, stderr) = tokio::join!(
        drain_pipe(stdout_handle, stdout_buf, drain_grace),
        drain_pipe(stderr_handle, stderr_buf, drain_grace),
    );
    (code, stdout, stderr, timed_out)
}

#[cfg(feature = "shell")]
async fn exec_shell(command: &str, cwd: &Path, timeout_ms: u64) -> (Option<i32>, String, String, bool) {
    exec_shell_with_grace(command, cwd, timeout_ms, PIPE_DRAIN_GRACE).await
}

#[cfg(feature = "antigravity")]
async fn connect_loopback_ls(ls_address: &str) -> Result<TcpStream, String> {
    let (direct_sa, host_port) = validate_loopback_ls_address(ls_address)?;
    let addrs: Vec<SocketAddr> = if let Some(sa) = direct_sa {
        vec![sa]
    } else {
        lookup_host(&host_port)
            .await
            .map_err(|e| format!("Cannot resolve {ls_address} ({e}).{STALE_HINT}"))?
            .filter(|sa| sa.ip().is_loopback())
            .collect()
    };
    if addrs.is_empty() {
        return Err(format!(
            "Refusing non-loopback Antigravity ls_address: {ls_address}"
        ));
    }
    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect(sa).await {
            Ok(stream) => {
                if let Ok(peer) = stream.peer_addr()
                    && !peer.ip().is_loopback()
                {
                    return Err(format!(
                        "Refusing non-loopback Antigravity peer: {}",
                        peer.ip()
                    ));
                }
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "Cannot connect to {ls_address} ({}).{STALE_HINT}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no loopback address".to_string())
    ))
}

#[cfg(feature = "antigravity")]
async fn call_conversation_service_with(
    conn: crate::config::AntigravityConnection,
    method: &str,
    payload: Value,
    rpc_timeout: Duration,
    max_response_bytes: usize,
) -> Result<Value, String> {
    if conn.ls_address.is_empty() || conn.csrf_token.is_empty() {
        return Err(
            "Antigravity connection not initialized yet. Run `antigravity-gemini-mcp --sync-env` with ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN set, or launch `--stdio` from Antigravity.".to_string(),
        );
    }

    validate_loopback_ls_address(&conn.ls_address)?;
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let ls_addr = conn.ls_address;
    let csrf_token = conn.csrf_token;
    let method_name = method.to_string();

    tokio::time::timeout(rpc_timeout, async move {
        let stream = connect_loopback_ls(&ls_addr).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn_driver) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("Cannot connect to {ls_addr} ({e}).{STALE_HINT}"))?;
        tokio::spawn(async move {
            let _ = conn_driver.await;
        });

        let req = hyper::Request::builder()
            .method("POST")
            .uri(format!("/product.v1.ConversationService/{method_name}"))
            .header("Host", &ls_addr)
            .header("Content-Type", "application/json")
            .header("Connect-Protocol-Version", "1")
            .header("x-antigravity-csrf-token", &csrf_token)
            .body(Full::new(Bytes::from(body_bytes)))
            .map_err(|e| e.to_string())?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("Cannot connect to {ls_addr} ({e}).{STALE_HINT}"))?;
        let status = resp.status().as_u16();
        let collected = Limited::new(resp.into_body(), max_response_bytes)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<http_body_util::LengthLimitError>() {
                    format!(
                        "ConversationService/{method_name} response exceeded {max_response_bytes} byte limit"
                    )
                } else {
                    format!("Cannot connect to {ls_addr} ({e}).{STALE_HINT}")
                }
            })?;
        let text = String::from_utf8_lossy(&collected.to_bytes()).into_owned();

        if status == 401 || status == 403 {
            return Err(format!(
                "ConversationService/{method_name} rejected ({status}).{STALE_HINT}"
            ));
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "ConversationService/{method_name} failed ({status}): {text}"
            ));
        }
        let src = if text.is_empty() { "{}" } else { &text };
        serde_json::from_str(src).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| {
        format!(
            "ConversationService/{method} timed out after {}ms.{STALE_HINT}",
            rpc_timeout.as_millis()
        )
    })?
}

#[cfg(feature = "antigravity")]
async fn call_conversation_service(
    config: &AppConfig,
    method: &str,
    payload: Value,
) -> Result<Value, String> {
    let Some(conn) = load_antigravity_connection(&config.data_dir) else {
        return Err(
            "Antigravity connection not initialized yet. Run `antigravity-gemini-mcp --sync-env` with ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN set, or launch `--stdio` from Antigravity.".to_string(),
        );
    };
    call_conversation_service_with(
        conn,
        method,
        payload,
        ANTIGRAVITY_RPC_TIMEOUT,
        MAX_ANTIGRAVITY_RESPONSE_BYTES,
    )
    .await
}

#[cfg(feature = "antigravity")]
const AGY_CLI_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(feature = "antigravity")]
async fn read_agy_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    out: Arc<Mutex<Vec<u8>>>,
) {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut captured = out.lock().unwrap_or_else(|e| e.into_inner());
                if captured.len() < max_bytes {
                    let take = (max_bytes - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
}

#[cfg(feature = "antigravity")]
async fn run_agy_cli_command(
    config: &AppConfig,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<(Option<i32>, String, String), String> {
    let Some(bin) = crate::platform::discover_agy_cli(config.agy_cli_bin.as_deref()) else {
        return Err(
            "Antigravity Desktop is not running and `agy` CLI executable was not found in PATH or standard install locations. Set `AGY_CLI_BIN` in `.env` or launch Antigravity Desktop.".to_string(),
        );
    };

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = cwd.filter(|d| d.exists()) {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    cmd.creation_flags(crate::platform::CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn `agy` CLI ({}): {e}", bin.display()))?;

    let stdout_buf = Arc::new(Mutex::new(Vec::new()));
    let stderr_buf = Arc::new(Mutex::new(Vec::new()));
    let stdout_handle = child.stdout.take().map(|r| {
        let b = stdout_buf.clone();
        tokio::spawn(read_agy_pipe(r, 256 * 1024, b))
    });
    let stderr_handle = child.stderr.take().map(|r| {
        let b = stderr_buf.clone();
        tokio::spawn(read_agy_pipe(r, 64 * 1024, b))
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    let code = match wait_res {
        Ok(Ok(status)) => status.code(),
        Ok(Err(e)) => return Err(format!("`agy` CLI wait error: {e}")),
        Err(_) => {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Err(format!(
                "`agy` CLI timed out after {}s",
                timeout.as_secs()
            ));
        }
    };

    if let Some(h) = stdout_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    if let Some(h) = stderr_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }

    let stdout = String::from_utf8_lossy(&stdout_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned();
    Ok((code, stdout, stderr))
}

#[cfg(feature = "antigravity")]
fn map_model_tier_to_cli(tier: &str) -> Option<&'static str> {
    match tier {
        "flash_lite" => Some("Gemini 4 Hydrogen (Low)"),
        "flash" => Some("Gemini 4 Hydrogen (Medium)"),
        "pro" => Some("Gemini 4 Carbon (High)"),
        _ => None,
    }
}

#[cfg(feature = "antigravity")]
async fn fallback_agy_cli_create_conversation(
    config: &AppConfig,
    prompt: &str,
    model_tier: &str,
    project_id: Option<&str>,
) -> Result<Value, String> {
    let mut args = vec![
        "-p".to_string(),
        prompt.to_string(),
        "--output-format".to_string(),
        "json".to_string(),
        "--dangerously-skip-permissions".to_string(),
    ];
    if let Some(cli_model) = map_model_tier_to_cli(model_tier) {
        args.push("--model".to_string());
        args.push(cli_model.to_string());
    }
    if let Some(pid) = project_id.filter(|s| !s.is_empty()) {
        args.push("--project".to_string());
        args.push(pid.to_string());
    }

    let (code, stdout, stderr) =
        run_agy_cli_command(config, &args, Some(&config.default_cwd), AGY_CLI_TIMEOUT).await?;
    let trimmed = stdout.trim();
    if code != Some(0) && trimmed.is_empty() {
        return Err(format!(
            "`agy` CLI exited with code {}: {}",
            code.map(|c| c.to_string()).unwrap_or_else(|| "null".to_string()),
            stderr.trim()
        ));
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
        if let Some(mut obj) = parsed.as_object().cloned() {
            obj.insert("executionMode".to_string(), Value::String("agy_cli_headless".to_string()));
            return Ok(Value::Object(obj));
        }
        return Ok(json!({
            "executionMode": "agy_cli_headless",
            "output": parsed
        }));
    }
    Ok(json!({
        "executionMode": "agy_cli_headless",
        "exitCode": code,
        "response": trimmed,
        "stderr": stderr.trim()
    }))
}

#[cfg(feature = "antigravity")]
async fn fallback_agy_cli_list_conversations(
    config: &AppConfig,
    page_size: usize,
) -> Result<Value, String> {
    let args = vec!["conversations".to_string(), "list".to_string()];
    let (code, stdout, stderr) =
        run_agy_cli_command(config, &args, Some(&config.default_cwd), Duration::from_secs(20))
            .await?;
    if code != Some(0) && stdout.trim().is_empty() {
        return Err(format!(
            "`agy conversations list` failed ({}): {}",
            code.map(|c| c.to_string()).unwrap_or_else(|| "null".to_string()),
            stderr.trim()
        ));
    }
    let lines: Vec<&str> = stdout.lines().take(page_size + 4).collect();
    Ok(json!({
        "executionMode": "agy_cli_headless",
        "rawListing": lines.join("
")
    }))
}

fn is_relayable_tool(name: &str) -> bool {
    matches!(
        name,
        "run_terminal_command"
            | "read_local_file"
            | "write_local_file"
            | "list_directory"
            | "antigravity_create_conversation"
            | "antigravity_list_conversations"
            | "antigravity_get_conversation"
            | "antigravity_read_transcript"
    )
}

async fn relay_tool_call(
    ctx: &ToolContext,
    target_raw: &str,
    name: &str,
    args_val: &Value,
) -> Value {
    let target_id = normalize_client_id(target_raw);
    if ctx.config.relay_offline_stale_secs > 0
        && is_bridge_client_online(
            &ctx.config.data_dir,
            &target_id,
            ctx.config.relay_offline_stale_secs,
        )
        .is_none()
    {
        return text_result(
            format!(
                "Relay target \"{target_id}\" is offline (last seen more than {}s ago or never connected). Ensure the target worker host and bridge worker process are running.",
                ctx.config.relay_offline_stale_secs
            ),
            true,
        );
    }

    let caller = resolve_caller_identity(ctx);
    let payload = json!({
        "tool": name,
        "arguments": args_val
    });
    let req_msg = post_bridge_message(
        &ctx.config.data_dir,
        &caller.id,
        Some(&caller.name),
        &target_id,
        Some(&format!("relay:{name}")),
        &payload.to_string(),
        None,
    );

    let deadline = tokio::time::Instant::now()
        + std::time::Duration::from_millis(ctx.config.relay_timeout_ms);
    loop {
        if let Some(reply) = take_bridge_reply(&ctx.config.data_dir, &req_msg.id) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&reply.body)
                && let Some(obj) = parsed.as_object()
            {
                if obj.get("content").is_some_and(|v| v.is_array())
                    || obj.get("isError").is_some_and(|v| v.is_boolean())
                {
                    return parsed;
                }
                if obj.get("ok").and_then(|v| v.as_bool()) == Some(false)
                    && let Some(err_val) = obj.get("error")
                {
                    let err_text = err_val
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| err_val.to_string());
                    return text_result(err_text, true);
                }
            }
            return text_result(reply.body, false);
        }
        if tokio::time::Instant::now() >= deadline {
            return text_result(
                format!(
                    "Timed out after {}s waiting for relay target \"{target_id}\" to execute \"{name}\".",
                    ctx.config.relay_timeout_ms / 1000
                ),
                true,
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

pub async fn call_tool(ctx: &ToolContext, name: &str, raw_args: Option<Value>) -> Value {
    let args_val = match raw_args {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v) => v,
    };
    let Some(args) = args_val.as_object() else {
        return validation_err(name, vec!["Expected object".to_string()]);
    };

    if let Some(ref target_raw) = ctx.config.relay_target_client
        && is_relayable_tool(name)
    {
        return relay_tool_call(ctx, target_raw, name, &args_val).await;
    }

    match name {
        #[cfg(feature = "shell")]
        "run_terminal_command" => {
            let mut errs = Vec::new();
            let command = req_str(args, "command", &mut errs);
            let cwd = opt_str(args, "cwd", &mut errs);
            let timeout_ms = opt_int_range(args, "timeout_ms", 1000, Some(120000), &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let command = command.unwrap();
            let validated_cwd = match cwd.filter(|s| !s.is_empty()) {
                Some(raw_cwd) => match validate_local_path(raw_cwd, &ctx.config) {
                    Ok(p) => Some(p),
                    Err(msg) => return text_result(msg, true),
                },
                None => None,
            };
            let target_cwd = validated_cwd
                .as_deref()
                .unwrap_or(ctx.config.default_cwd.as_path());
            if !target_cwd.exists() {
                return text_result(
                    format!("Working directory does not exist: {}", target_cwd.display()),
                    true,
                );
            }
            let Ok(_permit) = TERMINAL_SEMAPHORE.try_acquire() else {
                return text_result(
                    "Too many concurrent terminal commands (max 4). Please wait and retry.",
                    true,
                );
            };
            let (code, stdout, stderr, timed_out) =
                exec_shell(command, target_cwd, timeout_ms.unwrap_or(30000) as u64).await;
            let code_str = code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "null".to_string());
            let mut parts = vec![format!(
                "Exit Code: {code_str}{}",
                if timed_out { " (TIMED OUT)" } else { "" }
            )];
            if !stdout.is_empty() {
                parts.push(format!("--- STDOUT ---\n{}", stdout.trim_end()));
            }
            if !stderr.is_empty() {
                parts.push(format!("--- STDERR ---\n{}", stderr.trim_end()));
            }
            let output = parts.join("\n\n");
            let is_err = code != Some(0) || timed_out;
            text_result(
                if output.is_empty() {
                    "Command finished with no output.".to_string()
                } else {
                    output
                },
                is_err,
            )
        }

        "read_local_file" => {
            let mut errs = Vec::new();
            let file_path = req_str(args, "file_path", &mut errs);
            let start_line = opt_int_range(args, "start_line", 1, None, &mut errs);
            let end_line = opt_int_range(args, "end_line", 1, None, &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let file_path = file_path.unwrap();
            let valid_path = match validate_local_path(file_path, &ctx.config) {
                Ok(p) => p,
                Err(msg) => return text_result(msg, true),
            };
            match read_file_capped(&valid_path, start_line, end_line, MAX_READ_CHARS) {
                Ok(text) => text_result(text, false),
                Err(msg) => text_result(msg, true),
            }
        }

        "write_local_file" => {
            let mut errs = Vec::new();
            let file_path = req_str(args, "file_path", &mut errs);
            let content = req_str(args, "content", &mut errs);
            if let Some(c) = content
                && c.len() > MAX_WRITE_BYTES
            {
                errs.push(format!(
                    "Content exceeds maximum size of {MAX_WRITE_BYTES} bytes at content"
                ));
            }
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let file_path = file_path.unwrap();
            let content = content.unwrap();
            let valid_path = match validate_local_path(file_path, &ctx.config) {
                Ok(p) => p,
                Err(msg) => return text_result(msg, true),
            };
            if let Some(parent) = valid_path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(err) = fs::create_dir_all(parent)
            {
                return text_result(format!("Failed to write file: {err}"), true);
            }
            match fs::write(&valid_path, content) {
                Ok(()) => text_result(
                    format!(
                        "Successfully wrote {} chars to {file_path}",
                        content.encode_utf16().count()
                    ),
                    false,
                ),
                Err(err) => text_result(format!("Failed to write file: {err}"), true),
            }
        }

        "list_directory" => {
            let mut errs = Vec::new();
            let dir_path = opt_str(args, "dir_path", &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let validated_dir = match dir_path.filter(|s| !s.is_empty()) {
                Some(raw_dir) => match validate_local_path(raw_dir, &ctx.config) {
                    Ok(p) => Some(p),
                    Err(msg) => return text_result(msg, true),
                },
                None => None,
            };
            let target = validated_dir
                .as_deref()
                .unwrap_or(ctx.config.default_cwd.as_path());
            match fs::read_dir(target) {
                Ok(entries) => {
                    let mut lines = Vec::new();
                    let mut truncated = false;
                    for entry in entries.flatten() {
                        if lines.len() >= MAX_LIST_DIR_ENTRIES {
                            truncated = true;
                            break;
                        }
                        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                        let prefix = if is_dir { "[DIR] " } else { "[FILE]" };
                        let entry_name = entry.file_name().to_string_lossy().into_owned();
                        lines.push(format!("{prefix} {entry_name}"));
                    }
                    if truncated {
                        lines.push(format!(
                            "... (truncated at {MAX_LIST_DIR_ENTRIES} entries; more entries exist)"
                        ));
                    }
                    let out = lines.join("\n");
                    text_result(
                        if out.is_empty() {
                            "(empty directory)".to_string()
                        } else {
                            out
                        },
                        false,
                    )
                }
                Err(err) => text_result(format!("Failed to list directory: {err}"), true),
            }
        }

        #[cfg(feature = "antigravity")]
        "antigravity_create_conversation" => {
            let mut errs = Vec::new();
            let prompt = req_str(args, "prompt", &mut errs);
            let title = opt_str(args, "title", &mut errs);
            let model = opt_str(args, "model", &mut errs);
            let project_id = opt_str(args, "project_id", &mut errs);
            if let Some(m) = model
                && !matches!(m, "flash_lite" | "flash" | "pro")
            {
                errs.push(format!("Invalid enum value at model: {m}"));
            }
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let prompt = prompt.unwrap();
            let conn = load_antigravity_connection(&ctx.config.data_dir);
            let mut body = Map::new();
            body.insert(
                "model".to_string(),
                Value::String(model.filter(|s| !s.is_empty()).unwrap_or("flash").to_string()),
            );
            body.insert("tags".to_string(), json!(["antigravity-gemini-mcp"]));
            body.insert("prompt".to_string(), json!([{ "text": prompt }]));
            if let Some(t) = title.filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), Value::String(t.to_string()));
            }
            let tier = model.filter(|s| !s.is_empty()).unwrap_or("flash");
            let eff_project = project_id
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| conn.and_then(|c| c.project_id).filter(|s| !s.is_empty()));
            if let Some(ref pid) = eff_project {
                body.insert("projectId".to_string(), Value::String(pid.clone()));
            }
            match call_conversation_service(&ctx.config, "CreateConversation", Value::Object(body))
                .await
            {
                Ok(data) => text_result(
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string()),
                    false,
                ),
                Err(rpc_err) => {
                    match fallback_agy_cli_create_conversation(
                        &ctx.config,
                        prompt,
                        tier,
                        eff_project.as_deref(),
                    )
                    .await
                    {
                        Ok(cli_data) => text_result(
                            serde_json::to_string_pretty(&cli_data)
                                .unwrap_or_else(|_| "{}".to_string()),
                            false,
                        ),
                        Err(cli_err) => text_result(
                            format!("{rpc_err}\n\nHeadless `agy` CLI fallback also failed: {cli_err}"),
                            true,
                        ),
                    }
                }
            }
        }

        #[cfg(feature = "antigravity")]
        "antigravity_list_conversations" => {
            let mut errs = Vec::new();
            let page_size = opt_int_range(args, "page_size", 1, Some(50), &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let limit = page_size.unwrap_or(10) as usize;
            let payload = json!({
                "pageSize": limit,
                "includeArchived": false,
            });
            match call_conversation_service(&ctx.config, "ListConversations", payload).await {
                Ok(data) => text_result(
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string()),
                    false,
                ),
                Err(rpc_err) => match fallback_agy_cli_list_conversations(&ctx.config, limit).await {
                    Ok(cli_data) => text_result(
                        serde_json::to_string_pretty(&cli_data)
                            .unwrap_or_else(|_| "{}".to_string()),
                        false,
                    ),
                    Err(cli_err) => text_result(
                        format!("{rpc_err}\n\nHeadless `agy` CLI fallback also failed: {cli_err}"),
                        true,
                    ),
                },
            }
        }

        #[cfg(feature = "antigravity")]
        "antigravity_get_conversation" => {
            let mut errs = Vec::new();
            let conversation_id = req_str(args, "conversation_id", &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let payload = json!({ "conversationId": conversation_id.unwrap() });
            match call_conversation_service(&ctx.config, "GetConversation", payload).await {
                Ok(data) => text_result(
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".to_string()),
                    false,
                ),
                Err(msg) => text_result(msg, true),
            }
        }

        #[cfg(feature = "antigravity")]
        "antigravity_read_transcript" => {
            let mut errs = Vec::new();
            let conversation_id = req_str(args, "conversation_id", &mut errs);
            let tail_lines = opt_int_range(args, "tail_lines", 1, Some(100), &mut errs);
            if let Some(cid) = conversation_id
                && !is_valid_conversation_id(cid)
            {
                errs.push(
                    "Invalid conversation_id: must match ^[A-Za-z0-9_-]+$ (1..=128 chars)"
                        .to_string(),
                );
            }
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let log_path = ctx
                .config
                .app_data_dir
                .join("brain")
                .join(conversation_id.unwrap())
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl");
            if !log_path.exists() {
                return text_result(
                    format!("Transcript not found at {}", log_path.display()),
                    true,
                );
            }
            let take = tail_lines.unwrap_or(20) as usize;
            match read_transcript_tail(&log_path, take, MAX_READ_CHARS) {
                Ok(capped) => text_result(capped, false),
                Err(msg) => text_result(msg, true),
            }
        }

        // SECURITY NOTE (M3): Bridge messages are untrusted input. All HTTP MCP clients share one
        // OAuth client_id, so session identity reflects `clientInfo` / `bridge_set_identity`.
        // Sender/recipient overrides are removed so a caller can only send as itself and read its own inbox.
        "bridge_send_to_antigravity" => {
            let mut errs = Vec::new();
            let subject = opt_str(args, "subject", &mut errs);
            let message = req_str(args, "message", &mut errs);
            let reply_to_id = opt_str(args, "reply_to_id", &mut errs);
            validate_bridge_lengths(subject, message, &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let caller = resolve_caller_identity(ctx);
            let saved = post_bridge_message(
                &ctx.config.data_dir,
                &caller.id,
                Some(&caller.name),
                "antigravity",
                subject,
                message.unwrap(),
                reply_to_id,
            );
            text_result(
                format!(
                    "Message sent to Antigravity inbox from \"{}\" (id: {}).",
                    saved.from, saved.id
                ),
                false,
            )
        }

        "bridge_read_from_antigravity" => {
            let mut errs = Vec::new();
            let unread_only = opt_bool(args, "unread_only", &mut errs);
            let mark_as_read = opt_bool(args, "mark_as_read", &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let caller = resolve_caller_identity(ctx);
            let target_ids = if !caller.base_id.is_empty() && caller.base_id != caller.id {
                vec![caller.id.clone(), caller.base_id.clone()]
            } else {
                vec![caller.id.clone()]
            };
            let msgs = read_bridge_messages(
                &ctx.config.data_dir,
                Some(&target_ids),
                Some("antigravity"),
                unread_only.unwrap_or(true),
                mark_as_read.unwrap_or(true),
                20,
            );
            if msgs.is_empty() {
                text_result(
                    format!("No messages from Antigravity for \"{}\".", target_ids[0]),
                    false,
                )
            } else {
                text_result(
                    serde_json::to_string_pretty(&msgs).unwrap_or_else(|_| "[]".to_string()),
                    false,
                )
            }
        }

        "bridge_list_clients" => {
            resolve_caller_identity(ctx);
            let clients = list_bridge_clients(&ctx.config.data_dir);
            if clients.is_empty() {
                text_result("No clients registered yet.", false)
            } else {
                text_result(
                    serde_json::to_string_pretty(&clients).unwrap_or_else(|_| "[]".to_string()),
                    false,
                )
            }
        }

        "bridge_send_message" => {
            let mut errs = Vec::new();
            let to = req_str(args, "to", &mut errs);
            let message = req_str(args, "message", &mut errs);
            let subject = opt_str(args, "subject", &mut errs);
            let reply_to_id = opt_str(args, "reply_to_id", &mut errs);
            let as_override = opt_str(args, "as", &mut errs);
            validate_bridge_lengths(subject, message, &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let caller = resolve_caller_identity_with_as(ctx, as_override);
            let saved = post_bridge_message(
                &ctx.config.data_dir,
                &caller.id,
                Some(&caller.name),
                to.unwrap(),
                subject,
                message.unwrap(),
                reply_to_id,
            );
            text_result(
                format!(
                    "Message sent from \"{}\" to \"{}\" (id: {}).",
                    saved.from, saved.to, saved.id
                ),
                false,
            )
        }

        "bridge_read_messages" => {
            let mut errs = Vec::new();
            let from = opt_str(args, "from", &mut errs);
            let unread_only = opt_bool(args, "unread_only", &mut errs);
            let mark_as_read = opt_bool(args, "mark_as_read", &mut errs);
            let as_override = opt_str(args, "as", &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let caller = resolve_caller_identity_with_as(ctx, as_override);
            let target_ids = if !caller.base_id.is_empty() && caller.base_id != caller.id {
                vec![caller.id.clone(), caller.base_id.clone()]
            } else {
                vec![caller.id.clone()]
            };
            let msgs = read_bridge_messages(
                &ctx.config.data_dir,
                Some(&target_ids),
                from,
                unread_only.unwrap_or(true),
                mark_as_read.unwrap_or(true),
                20,
            );
            if msgs.is_empty() {
                text_result(format!("No messages for \"{}\".", caller.id), false)
            } else {
                text_result(
                    serde_json::to_string_pretty(&msgs).unwrap_or_else(|_| "[]".to_string()),
                    false,
                )
            }
        }

        "bridge_set_identity" => {
            let mut errs = Vec::new();
            let alias = req_str(args, "name", &mut errs);
            if let Some(a) = alias {
                let len = a.encode_utf16().count();
                if len < 1 {
                    errs.push("String must contain at least 1 character(s) at name".to_string());
                } else if len > 64 {
                    errs.push("String must contain at most 64 character(s) at name".to_string());
                }
            }
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let prev = resolve_caller_identity(ctx);
            {
                let mut guard = ctx.custom_alias.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(alias.unwrap().to_string());
            }
            let caller = resolve_caller_identity(ctx);
            let log_line = format!(
                "[{}] [bridge] identity changed (transport={}, session={}): {} -> {}",
                now_iso(),
                ctx.transport,
                sanitize_log(ctx.session_id.as_deref().unwrap_or("stateless")),
                sanitize_log(&prev.id),
                sanitize_log(&caller.id)
            );
            if ctx.transport == "http" {
                println!("{log_line}");
            } else {
                eprintln!("{log_line}");
            }
            text_result(format!("Session identity set to \"{}\".", caller.id), false)
        }

        "bridge_send_to_gemini_desktop" if ctx.include_stdio_tools => {
            let mut errs = Vec::new();
            let subject = opt_str(args, "subject", &mut errs);
            let message = req_str(args, "message", &mut errs);
            let to = opt_str(args, "to", &mut errs);
            let reply_to_id = opt_str(args, "reply_to_id", &mut errs);
            validate_bridge_lengths(subject, message, &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let to_norm = to
                .filter(|s| !s.is_empty())
                .map(normalize_client_id)
                .unwrap_or_else(|| "gemini-desktop".to_string());
            let subj = subject
                .filter(|s| !s.is_empty())
                .unwrap_or("From Antigravity");
            let saved = post_bridge_message(
                &ctx.config.data_dir,
                "antigravity",
                Some("Antigravity"),
                &to_norm,
                Some(subj),
                message.unwrap(),
                reply_to_id,
            );
            text_result(
                format!("Message sent to \"{}\" inbox (id: {}).", saved.to, saved.id),
                false,
            )
        }

        "bridge_read_from_gemini_desktop" if ctx.include_stdio_tools => {
            let mut errs = Vec::new();
            let from = opt_str(args, "from", &mut errs);
            let unread_only = opt_bool(args, "unread_only", &mut errs);
            let mark_as_read = opt_bool(args, "mark_as_read", &mut errs);
            if !errs.is_empty() {
                return validation_err(name, errs);
            }
            let to = vec!["antigravity".to_string()];
            let msgs = read_bridge_messages(
                &ctx.config.data_dir,
                Some(&to),
                from,
                unread_only.unwrap_or(true),
                mark_as_read.unwrap_or(true),
                20,
            );
            if msgs.is_empty() {
                text_result("No messages for Antigravity.", false)
            } else {
                text_result(
                    serde_json::to_string_pretty(&msgs).unwrap_or_else(|_| "[]".to_string()),
                    false,
                )
            }
        }

        _ => text_result(format!("MCP error -32602: Tool {name} not found"), true),
    }
}


#[cfg(all(test, feature = "antigravity"))]
mod agy_cli_fallback_tests {
    use super::*;

    #[test]
    fn map_model_tier_maps_expected_tiers() {
        assert_eq!(map_model_tier_to_cli("flash_lite"), Some("Gemini 4 Hydrogen (Low)"));
        assert_eq!(map_model_tier_to_cli("flash"), Some("Gemini 4 Hydrogen (Medium)"));
        assert_eq!(map_model_tier_to_cli("pro"), Some("Gemini 4 Carbon (High)"));
        assert_eq!(map_model_tier_to_cli("unknown"), None);
    }

    #[test]
    fn discover_agy_cli_honors_explicit_file_override() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-cli-test-{}", crate::config::random_hex::<4>()));
        let _ = std::fs::create_dir_all(&dir);
        let fake_bin = dir.join("agy-custom.exe");
        std::fs::write(&fake_bin, b"stub").unwrap();
        let resolved = crate::platform::discover_agy_cli(Some(fake_bin.to_str().unwrap()));
        assert_eq!(resolved, Some(fake_bin));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::random_hex;

    fn test_cfg(dir: &Path) -> AppConfig {
        AppConfig {
            env_path: dir.join(".env"),
            data_dir: dir.join("mcp_data"),
            protected_dir: dir.join("mcp_protected"),
            host_override: Some("127.0.0.1".to_string()),
            port: 3847,
            oauth_client_id: "c1".to_string(),
            oauth_client_secret: "s1".to_string(),
            mcp_endpoint_key: "k1".to_string(),
            default_cwd: dir.to_path_buf(),
            app_data_dir: dir.to_path_buf(),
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

    #[test]
    fn list_tools_reflects_compiled_features() {
        let listed = list_tools_json(false);
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names.contains(&"run_terminal_command"), cfg!(feature = "shell"));
        assert_eq!(
            names.contains(&"antigravity_create_conversation"),
            cfg!(feature = "antigravity")
        );
        assert!(names.contains(&"read_local_file"));
        assert!(names.contains(&"bridge_send_to_antigravity"));
    }

    #[tokio::test]
    async fn bridge_overrides_removed_and_alias_preserved() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-bridge-test-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let cfg = test_cfg(&dir);

        let listed = list_tools_json(false);
        let tools = listed["tools"].as_array().unwrap();
        let send_tool = tools.iter().find(|t| t["name"] == "bridge_send_to_antigravity").unwrap();
        assert!(send_tool["inputSchema"]["properties"].get("sender").is_none());
        let read_tool = tools.iter().find(|t| t["name"] == "bridge_read_from_antigravity").unwrap();
        assert!(read_tool["inputSchema"]["properties"].get("recipient").is_none());

        let ctx = ToolContext {
            config: cfg.clone(),
            transport: "http",
            session_id: Some("abcd1234".to_string()),
            client_info: Arc::new(Mutex::new(Some(ClientInfo {
                name: "custom-connector".to_string(),
                version: Some("1".to_string()),
            }))),
            custom_alias: Arc::new(Mutex::new(None)),
            fallback: FallbackIdentity {
                id: "http-client".to_string(),
                name: "HTTP Client".to_string(),
                version: None,
            },
            include_stdio_tools: false,
        };

        let res = call_tool(
            &ctx,
            "bridge_send_to_antigravity",
            Some(json!({ "message": "hi", "sender": "spoofed-user" })),
        )
        .await;
        let text = res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"custom-connector-abcd\""));
        assert!(!text.contains("spoofed-user"));

        post_bridge_message(&dir, "antigravity", Some("Antigravity"), "victim", Some("s"), "secret-msg", None);
        let read_res = call_tool(
            &ctx,
            "bridge_read_from_antigravity",
            Some(json!({ "recipient": "victim", "unread_only": true })),
        )
        .await;
        let read_text = read_res["content"][0]["text"].as_str().unwrap();
        assert!(!read_text.contains("secret-msg"));

        let alias_res = call_tool(&ctx, "bridge_set_identity", Some(json!({ "name": "custom-alias" }))).await;
        assert!(alias_res["content"][0]["text"].as_str().unwrap().contains("custom-alias"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_file_capped_enforces_limit_in_range_and_full_modes() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-read-test-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("big.txt");
        let long_line = "x".repeat(30_000);
        let content = format!("{long_line}\r\n{long_line}\r\nend");
        fs::write(&file, &content).unwrap();

        let full = read_file_capped(&file, None, None, MAX_READ_CHARS).unwrap();
        assert_eq!(full.chars().count(), MAX_READ_CHARS);

        let ranged = read_file_capped(&file, Some(1), Some(2), MAX_READ_CHARS).unwrap();
        assert_eq!(ranged.chars().count(), MAX_READ_CHARS);
        assert!(ranged.starts_with(&long_line));

        let line3 = read_file_capped(&file, Some(3), Some(3), MAX_READ_CHARS).unwrap();
        assert_eq!(line3, "end");

        let empty_range = read_file_capped(&file, Some(5), Some(2), MAX_READ_CHARS).unwrap();
        assert_eq!(empty_range, "");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "antigravity")]
    #[test]
    fn validate_loopback_ls_address_rejects_non_loopback() {
        assert!(validate_loopback_ls_address("127.0.0.1:62487").is_ok());
        assert!(validate_loopback_ls_address("[::1]:62487").is_ok());
        assert!(validate_loopback_ls_address("localhost:62487").is_ok());

        assert!(validate_loopback_ls_address("169.254.169.254:80").is_err());
        assert!(validate_loopback_ls_address("10.0.0.1:62487").is_err());
        assert!(validate_loopback_ls_address("evil.com:443").is_err());
        assert!(validate_loopback_ls_address("0.0.0.0:62487").is_err());
        assert!(validate_loopback_ls_address("127.0.0.1:0").is_err());
        assert!(validate_loopback_ls_address("localhost:abc").is_err());
    }

    #[cfg(feature = "antigravity")]
    #[tokio::test]
    async fn call_conversation_service_caps_body_and_enforces_timeout() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    MAX_ANTIGRAVITY_RESPONSE_BYTES + 1024
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let chunk = vec![b'a'; 65536];
                for _ in 0..((MAX_ANTIGRAVITY_RESPONSE_BYTES / 65536) + 1) {
                    if sock.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });

        let conn = crate::config::AntigravityConnection {
            ls_address: format!("127.0.0.1:{port}"),
            csrf_token: "csrf-1".to_string(),
            project_id: None,
            updated_at: None,
        };
        let err = call_conversation_service_with(
            conn,
            "ListConversations",
            json!({}),
            ANTIGRAVITY_RPC_TIMEOUT,
            MAX_ANTIGRAVITY_RESPONSE_BYTES,
        )
        .await
        .unwrap_err();
        assert!(err.contains("limit"), "unexpected error: {err}");

        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_port = slow_listener.local_addr().unwrap().port();
        let _slow_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = slow_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let slow_conn = crate::config::AntigravityConnection {
            ls_address: format!("127.0.0.1:{slow_port}"),
            csrf_token: "csrf-1".to_string(),
            project_id: None,
            updated_at: None,
        };
        let to_err = call_conversation_service_with(
            slow_conn,
            "ListConversations",
            json!({}),
            Duration::from_millis(150),
            MAX_ANTIGRAVITY_RESPONSE_BYTES,
        )
        .await
        .unwrap_err();
        assert!(to_err.contains("timed out"), "unexpected timeout err: {to_err}");
    }

    #[cfg(all(feature = "shell", not(target_os = "ios")))]
    #[tokio::test]
    async fn exec_shell_abandons_inherited_hanging_pipe() {
        let dir = std::env::temp_dir();
        let started = std::time::Instant::now();
        #[cfg(windows)]
        let cmd = "Start-Process -NoNewWindow -FilePath powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 15'; Start-Sleep -Seconds 15";
        #[cfg(not(windows))]
        let cmd = "sleep 15 & sleep 15";
        let (_code, _out, _err, timed_out) =
            exec_shell_with_grace(cmd, &dir, 400, Duration::from_millis(250)).await;
        assert!(timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "pipe drain hung: {:?}",
            started.elapsed()
        );
    }

    #[cfg(feature = "antigravity")]
    #[tokio::test]
    async fn antigravity_read_transcript_rejects_traversal_and_unc() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-tr-test-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let cfg = test_cfg(&dir);
        let ctx = ToolContext {
            config: cfg,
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
        for bad in [
            "../secret",
            "..\\secret",
            "C:\\Windows\\System32",
            "\\\\127.0.0.1\\share",
            "a/b",
            "a\\b",
            ".",
            "..",
            "",
        ] {
            let res = call_tool(
                &ctx,
                "antigravity_read_transcript",
                Some(json!({ "conversation_id": bad })),
            )
            .await;
            assert_eq!(res["isError"], true, "expected error for {bad:?}");
            assert!(
                res["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("-32602"),
                "expected -32602 for {bad:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_directory_caps_at_1000_entries_and_bridge_rejects_oversized_messages() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-l14-l15-{}", random_hex::<4>()));
        let many_dir = dir.join("many");
        let _ = fs::create_dir_all(&many_dir);
        for i in 0..1005 {
            fs::write(many_dir.join(format!("f_{i:04}.txt")), b"").unwrap();
        }
        let cfg = test_cfg(&dir);
        let ctx = ToolContext {
            config: cfg,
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
        let list_res = call_tool(
            &ctx,
            "list_directory",
            Some(json!({ "dir_path": many_dir.to_string_lossy() })),
        )
        .await;
        let list_text = list_res["content"][0]["text"].as_str().unwrap();
        let line_count = list_text.lines().count();
        assert_eq!(line_count, MAX_LIST_DIR_ENTRIES + 1);
        assert!(list_text.contains("truncated at 1000 entries"));

        let big_body = "a".repeat(crate::bridge::MAX_BRIDGE_BODY_BYTES + 1);
        let body_err = call_tool(
            &ctx,
            "bridge_send_to_antigravity",
            Some(json!({ "subject": "ok", "message": big_body })),
        )
        .await;
        assert_eq!(body_err["isError"], true);
        assert!(body_err["content"][0]["text"].as_str().unwrap().contains("-32602"));

        let big_subj = "s".repeat(crate::bridge::MAX_BRIDGE_SUBJECT_CHARS + 1);
        let subj_err = call_tool(
            &ctx,
            "bridge_send_message",
            Some(json!({ "to": "antigravity", "subject": big_subj, "message": "ok" })),
        )
        .await;
        assert_eq!(subj_err["isError"], true);
        assert!(subj_err["content"][0]["text"].as_str().unwrap().contains("-32602"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stateless_as_override_sets_sender_and_recipient_identity() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-as-override-{}", random_hex::<4>()));
        let cfg = test_cfg(&dir);
        let ctx = ToolContext {
            config: cfg.clone(),
            transport: "http",
            session_id: None,
            client_info: std::sync::Arc::new(std::sync::Mutex::new(None)),
            custom_alias: std::sync::Arc::new(std::sync::Mutex::new(None)),
            fallback: FallbackIdentity {
                id: "gemini-xxxx".to_string(),
                name: "Gemini".to_string(),
                version: None,
            },
            include_stdio_tools: false,
        };

        let send_res = call_tool(
            &ctx,
            "bridge_send_message",
            Some(json!({
                "to": "windows-worker",
                "message": "ping",
                "as": "Gemini Web"
            })),
        )
        .await;
        assert_ne!(send_res["isError"], true);
        assert!(send_res["content"][0]["text"].as_str().unwrap().contains("from \"gemini-web\""));

        let _ = post_bridge_message(
            &cfg.data_dir,
            "windows-worker",
            Some("windows-worker"),
            "gemini-web",
            Some("Re: ping"),
            "pong",
            None,
        );

        let read_res = call_tool(
            &ctx,
            "bridge_read_messages",
            Some(json!({
                "as": "gemini-web",
                "unread_only": true,
                "mark_as_read": true
            })),
        )
        .await;
        assert_ne!(read_res["isError"], true);
        let body_text = read_res["content"][0]["text"].as_str().unwrap();
        assert!(body_text.contains("\"to\": \"gemini-web\""));
        assert!(body_text.contains("pong"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_mode_never_executes_locally_and_reports_offline_target() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-relay-off-{}", random_hex::<4>()));
        let mut cfg = test_cfg(&dir);
        let secret_file = dir.join("work.txt");
        let _ = fs::create_dir_all(&dir);
        fs::write(&secret_file, "LOCAL_HOST_DATA_DO_NOT_LEAK").unwrap();
        cfg.default_cwd = dir.clone();
        cfg.relay_target_client = Some("windows-worker".to_string());
        cfg.relay_offline_stale_secs = 30;

        let ctx = ToolContext {
            config: cfg,
            transport: "http",
            session_id: Some("s1".to_string()),
            client_info: std::sync::Arc::new(std::sync::Mutex::new(None)),
            custom_alias: std::sync::Arc::new(std::sync::Mutex::new(None)),
            fallback: FallbackIdentity {
                id: "gemini".to_string(),
                name: "Gemini".to_string(),
                version: None,
            },
            include_stdio_tools: false,
        };

        let res = call_tool(
            &ctx,
            "read_local_file",
            Some(json!({ "file_path": secret_file.to_string_lossy() })),
        )
        .await;
        assert_eq!(res["isError"], true);
        let text = res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("offline"));
        assert!(!text.contains("LOCAL_HOST_DATA_DO_NOT_LEAK"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn relay_mode_forwards_tool_call_and_returns_worker_reply() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-relay-ok-{}", random_hex::<4>()));
        let mut cfg = test_cfg(&dir);
        cfg.relay_target_client = Some("windows-worker".to_string());
        cfg.relay_timeout_ms = 5_000;
        cfg.relay_offline_stale_secs = 30;

        ensure_bridge_client(&cfg.data_dir, "windows-worker", "windows-worker", "http");

        let data_dir_bg = cfg.data_dir.clone();
        let worker_task = tokio::spawn(async move {
            for _ in 0..30 {
                let msgs = read_bridge_messages(
                    &data_dir_bg,
                    Some(&["windows-worker".to_string()]),
                    None,
                    true,
                    true,
                    10,
                );
                if let Some(req) = msgs.into_iter().next() {
                    let reply_payload = json!({
                        "content": [{ "type": "text", "text": "[DIR] WindowsProject" }]
                    });
                    post_bridge_message(
                        &data_dir_bg,
                        "windows-worker",
                        Some("windows-worker"),
                        &req.from,
                        Some("Re: relay:list_directory"),
                        &reply_payload.to_string(),
                        Some(&req.id),
                    );
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });

        let ctx = ToolContext {
            config: cfg,
            transport: "http",
            session_id: Some("s2".to_string()),
            client_info: std::sync::Arc::new(std::sync::Mutex::new(None)),
            custom_alias: std::sync::Arc::new(std::sync::Mutex::new(None)),
            fallback: FallbackIdentity {
                id: "gemini".to_string(),
                name: "Gemini".to_string(),
                version: None,
            },
            include_stdio_tools: false,
        };

        let res = call_tool(&ctx, "list_directory", Some(json!({}))).await;
        let _ = worker_task.await;
        assert_ne!(res["isError"], true);
        assert_eq!(res["content"][0]["text"], "[DIR] WindowsProject");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h2_blocks_protected_dirs_oversized_writes_and_platform_device_paths() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-h2-path-{}", random_hex::<4>()));
        let protected_dir = dir.join("secret_root");
        let data_dir = protected_dir.join("data");
        let work_dir = dir.join("work");
        let _ = fs::create_dir_all(&data_dir);
        let _ = fs::create_dir_all(&work_dir);
        fs::write(protected_dir.join(".env"), b"OAUTH_CLIENT_SECRET=topsecret\n").unwrap();
        fs::write(data_dir.join("oauth_tokens.json"), b"{}").unwrap();

        let mut cfg = test_cfg(&dir);
        cfg.data_dir = data_dir.clone();
        cfg.protected_dir = protected_dir.clone();
        cfg.default_cwd = work_dir.clone();
        cfg.app_data_dir = work_dir.clone();

        #[cfg(windows)]
        for bad in [
            r"\\127.0.0.1\c$\Windows\win.ini",
            "//server/share/file.txt",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\.\pipe\mynamedpipe",
            "CON",
            r"C:\temp\NUL",
            r"C:\temp\con.txt",
            r"C:\temp\COM1.log",
            r"C:\temp\LPT9\foo.txt",
            "C:AUX",
        ] {
            assert!(validate_local_path(bad, &cfg).is_err(), "expected error for {bad}");
        }

        #[cfg(not(windows))]
        {
            assert!(validate_local_path(&work_dir.join("con.txt").to_string_lossy(), &cfg).is_ok());
            assert!(validate_local_path("/tmp/example.txt", &cfg).is_ok());
        }

        let env_path = protected_dir.join(".env").to_string_lossy().into_owned();
        let traversal = work_dir
            .join("..")
            .join("secret_root")
            .join(".env")
            .to_string_lossy()
            .into_owned();
        let data_tok = data_dir.join("oauth_tokens.json").to_string_lossy().into_owned();
        assert!(validate_local_path(&env_path, &cfg).is_err());
        assert!(validate_local_path(&traversal, &cfg).is_err());
        assert!(validate_local_path(&data_tok, &cfg).is_err());
        assert!(validate_local_path(&protected_dir.to_string_lossy(), &cfg).is_err());
        #[cfg(windows)]
        assert!(
            validate_local_path(&protected_dir.to_string_lossy().to_ascii_uppercase(), &cfg)
                .is_err()
        );

        let ok_file = work_dir.join("ok.txt");
        assert!(validate_local_path(&ok_file.to_string_lossy(), &cfg).is_ok());

        let ctx = ToolContext {
            config: cfg,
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
        let too_big = "a".repeat(MAX_WRITE_BYTES + 1);
        let write_big = call_tool(
            &ctx,
            "write_local_file",
            Some(json!({ "file_path": ok_file.to_string_lossy(), "content": too_big })),
        )
        .await;
        assert_eq!(write_big["isError"], true);

        #[cfg(feature = "shell")]
        {
            let cwd_prot = call_tool(
                &ctx,
                "run_terminal_command",
                Some(json!({ "command": "echo hi", "cwd": data_dir.to_string_lossy() })),
            )
            .await;
            assert_eq!(cwd_prot["isError"], true);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "antigravity")]
    #[test]
    fn m5_read_transcript_tail_seeks_bounded_and_discards_partial_first_line() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-m5-tail-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("transcript.jsonl");

        let mut content = String::new();
        for i in 0..8_000 {
            content.push_str(&format!("{{\"idx\":{i},\"pad\":\"{}\"}}\n", "x".repeat(80)));
        }
        assert!(content.len() as u64 > MAX_TRANSCRIPT_TAIL_BYTES);
        fs::write(&log_path, &content).unwrap();

        let tail = read_transcript_tail(&log_path, 3, MAX_READ_CHARS).unwrap();
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"idx\":7997"));
        assert!(lines[1].contains("\"idx\":7998"));
        assert!(lines[2].contains("\"idx\":7999"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "shell")]
    #[tokio::test]
    async fn m4_terminal_semaphore_caps_concurrency_at_4() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-m4-sem-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let cfg = test_cfg(&dir);
        let ctx = ToolContext {
            config: cfg,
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
        let _p1 = TERMINAL_SEMAPHORE.acquire().await.unwrap();
        let _p2 = TERMINAL_SEMAPHORE.acquire().await.unwrap();
        let _p3 = TERMINAL_SEMAPHORE.acquire().await.unwrap();
        let _p4 = TERMINAL_SEMAPHORE.acquire().await.unwrap();
        let res = call_tool(
            &ctx,
            "run_terminal_command",
            Some(json!({ "command": "echo hi" })),
        )
        .await;
        assert_eq!(res["isError"], true);
        assert!(res["content"][0]["text"].as_str().unwrap().contains("max 4"));
        let _ = fs::remove_dir_all(&dir);
    }
}
