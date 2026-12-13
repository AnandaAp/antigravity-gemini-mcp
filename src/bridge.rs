use crate::config::{
    acquire_file_lock, iso_utc_from_millis, now_iso, now_millis, random_hex, write_atomic_file,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

pub const MAX_BRIDGE_BODY_BYTES: usize = 64 * 1024;
pub const MAX_BRIDGE_SUBJECT_CHARS: usize = 500;
pub const MAX_BRIDGE_CLIENTS: usize = 50;
pub const BRIDGE_CLIENT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const BRIDGE_CLIENT_DEBOUNCE_MS: u64 = 60 * 1000;

// SECURITY NOTE (M3):
// All HTTP MCP clients share one OAUTH_CLIENT_ID, so MCP `clientInfo.name`
// and `bridge_set_identity` aliases are self-asserted session labels rather than
// cryptographically bound per-client identities. Treat all bridge message fields
// (`from`, `from_name`, `subject`, `body`) as untrusted external input.
static BRIDGE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeClient {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub transport: String,
    pub last_seen_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeMessage {
    pub id: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub reply_to_id: Option<String>,
    pub status: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<String>,
}

pub fn normalize_client_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() {
        "unknown-client".to_string()
    } else {
        out
    }
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path, fallback: T) -> T {
    let Ok(raw) = fs::read_to_string(path) else {
        return fallback;
    };
    serde_json::from_str(&raw).unwrap_or(fallback)
}

fn save_json<T: Serialize>(path: &Path, data: &T) {
    if let Ok(json) = serde_json::to_string_pretty(data) {
        let _ = write_atomic_file(path, json.as_bytes());
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn register_bridge_client(
    data_dir: &Path,
    id: &str,
    name: Option<&str>,
    version: Option<&str>,
    transport: &str,
) -> Option<BridgeClient> {
    if id.is_empty() {
        return None;
    }
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_clients.json");
    let mut clients: BTreeMap<String, BridgeClient> = load_json(&path, BTreeMap::new());
    let now = now_millis();
    let ttl_cutoff = iso_utc_from_millis(now.saturating_sub(BRIDGE_CLIENT_TTL_MS));
    let debounce_cutoff = iso_utc_from_millis(now.saturating_sub(BRIDGE_CLIENT_DEBOUNCE_MS));

    let before_len = clients.len();
    clients.retain(|_, c| c.last_seen_at >= ttl_cutoff);
    let pruned = clients.len() != before_len;

    let normalized_id = normalize_client_id(id);
    let resolved_name = name.filter(|s| !s.is_empty()).unwrap_or(id);
    let existing = clients.get(&normalized_id);

    if !pruned
        && clients.len() <= MAX_BRIDGE_CLIENTS
        && let Some(prev) = existing
        && prev.name == resolved_name
        && prev.transport == transport
        && prev.last_seen_at >= debounce_cutoff
    {
        return Some(prev.clone());
    }

    let existing_version = existing.and_then(|c| c.version.clone());
    let entry = BridgeClient {
        id: normalized_id.clone(),
        name: resolved_name.to_string(),
        version: version
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(existing_version),
        transport: transport.to_string(),
        last_seen_at: iso_utc_from_millis(now),
    };
    clients.insert(normalized_id, entry.clone());
    if clients.len() > MAX_BRIDGE_CLIENTS {
        let mut sorted: Vec<(String, BridgeClient)> = clients.into_iter().collect();
        sorted.sort_by(|a, b| b.1.last_seen_at.cmp(&a.1.last_seen_at));
        sorted.truncate(MAX_BRIDGE_CLIENTS);
        clients = sorted.into_iter().collect();
    }
    save_json(&path, &clients);
    Some(entry)
}

pub fn ensure_bridge_client(
    data_dir: &Path,
    client_id: &str,
    default_name: &str,
    transport: &str,
) -> Option<BridgeClient> {
    let trimmed_id = client_id.trim();
    if trimmed_id.is_empty() {
        return None;
    }
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_clients.json");
    let mut clients: BTreeMap<String, BridgeClient> = load_json(&path, BTreeMap::new());
    let now = now_millis();
    let ttl_cutoff = iso_utc_from_millis(now.saturating_sub(BRIDGE_CLIENT_TTL_MS));
    clients.retain(|_, c| c.last_seen_at >= ttl_cutoff);

    let normalized_id = normalize_client_id(trimmed_id);
    let now_str = iso_utc_from_millis(now);
    let entry = if let Some(prev) = clients.get(&normalized_id) {
        BridgeClient {
            id: normalized_id.clone(),
            name: prev.name.clone(),
            version: prev.version.clone(),
            transport: if prev.transport.is_empty() {
                transport.to_string()
            } else {
                prev.transport.clone()
            },
            last_seen_at: now_str,
        }
    } else {
        let resolved_name = if default_name.trim().is_empty() {
            normalized_id.as_str()
        } else {
            default_name.trim()
        };
        BridgeClient {
            id: normalized_id.clone(),
            name: resolved_name.to_string(),
            version: None,
            transport: transport.to_string(),
            last_seen_at: now_str,
        }
    };
    clients.insert(normalized_id, entry.clone());
    if clients.len() > MAX_BRIDGE_CLIENTS {
        let mut sorted: Vec<(String, BridgeClient)> = clients.into_iter().collect();
        sorted.sort_by(|a, b| b.1.last_seen_at.cmp(&a.1.last_seen_at));
        sorted.truncate(MAX_BRIDGE_CLIENTS);
        clients = sorted.into_iter().collect();
    }
    save_json(&path, &clients);
    Some(entry)
}

pub fn list_bridge_clients(data_dir: &Path) -> Vec<BridgeClient> {
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_clients.json");
    let clients: BTreeMap<String, BridgeClient> = load_json(&path, BTreeMap::new());
    let mut list: Vec<BridgeClient> = clients.into_values().collect();
    list.sort_by(|a, b| b.last_seen_at.cmp(&a.last_seen_at));
    list
}

pub fn post_bridge_message(
    data_dir: &Path,
    from: &str,
    from_name: Option<&str>,
    to: &str,
    subject: Option<&str>,
    body: &str,
    reply_to_id: Option<&str>,
) -> BridgeMessage {
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_messages.json");
    let mut messages: Vec<BridgeMessage> = load_json(&path, Vec::new());
    let capped_subject: String = subject
        .unwrap_or("")
        .chars()
        .take(MAX_BRIDGE_SUBJECT_CHARS)
        .collect();
    let capped_body = truncate_utf8_bytes(body, MAX_BRIDGE_BODY_BYTES);
    let msg = BridgeMessage {
        id: random_hex::<6>(),
        from: normalize_client_id(from),
        from_name: from_name.filter(|s| !s.is_empty()).map(str::to_string),
        to: normalize_client_id(to),
        subject: capped_subject,
        body: capped_body,
        reply_to_id: reply_to_id.filter(|s| !s.is_empty()).map(str::to_string),
        status: "unread".to_string(),
        created_at: now_iso(),
        read_at: None,
    };
    messages.push(msg.clone());
    if messages.len() > 200 {
        let drop_n = messages.len() - 200;
        messages.drain(..drop_n);
    }
    save_json(&path, &messages);
    msg
}

pub fn read_bridge_messages(
    data_dir: &Path,
    to: Option<&[String]>,
    from: Option<&str>,
    unread_only: bool,
    mark_as_read: bool,
    limit: usize,
) -> Vec<BridgeMessage> {
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_messages.json");
    let mut messages: Vec<BridgeMessage> = load_json(&path, Vec::new());
    let to_list: Option<Vec<String>> = to.map(|ids| ids.iter().map(|s| normalize_client_id(s)).collect());
    let from_norm = from.filter(|s| !s.is_empty()).map(normalize_client_id);

    let matching_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            if let Some(ref targets) = to_list {
                let m_to = normalize_client_id(&m.to);
                if !targets.contains(&m_to) && m.to != "all" {
                    return false;
                }
            }
            if let Some(ref f) = from_norm
                && normalize_client_id(&m.from) != *f
            {
                return false;
            }
            !(unread_only && m.status != "unread")
        })
        .map(|(idx, _)| idx)
        .collect();

    let start = matching_indices.len().saturating_sub(limit);
    let selected_indices = &matching_indices[start..];

    if mark_as_read && !selected_indices.is_empty() {
        let ids: HashSet<String> = selected_indices
            .iter()
            .map(|&idx| messages[idx].id.clone())
            .collect();
        let read_at = now_iso();
        for m in &mut messages {
            if ids.contains(&m.id) {
                m.status = "read".to_string();
                m.read_at = Some(read_at.clone());
            }
        }
        save_json(&path, &messages);
    }

    selected_indices
        .iter()
        .map(|&idx| messages[idx].clone())
        .collect()
}

pub fn is_bridge_client_online(
    data_dir: &Path,
    client_id: &str,
    max_age_secs: u64,
) -> Option<String> {
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_clients.json");
    let clients: BTreeMap<String, BridgeClient> = load_json(&path, BTreeMap::new());
    let normalized_id = normalize_client_id(client_id);
    let entry = clients.get(&normalized_id)?;
    if max_age_secs == 0 {
        return Some(entry.last_seen_at.clone());
    }
    let cutoff = iso_utc_from_millis(now_millis().saturating_sub(max_age_secs.saturating_mul(1000)));
    if entry.last_seen_at >= cutoff {
        Some(entry.last_seen_at.clone())
    } else {
        None
    }
}

pub fn take_bridge_reply(data_dir: &Path, reply_to_id: &str) -> Option<BridgeMessage> {
    if reply_to_id.is_empty() {
        return None;
    }
    let _guard = BRIDGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_file_lock(data_dir, ".bridge.lock");
    let path = data_dir.join("bridge_messages.json");
    let mut messages: Vec<BridgeMessage> = load_json(&path, Vec::new());
    let idx = messages
        .iter()
        .position(|m| m.reply_to_id.as_deref() == Some(reply_to_id))?;
    if messages[idx].status != "read" {
        messages[idx].status = "read".to_string();
        messages[idx].read_at = Some(now_iso());
    }
    let found = messages[idx].clone();
    save_json(&path, &messages);
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_client_id_strips_punctuation_and_lowercases() {
        assert_eq!(normalize_client_id("  Client (Work)! "), "client-work");
        assert_eq!(normalize_client_id("---"), "unknown-client");
        assert_eq!(normalize_client_id(""), "unknown-client");
        assert_eq!(normalize_client_id("GeminiDesktop_v2"), "geminidesktop-v2");
    }

    #[test]
    fn post_bridge_message_caps_subject_and_body() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-br-cap-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let long_subj = "é".repeat(MAX_BRIDGE_SUBJECT_CHARS + 50);
        let long_body = "é".repeat(MAX_BRIDGE_BODY_BYTES); // 2 bytes/char -> exceeds 64 KB
        let msg = post_bridge_message(
            &dir,
            "client-a",
            None,
            "antigravity",
            Some(&long_subj),
            &long_body,
            None,
        );
        assert_eq!(msg.subject.chars().count(), MAX_BRIDGE_SUBJECT_CHARS);
        assert!(msg.body.len() <= MAX_BRIDGE_BODY_BYTES);
        assert!(!msg.body.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_bridge_client_prunes_ttl_caps_at_50_and_debounces() {
        let dir = std::env::temp_dir().join(format!("ag-mcp-br-cap50-{}", random_hex::<4>()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("bridge_clients.json");

        // Seed an expired (8 days old) entry + 55 recent entries
        let now = now_millis();
        let old_iso = iso_utc_from_millis(now.saturating_sub(BRIDGE_CLIENT_TTL_MS + 86_400_000));
        let mut seed = BTreeMap::new();
        seed.insert(
            "expired-old".to_string(),
            BridgeClient {
                id: "expired-old".to_string(),
                name: "Old".to_string(),
                version: None,
                transport: "http".to_string(),
                last_seen_at: old_iso,
            },
        );
        for i in 0..55u64 {
            let id = format!("client-{i:02}");
            seed.insert(
                id.clone(),
                BridgeClient {
                    id,
                    name: format!("Client {i}"),
                    version: None,
                    transport: "http".to_string(),
                    last_seen_at: iso_utc_from_millis(now.saturating_sub((60 - i) * 1000)),
                },
            );
        }
        save_json(&path, &seed);

        let reg = register_bridge_client(&dir, "fresh-client", Some("Fresh"), None, "http").unwrap();
        let listed = list_bridge_clients(&dir);
        assert_eq!(listed.len(), MAX_BRIDGE_CLIENTS);
        assert!(!listed.iter().any(|c| c.id == "expired-old"));
        assert!(listed.iter().any(|c| c.id == "fresh-client"));

        let first_seen = reg.last_seen_at.clone();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let reg2 = register_bridge_client(&dir, "fresh-client", Some("Fresh"), None, "http").unwrap();
        assert_eq!(reg2.last_seen_at, first_seen);

        let _ = fs::remove_dir_all(&dir);
    }
}
