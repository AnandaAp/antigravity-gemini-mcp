# AGENTS.md — antigravity-gemini-mcp

Guidelines for AI coding agents (Claude / Claude Code, ChatGPT / Codex, Gemini CLI / Desktop, Antigravity, etc.) working in or setting up this repository.

## 0. First-Time Setup & Antigravity Plugin Bootstrap (All AI Agents)

When a user clones this repository and asks you to set it up, install it, or connect it to Antigravity, **proactively build and validate the local Antigravity plugin bundle** for their OS using the steps below (never hardcoding another user's paths, domains, or secrets). By default, `antigravity-gemini-mcp` runs in **Local Standalone mode** (`RELAY_TARGET_CLIENT` unset — no VPS required; all tools run directly on the user's machine); only configure **Hybrid Relay mode** (`RELAY_TARGET_CLIENT=<worker-id>`) if the user explicitly asks to relay through a separate 24/7 hub/VPS:

1. **Install the binary outside cloud-synced folders**:
   - Prefer downloading the latest prebuilt archive from GitHub Releases (`gh release download --repo <owner>/antigravity-gemini-mcp`) into a local bin directory:
     - Windows: `%LOCALAPPDATA%\antigravity-gemini-mcp\bin\antigravity-gemini-mcp.exe`
     - macOS / Linux: `~/.local/bin/antigravity-gemini-mcp` (ensure `chmod +x`)
   - Only compile locally if no prebuilt artifact fits, and always set `CARGO_TARGET_DIR` to an external temp path outside cloud sync.
2. **Create the Antigravity plugin directory**:
   - Windows: `%USERPROFILE%\.gemini\config\plugins\antigravity-gemini-mcp\`
   - macOS / Linux: `~/.gemini/config/plugins/antigravity-gemini-mcp/`
3. **Generate the required plugin files** (resolving all paths dynamically for the current user's OS):
   - **`plugin.json`**: valid manifest with `name`, `displayName`, `version`, `description`, and `suggestedPrompts`.
   - **`mcp_config.json`**: run `<binary> --print-plugin-config` to generate the exact `mcpServers` block pointing to `<binary> --stdio`.
   - **`hooks.json`**: register **both `SessionStart` and `PreInvocation`** hooks using **absolute paths** so Antigravity's dynamic port (`ANTIGRAVITY_LS_ADDRESS`) and CSRF token (`ANTIGRAVITY_CSRF_TOKEN`) auto-sync whenever Antigravity restarts (even when resuming an existing chat):
     ```json
     {
       "sync-antigravity-bridge": {
         "SessionStart": [
           {
             "type": "command",
             "command": "\"<ABSOLUTE_HOOK_COMMAND>\"",
             "timeout": 5
           }
         ],
         "PreInvocation": [
           {
             "type": "command",
             "command": "\"<ABSOLUTE_HOOK_COMMAND>\"",
             "timeout": 5
           }
         ]
       }
     }
     ```
     - Valid Antigravity hook events are `SessionStart`, `PreInvocation`, `PostInvocation`, `Stop`, `PreToolUse`, and `PostToolUse`. Do **not** use `UserPromptSubmit`.
     - **Hook script (`hooks/session-sync.js` or a tiny shell/PowerShell wrapper around `<binary> --sync-env`)**:
       - Must always write `{}` + newline to `stdout` and exit `0` (so it never blocks Antigravity sessions when env vars are absent).
       - Should skip disk writes (no-op) when `lsAddress`, `csrfToken`, and `projectId` match the existing `antigravity_state.json`.
       - When values change, persist atomically (`tmp` + rename) into the OS state directory's `data/antigravity_state.json` with restricted permissions (`icacls` on Windows, `0o600` on Unix).
   - **Optional but recommended**: add `README.md`, `assets/logo.svg`, `rules/AGENTS.md` (bridge rules, auto-sync, CI-first workflow, and Plugin Self-Evolution Protocol), and `skills/antigravity-gemini-mcp/SKILL.md` (operational runbook for Local Standalone / Hybrid Relay, Windows Worker, `agy` headless fallback, and distilled pitfalls).
4. **Validate and activate**:
   - If `agy` is installed, run `agy plugin validate --strict "<plugin-dir>"` and confirm `Validation passed` with 0 warnings.
   - Dry-run the hook script against a temp `DATA_DIR` to verify `{}` stdout, no-op skip on unchanged values, and atomic update on changed values.
   - Tell the user to reload plugins or restart Antigravity once so the new plugin and hooks activate.

## 1. Ponytail Engineering Rules

- **Smallest complete change**: solve the full requirement with minimal diff; avoid speculative wrappers, extra config knobs, or "for later" abstractions.
- **No unnecessary crates**: reuse `std` and existing `Cargo.toml` dependencies (`axum`, `tokio`, `serde`, `serde_json`, `sha2`, `base64`, `getrandom`, `url`, `hyper`). Do not add new dependencies without explicit approval.
- **Reuse existing helpers**: prefer `config::{write_private_file, write_atomic_file, acquire_file_lock, constant_time_eq, sanitize_log}` and `platform::{default_base_dir, env_non_empty, home_dir, normalize_path, restrict_path_acl}`.
- **Test every non-trivial change**: any new branch, parser, security check, or config flow must include a focused unit test using temp directories (never mutating real OS state directories).
- **End replies concisely**: close with a 1–2 line summary of anything skipped or not checked and any risk the user should know.

## 2. Dynamic Config / Zero-Hardcoding Rule

- **NEVER** hardcode personal usernames, home directory paths (e.g., `/home/<user>` or user-specific Windows paths), private domains, Tailscale IPs, OAuth secrets, or tokens in code, tests, scripts, or docs.
- All environment-specific values (`PORT`, `HOST`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `ALLOWED_REDIRECT_URIS`, `DEFAULT_CWD`, `DATA_DIR`, `ANTIGRAVITY_APP_DATA_DIR`, `AGY_CLI_BIN`, `RELAY_TARGET_CLIENT`, `RELAY_TIMEOUT_MS`, `RELAY_OFFLINE_STALE_SECS`, `BRIDGE_URL`, `WORKER_ID`, `WORKER_POLL_MS`, `BRIDGE_OAUTH_CLIENT_ID`, `BRIDGE_OAUTH_CLIENT_SECRET`, `ENV_PATH`) must resolve dynamically via `.env` / environment variables and platform defaults in `src/config.rs`, `src/platform.rs`, and `src/worker.rs`.
- Whenever adding or changing a configuration key, document it in `.env.example` and `README.md`.
- Never commit `.env` or secret material; keep generated credentials exclusively in the private OS state directory (or `ENV_PATH`).

## 3. Cross-Platform & Feature-Gate Boundaries

- Isolate OS-specific logic inside `src/platform.rs`:
  - `#[cfg(windows)]`: `%LOCALAPPDATA%` / `%USERPROFILE%`, `icacls` ACLs, `powershell.exe` + `taskkill`, `CREATE_NO_WINDOW`.
  - `#[cfg(unix)]` / `#[cfg(not(windows))]`: XDG / macOS Application Support dirs, `0o700`/`0o600` permissions, `$SHELL` / `/bin/sh` (and `$PREFIX/bin/sh` / `/system/bin/sh` on Android).
  - `#[cfg(target_os = "ios")]`: embedded `staticlib`/`rlib` sandbox — no child process spawning (`discover_tailscale_ipv4` returns `None`, `resolve_shell` returns `None`).
- Respect Cargo feature gates (`default = ["shell", "antigravity"]`):
  - Gate `run_terminal_command` and process helpers behind `#[cfg(feature = "shell")]`.
  - Gate Antigravity Language Server RPC and transcript tools behind `#[cfg(feature = "antigravity")]`.
  - Keep `--no-default-features` compiling cleanly with zero warnings for sandboxed/mobile embedding.

## 4. Security Invariants (Never Relax)

- **OAuth 2.1 + PKCE (`S256`)**: require strict exact-match HTTPS `ALLOWED_REDIRECT_URIS` (or loopback `127.0.0.1` / `localhost` for public PKCE clients), keep `/oauth/register` disabled (`403`), and bind HTTP MCP sessions to token hashes.
- **Hashed Tokens at Rest**: store access and refresh tokens in `oauth_tokens.json` only as SHA-256 hashes with refresh-token rotation and family reuse revocation.
- **Endpoint & Header Hardening**: enforce `X-Frame-Options: DENY`, strict CSP (`default-src 'none'`), `SameSite=Strict; HttpOnly` CSRF cookies, and `MCP_ENDPOINT_KEY` on `/oauth/authorize`; keep per-client rate limiting (`429` + `Retry-After: 60`) on `/oauth/authorize`, `/oauth/token`, and `/mcp`; never add wildcard CORS (`Access-Control-Allow-Origin: *`).
- **Filesystem & Concurrency Safety**: validate all tool paths through `validate_local_path` (blocking traversal into `protected_dir` / `data_dir`), acquire OS file locks (`acquire_file_lock`) around state mutations, and write sensitive files via `write_private_file` (restricted ACL / `0o600`).

## 5. Build, Verification & Storage Workflow (GitHub Actions First)

- **Do NOT leave a local `target/` directory inside the repository**, especially when the workspace lives inside a cloud-synced folder where multi-gigabyte Cargo build artifacts rapidly exhaust cloud storage quota.
- **Verify changes via GitHub Actions**:
  1. Run a leak audit (`git grep`) before pushing to ensure zero personal paths, domains, IPs, or secrets are tracked.
  2. Push changes to `integration` (or a PR branch) so `.github/workflows/ci.yml` executes `cargo test`, `cargo test --no-default-features`, `cargo clippy --all-targets -- -D warnings`, and `cargo clippy --all-targets --no-default-features -- -D warnings` across `windows-latest`, `ubuntu-latest`, and `macos-latest`.
  3. Inspect CI status with `gh run list` / `gh run view <run-id>` and confirm all jobs pass.
  4. When runtime verification or deployment is needed, tag a release (`vX.Y.Z`) so `.github/workflows/release.yml` builds all platform binaries, then download the verified artifact with `gh release download vX.Y.Z` into an outside-repo local bin directory (e.g., `%LOCALAPPDATA%\antigravity-gemini-mcp\bin` or `~/.local/bin`).
- **Keep GitHub Actions storage clean**: both `ci.yml` and `release.yml` automatically purge caches (and `release.yml` deletes temporary workflow artifacts after uploading release assets). You can also purge manually with:

  ```sh
  gh cache delete --all
  ```

- **If a local Cargo check is ever strictly necessary**: always point `CARGO_TARGET_DIR` to an external temp path outside cloud sync (e.g., `CARGO_TARGET_DIR=/tmp/ag-mcp-target` or `$env:TEMP\ag-mcp-target`) and delete it once finished.
