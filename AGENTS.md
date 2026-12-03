# AGENTS.md — antigravity-gemini-mcp

Guidelines for coding agents working in this repository.

## 1. Ponytail Engineering Rules

- **Smallest complete change**: solve the full requirement with minimal diff; avoid speculative wrappers, extra config knobs, or "for later" abstractions.
- **No unnecessary crates**: reuse `std` and existing `Cargo.toml` dependencies (`axum`, `tokio`, `serde`, `serde_json`, `sha2`, `base64`, `getrandom`, `url`, `hyper`). Do not add new dependencies without explicit approval.
- **Reuse existing helpers**: prefer `config::{write_private_file, write_atomic_file, acquire_file_lock, constant_time_eq, sanitize_log}` and `platform::{default_base_dir, env_non_empty, home_dir, normalize_path, restrict_path_acl}`.
- **Test every non-trivial change**: any new branch, parser, security check, or config flow must include a focused unit test using temp directories (never mutating real OS state directories).
- **End replies concisely**: close with a 1–2 line summary of anything skipped or not checked and any risk the user should know.

## 2. Dynamic Config / Zero-Hardcoding Rule

- **NEVER** hardcode personal usernames, home directory paths (e.g., `/home/<user>` or user-specific Windows paths), private domains, Tailscale IPs, OAuth secrets, or tokens in code, tests, scripts, or docs.
- All environment-specific values (`PORT`, `HOST`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `ALLOWED_REDIRECT_URIS`, `DEFAULT_CWD`, `DATA_DIR`, `ANTIGRAVITY_APP_DATA_DIR`, `ENV_PATH`) must resolve dynamically via `.env` / environment variables and platform defaults in `src/config.rs` and `src/platform.rs`.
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

## 5. Required Verification Commands

Before committing, run all of the following and confirm zero errors/warnings:

```sh
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
```

Also run a leak audit across all tracked and staged files to ensure zero personal paths, domains, IPs, or tokens were introduced.
