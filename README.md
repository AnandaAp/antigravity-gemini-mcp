# antigravity-gemini-mcp

Cross-platform Rust MCP (Model Context Protocol) server and two-way bridge connecting Antigravity, Gemini clients, and local workspaces over HTTP + OAuth 2.1 (PKCE) or stdio.

## Features

- **Zero external runtime dependencies**: single Rust binary (and embeddable `rlib` / `staticlib` library crate).
- **Auto-configured on first run**: generates `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, and `MCP_ENDPOINT_KEY` using the OS CSPRNG (`getrandom`) and stores them in a private platform-native directory.
- **Dynamic platform & network detection**: resolves OS-native data directories, shells, and local Tailscale IPv4 addresses automatically.
- **Cargo feature gates**:
  - `default = ["shell", "antigravity"]`
  - `shell`: enables `run_terminal_command`
  - `antigravity`: enables `antigravity_*` Language Server RPC & transcript tools
  - `--no-default-features`: builds with file + bridge tools only (ideal for sandboxed mobile embedding)

## AI-Assisted Setup & Antigravity Plugin (Claude, ChatGPT, Gemini, Antigravity)

This repository includes agent-ready bootstrap instructions in [`AGENTS.md`](AGENTS.md). After cloning, you can ask **any** AI coding agent (**Claude / Claude Code**, **ChatGPT / Codex**, **Gemini CLI / Desktop**, or **Antigravity**) to install the binary and build your Antigravity plugin automatically:

> *"Read `AGENTS.md` and `README.md`, install the latest release binary for my OS, and create + validate the Antigravity plugin bundle with auto-sync hooks."*

### What the Antigravity Plugin Contains

The plugin lives in `~/.gemini/config/plugins/antigravity-gemini-mcp/` (`%USERPROFILE%\.gemini\config\plugins\antigravity-gemini-mcp\` on Windows):

```text
antigravity-gemini-mcp/
├── plugin.json             # Plugin manifest (name, displayName, version, description, suggestedPrompts)
├── mcp_config.json         # Generated via `antigravity-gemini-mcp --print-plugin-config` (--stdio mode)
├── hooks.json              # Auto-sync hooks on `SessionStart` and `PreInvocation` (absolute paths)
├── hooks/
│   └── session-sync.js     # Persists ANTIGRAVITY_LS_ADDRESS & ANTIGRAVITY_CSRF_TOKEN only when changed
├── rules/AGENTS.md         # (Optional) Bridge & workspace rules for Antigravity
└── skills/                 # (Optional) Operational runbook skill
```

### Why Auto-Sync Hooks Matter

Antigravity rotates its local Language Server port and CSRF token across restarts and injects `ANTIGRAVITY_LS_ADDRESS` / `ANTIGRAVITY_CSRF_TOKEN` only into child processes it spawns (hooks and agent terminals). Wiring **both `SessionStart` and `PreInvocation`** in `hooks.json` with **absolute paths** ensures `antigravity_state.json` stays up to date automatically — even when resuming an existing conversation — without manually running `--sync-env` every time.

Validate the plugin bundle with:

```sh
agy plugin validate --strict ~/.gemini/config/plugins/antigravity-gemini-mcp
```

Then reload plugins or restart Antigravity once to activate it.

## Quick Start & `.env` Configuration

No personal hostnames, paths, or secrets are hardcoded in this repository, and `.env` is gitignored.

1. **Install a verified pre-built binary from GitHub Releases** (recommended — avoids multi-gigabyte local Cargo `target/` caches):

   Download the archive for your OS/architecture from the [Releases](../../releases) page (or via `gh release download <tag>`), extract it to a local directory outside cloud-synced storage (e.g., `%LOCALAPPDATA%\antigravity-gemini-mcp\bin` on Windows or `~/.local/bin` on Linux/macOS).

2. **Copy the template and customize for your device/domain** (if cloning or running from a release folder):

   ```sh
   cp .env.example .env
   ```

   Edit `.env` with your own values (`PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `DEFAULT_CWD`, `ANTIGRAVITY_APP_DATA_DIR`, `ALLOWED_REDIRECT_URIS`). Leave `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, and `MCP_ENDPOINT_KEY` unset — they are generated automatically on first run.

3. **How `.env` is loaded and stored**:

   - If `ENV_PATH` is set (e.g., `ENV_PATH=/path/to/.env`), that file is used directly.
   - Otherwise, on first run, if `./.env` exists in the current working directory and the OS state directory does not have a `.env` yet, `./.env` is automatically imported into the private OS state directory (with restricted permissions) before generating any missing credentials.
   - You can also edit the `.env` inside your OS state directory directly at any time (the startup banner prints `Env File : <path>`):

| Platform | Default State Directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%\antigravity-gemini-mcp` |
| macOS | `$HOME/Library/Application Support/antigravity-gemini-mcp` |
| Linux / Android (Termux) | `$XDG_DATA_HOME/antigravity-gemini-mcp` or `$HOME/.local/share/antigravity-gemini-mcp` |
| iOS (embedded lib) | `$HOME/Library/Application Support/antigravity-gemini-mcp` |

See [`.env.example`](.env.example) for all supported variables (`PORT`, `HOST`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `ALLOWED_REDIRECT_URIS`, `DEFAULT_CWD`, `DATA_DIR`, `ANTIGRAVITY_APP_DATA_DIR`, `AGY_CLI_BIN`, `ENV_PATH`).

## CLI Usage

```text
antigravity-gemini-mcp [OPTIONS]
```

- **(no flags)**: starts the HTTP + OAuth 2.1 MCP server (binds `127.0.0.1:3847` plus detected Tailscale IPv4 unless `HOST` is overridden).
- `--stdio`: runs the stdio MCP bridge (for local MCP hosts such as Antigravity).
- `--sync-env`: reads `ANTIGRAVITY_LS_ADDRESS`, `ANTIGRAVITY_CSRF_TOKEN`, and optional `ANTIGRAVITY_PROJECT_ID` from the environment and persists `antigravity_state.json`.
- `--print-plugin-config`: prints a ready-to-paste `mcp_config.json` snippet populated with the current executable and platform paths.
- `-h`, `--help`: displays CLI usage.
- `-V`, `--version`: prints crate name and version.

## Build, CI & Release Verification

All testing, linting, and cross-platform builds run in **GitHub Actions** so you do not need to keep a large local `target/` directory inside the repository:

- **CI (`.github/workflows/ci.yml`)**: runs `cargo test`, `cargo test --no-default-features`, and `cargo clippy --all-targets -- -D warnings` on `windows-latest`, `ubuntu-latest`, and `macos-latest` for every push/PR to `integration`, then purges GitHub Actions caches automatically.
- **Release (`.github/workflows/release.yml`)**: triggered on `v*` tags; compiles and publishes verified release archives for Windows (`x86_64`), Linux (`x86_64`, `aarch64`), macOS (`x86_64`, `aarch64`), Android (`aarch64-linux-android`), and iOS (`aarch64-apple-ios` staticlib), then removes temporary workflow artifacts and caches.
- **Verify a build locally without compiling**: download the published release archive via `gh release download <tag>`, verify with `--version` / `--help` / `--print-plugin-config`, and deploy the binary directly.
- **Manual cache purge (if needed)**: `gh cache delete --all`.
- **Optional local compile**: if you do compile locally, set `CARGO_TARGET_DIR` to a temp directory outside cloud-synced folders (e.g., `CARGO_TARGET_DIR=/tmp/ag-mcp-target`) and remove it afterward.

## Platform Notes

### Windows, Linux & macOS

Run the downloaded release binary (or build with an external `CARGO_TARGET_DIR`):

```sh
./antigravity-gemini-mcp --print-plugin-config
```

On Windows `run_terminal_command` executes via `powershell.exe` (`-NoProfile -NonInteractive -Command`) and cleans up timed-out process trees with `taskkill`. On Linux and macOS it uses `$SHELL` (when executable) or `/bin/sh -c`.

### Android (Termux + Native Rust Library)

- **Termux CLI**: download the `aarch64-linux-android` release archive (or compile inside Termux). Shell resolution checks `$PREFIX/bin/sh`, `$SHELL`, and `/system/bin/sh`.
- **Native Android App**: link the `staticlib` / `rlib` crate and invoke `antigravity_gemini_mcp::run_server()` or `antigravity_gemini_mcp::run_stdio()` from your Tokio runtime.

### iOS

The iOS app sandbox does not allow spawning arbitrary background shell daemons or child subprocesses. On iOS:

1. **Embedded Rust library**: download the `aarch64-apple-ios-staticlib` release archive (built with `--lib --no-default-features`) containing `libantigravity_gemini_mcp.a` (file + two-way bridge + OAuth HTTP core without shell/local-RPC dependencies). If compiled with `shell`, `run_terminal_command` gracefully reports that shell execution is unsupported in the iOS sandbox.
2. **Remote MCP client**: connect iOS clients to a desktop/server instance of `antigravity-gemini-mcp` exposed over Cloudflare Tunnel (`PUBLIC_BASE_URL` / `ALLOWED_HOSTS`) or Tailscale.

## Security Architecture

- **OAuth 2.1 + PKCE (`S256`)**: enforces strict redirect URI allowlisting (exact HTTPS allowlist + loopback `127.0.0.1` / `localhost` for public PKCE clients), disables dynamic client registration (`/oauth/register` returns `403`), and binds sessions to token hashes.
- **Hashed Tokens at Rest**: access and refresh tokens in `oauth_tokens.json` are stored as SHA-256 hashes (schema v2) with refresh token rotation and family revocation on reuse detection.
- **Consent & Brute-Force Protection**: `/oauth/authorize` sets `X-Frame-Options: DENY`, strict CSP (`default-src 'none'`), `SameSite=Strict; HttpOnly` CSRF cookies, and requires `MCP_ENDPOINT_KEY`; `/oauth/authorize`, `/oauth/token`, and `/mcp` enforce per-client rate limiting (`429` + `Retry-After: 60`).
- **Filesystem & Process Safety**: private files and directories are locked down via `icacls` (Windows) or `0o700`/`0o600` (Unix), written atomically with OS file locks, and protected configuration/data directories are blocked from `read_local_file`, `write_local_file`, `list_directory`, and `cwd` traversal.

## License

[MIT](LICENSE)
