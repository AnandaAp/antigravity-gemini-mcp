# antigravity-gemini-mcp [![M8ven Score](https://m8ven.ai/badge/mcp/anandaap-antigravity-gemini-mcp-vptnym?v=59f17edceb8f87fa59d2257b74b2a2f7)](https://m8ven.ai/mcp/anandaap-antigravity-gemini-mcp-vptnym?s=readme)

Cross-platform Rust MCP (Model Context Protocol) server and two-way bridge connecting Antigravity, Gemini clients, and local workspaces over HTTP + OAuth 2.1 (PKCE) or stdio.

## Features

- **Zero external runtime dependencies**: single Rust binary (and embeddable `rlib` / `staticlib` library crate).
- **Auto-configured on first run**: generates `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, and `MCP_ENDPOINT_KEY` using the OS CSPRNG (`getrandom`) and stores them in a private platform-native directory.
- **Dynamic platform & network detection**: resolves OS-native data directories, shells, and local Tailscale IPv4 addresses automatically.
- **Pure Auto-Relay mode (`RELAY_TARGET_CLIENT`)**: run a 24/7 public hub (e.g. on a VPS) with zero local shell/file/Antigravity execution on the hub—all execution and Antigravity tools transparently relay to your designated worker client and return its native MCP response.
- **Stateless HTTP bridge identity (`as`)**: `bridge_send_message` and `bridge_read_messages` accept an optional `as` alias for stateless HTTP clients that do not persist `mcp-session-id` (endpoint stays `/mcp`).
- **Headless `agy` CLI fallback (`AGY_CLI_BIN`)**: falls back to `agy` CLI headless execution when Antigravity Desktop is closed.
- **Cargo feature gates**:
  - `default = ["shell", "antigravity"]`
  - `shell`: enables `run_terminal_command`
  - `antigravity`: enables `antigravity_*` Language Server RPC, transcript tools, and headless `agy` CLI fallback (`AGY_CLI_BIN`) when Antigravity Desktop is closed
  - `--no-default-features`: builds with file + bridge tools only (ideal for sandboxed mobile embedding)

## Exposed MCP Tools

- **Workspace & Shell:** `run_terminal_command` (`shell`), `read_local_file`, `write_local_file`, `list_directory`
- **Antigravity (`antigravity`):** `antigravity_create_conversation`, `antigravity_list_conversations`, `antigravity_get_conversation`, `antigravity_read_transcript` (auto-falls back to `agy` CLI headless when Desktop LS is offline)
- **Two-Way Multi-Client Bridge:** `bridge_list_clients`, `bridge_send_message`, `bridge_read_messages`, `bridge_set_identity`, plus legacy `bridge_send_to_antigravity` / `bridge_read_from_antigravity`. Both `bridge_send_message` and `bridge_read_messages` accept an optional `as` alias for stateless HTTP clients.

## AI-Assisted Setup & Antigravity Plugin (Claude, ChatGPT, Gemini, Antigravity)

This repository includes agent-ready bootstrap instructions in [`AGENTS.md`](AGENTS.md). After cloning, you can ask **any** AI coding agent (**Claude / Claude Code**, **ChatGPT / Codex**, **Gemini CLI / Desktop**, or **Antigravity**) to install the binary and build your Antigravity plugin automatically:

> *"Read `AGENTS.md` and `README.md`, install the latest release binary for my OS, and create + validate the Antigravity plugin bundle with auto-sync hooks."*

### What the Antigravity Plugin Contains

The plugin lives in `~/.gemini/config/plugins/antigravity-gemini-mcp/` (`%USERPROFILE%\.gemini\config\plugins\antigravity-gemini-mcp\` on Windows):

```text
antigravity-gemini-mcp/
├── plugin.json             # Plugin manifest (name, displayName, version, description, logo, suggestedPrompts)
├── README.md               # Plugin bundle overview
├── assets/
│   └── logo.svg            # Plugin icon
├── mcp_config.json         # Generated via `antigravity-gemini-mcp --print-plugin-config` (--stdio mode)
├── hooks.json              # Auto-sync hooks on `SessionStart` and `PreInvocation` (absolute paths)
├── hooks/
│   └── session-sync.js     # Persists ANTIGRAVITY_LS_ADDRESS & ANTIGRAVITY_CSRF_TOKEN atomically when changed
├── rules/
│   └── AGENTS.md           # Bridge rules, auto-sync, CI-first workflow & Plugin Self-Evolution Protocol
└── skills/
    └── antigravity-gemini-mcp/
        └── SKILL.md        # Runbook (Local Standalone / Hybrid Relay, Windows Worker, agy_cli_headless, distilled pitfalls)
```

### Why Auto-Sync Hooks Matter

Antigravity rotates its local Language Server port and CSRF token across restarts and injects `ANTIGRAVITY_LS_ADDRESS` / `ANTIGRAVITY_CSRF_TOKEN` only into child processes it spawns (hooks and agent terminals). Wiring **both `SessionStart` and `PreInvocation`** in `hooks.json` with **absolute paths** ensures `antigravity_state.json` stays up to date automatically — even when resuming an existing conversation — without manually running `--sync-env` every time.

Validate the plugin bundle with:

```sh
agy plugin validate --strict ~/.gemini/config/plugins/antigravity-gemini-mcp
```

Then reload plugins or restart Antigravity once to activate it.

## Quick Start & Deployment Modes

No personal hostnames, paths, or secrets are hardcoded in this repository, and `.env` is gitignored.

Choose the deployment mode that fits your setup (both use the exact same binary):

| Mode | When to use | `.env` setting | Behavior |
| --- | --- | --- | --- |
| **1. Local Standalone** *(Single machine, no VPS)* | You want everything running directly on your own computer (like `v1.0.1`) | Leave `RELAY_TARGET_CLIENT` **unset** | All shell, file, Antigravity, and bridge tools execute directly on your machine (expose via Cloudflare Tunnel or Tailscale). Endpoint is online while your machine is awake. |
| **2. Hybrid 24/7 Relay** *(VPS hub + local worker)* | You have a 24/7 VPS/server and want the public endpoint always reachable | Set `RELAY_TARGET_CLIENT=windows-worker` on the hub | Hub never executes local shell/file/Antigravity tools; all tool calls transparently relay to your local worker (and return a clear offline error if your computer sleeps). |

1. **Install a verified pre-built binary from GitHub Releases** (recommended — avoids multi-gigabyte local Cargo `target/` caches):

   Download the archive for your OS/architecture from the [Releases](../../releases) page (or via `gh release download <tag>`), extract it to a local directory outside cloud-synced storage (e.g., `%LOCALAPPDATA%\antigravity-gemini-mcp\bin` on Windows or `~/.local/bin` on Linux/macOS).

2. **Copy the template and customize for your device/domain** (if cloning or running from a release folder):

   ```sh
   cp .env.example .env
   ```

   Edit `.env` with your own values (`PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `DEFAULT_CWD`, `ANTIGRAVITY_APP_DATA_DIR`, `ALLOWED_REDIRECT_URIS`, `AGY_CLI_BIN`). For **Hybrid 24/7 Relay**, also set `RELAY_TARGET_CLIENT=windows-worker` (plus optional `RELAY_TIMEOUT_MS` / `RELAY_OFFLINE_STALE_SECS`) **only on the hub** (leave `RELAY_TARGET_CLIENT` unset on the worker), run any Dockerized hub with `network_mode: host` so it can bind `127.0.0.1` + Tailscale IPv4, and set `protocol: http2` in `cloudflared` if UDP/QUIC is blocked. Leave `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, and `MCP_ENDPOINT_KEY` unset — they are generated automatically on first run.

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

See [`.env.example`](.env.example) for all supported variables (`PORT`, `HOST`, `PUBLIC_BASE_URL`, `ALLOWED_HOSTS`, `ALLOWED_REDIRECT_URIS`, `DEFAULT_CWD`, `DATA_DIR`, `ANTIGRAVITY_APP_DATA_DIR`, `AGY_CLI_BIN`, `RELAY_TARGET_CLIENT`, `RELAY_TIMEOUT_MS`, `RELAY_OFFLINE_STALE_SECS`, `BRIDGE_URL`, `WORKER_ID`, `WORKER_POLL_MS`, `ENV_PATH`).

## Serving `/mcp` over HTTPS (Required by Gemini, Claude, etc.)

Remote MCP clients (such as Gemini, Claude, and other cloud connectors) require an `https://` endpoint rather than plain `http://`. Because `antigravity-gemini-mcp` listens on plain HTTP (`127.0.0.1:3847`), terminate TLS in front of it using any of the three options below and set `PUBLIC_BASE_URL=https://mcp.example.com` + `ALLOWED_HOSTS=mcp.example.com` in `.env`:

1. **Cloudflare Tunnel (Recommended — works behind NAT with no open firewall ports):**
   - Authenticate and create a named tunnel:
     ```sh
     cloudflared tunnel login
     cloudflared tunnel create my-mcp-tunnel
     cloudflared tunnel route dns my-mcp-tunnel mcp.example.com
     ```
   - Configure `~/.cloudflared/config.yml` (set `protocol: http2` if UDP/QUIC is blocked on your network):
     ```yaml
     tunnel: <TUNNEL_ID>
     credentials-file: /path/to/.cloudflared/<TUNNEL_ID>.json
     protocol: http2

     ingress:
       - hostname: mcp.example.com
         service: http://127.0.0.1:3847
       - service: http_status:404
     ```
   - Run `cloudflared tunnel --config /path/to/config.yml run` (or install it as a systemd/Windows service). Your MCP URL is `https://mcp.example.com/mcp`.

2. **Reverse Proxy with Automatic TLS (Caddy / Nginx on a VPS):**
   - Example `Caddyfile`:
     ```caddy
     mcp.example.com {
         reverse_proxy 127.0.0.1:3847
     }
     ```
   - Caddy automatically provisions a Let's Encrypt certificate and forwards `X-Forwarded-Proto` / `Host`.

3. **Tailscale Serve (Private HTTPS inside your Tailnet only):**
   - If your MCP client runs on a device inside your own Tailscale network and you do not want public internet exposure:
     ```sh
     tailscale serve --bg 3847
     ```
   - Set `PUBLIC_BASE_URL` and `ALLOWED_HOSTS` in `.env` to your `https://<node>.<tailnet>.ts.net` hostname, then restart `antigravity-gemini-mcp`.

4. **Verify your final HTTPS MCP endpoint (`https://<domain>/mcp`):**
   - Confirm health and OAuth metadata resolve over HTTPS:
     ```sh
     curl -sS https://<domain>/health
     curl -sS https://<domain>/.well-known/oauth-authorization-server
     ```
   - Use **`https://<domain>/mcp`** (e.g. `https://mcp.example.com/mcp` or `https://<node>.<tailnet>.ts.net/mcp`) as the MCP Server URL in Gemini, Claude, or any remote MCP client.

## CLI Usage

```text
antigravity-gemini-mcp [OPTIONS]
```

- **(no flags)**: starts the HTTP + OAuth 2.1 MCP server (binds `127.0.0.1:3847` plus detected Tailscale IPv4 unless `HOST` is overridden).
- `--stdio`: runs the stdio MCP bridge (for local MCP hosts such as Antigravity).
- `--worker`: runs the built-in cross-platform bridge worker (zero Node.js required; polls `BRIDGE_URL` as `WORKER_ID` — defaults to `<os>-worker` — executes tools in-process, and replies with `reply_to_id`).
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

#### Cross-Platform Worker (`--worker` / `run_worker()`) — Auto-Start 24/7

Every platform uses the **exact same Rust binary** (`antigravity-gemini-mcp --worker`, no Node.js required) and defaults `WORKER_ID` dynamically to `<os>-worker` (`windows-worker`, `linux-worker`, `macos-worker`, `android-worker`, `ios-worker`):

1. **Configure `.env`** (in your OS state dir, or `vps.env` alongside it):
   - `BRIDGE_URL=https://mcp.example.com` (or Tailscale `http://<hub-tailscale-ip>:3847` — required for iOS sandbox)
   - `BRIDGE_OAUTH_CLIENT_ID` & `BRIDGE_OAUTH_CLIENT_SECRET` (or `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET` in `vps.env`)
   - Optional: `WORKER_ID=<custom-id>`, `WORKER_POLL_MS=2500`, `AGY_CLI_BIN=<path-to-agy>`
2. **Register auto-start for your OS:**
   - **Windows (Task Scheduler, hidden on boot):**
     Create `run-hidden.vbs` in `%LOCALAPPDATA%\antigravity-gemini-mcp\`:
     ```vbscript
     Set sh = CreateObject("WScript.Shell")
     sh.CurrentDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
     cmd = "cmd.exe /c """ & sh.CurrentDirectory & "\bin\antigravity-gemini-mcp.exe"" --worker >> """ & sh.CurrentDirectory & "\logs\worker.log"" 2>&1"
     sh.Run cmd, 0, False
     ```
     Then in **Administrator PowerShell**:
     ```powershell
     $Base = "$env:LOCALAPPDATA\antigravity-gemini-mcp"
     New-Item -ItemType Directory -Force -Path "$Base\logs" | Out-Null
     $action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "`"$Base\run-hidden.vbs`"" -WorkingDirectory $Base
     $trigger = New-ScheduledTaskTrigger -AtStartup
     $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
     $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
     Register-ScheduledTask -TaskName "MCPWindowsWorker" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
     Start-ScheduledTask -TaskName "MCPWindowsWorker"
     ```
   - **Linux (`systemd` user service):**
     Create `~/.config/systemd/user/antigravity-mcp-worker.service` (`ExecStart=%h/.local/bin/antigravity-gemini-mcp --worker`, `Restart=always`, `RestartSec=5`), then run `systemctl --user enable --now antigravity-mcp-worker`.
   - **macOS (`launchd` LaunchAgent):**
     Create `~/Library/LaunchAgents/com.antigravity.mcp.worker.plist` with `ProgramArguments: ["~/.local/bin/antigravity-gemini-mcp", "--worker"]`, `RunAtLoad: true`, `KeepAlive: true`, then `launchctl load -w ~/Library/LaunchAgents/com.antigravity.mcp.worker.plist`.
   - **Android (Termux / `Termux:Boot`):**
     Install the `aarch64-linux-android` binary into `$PREFIX/bin/antigravity-gemini-mcp` and add a `~/.termux/boot/start-mcp-worker.sh` script (`termux-wake-lock; nohup antigravity-gemini-mcp --worker >> ~/.local/share/antigravity-gemini-mcp/worker.log 2>&1 &`). For native Android apps, call `antigravity_gemini_mcp::run_worker()` from your Tokio runtime.
   - **iOS (`staticlib`):**
     Link `libantigravity_gemini_mcp.a` (`aarch64-apple-ios-staticlib`, built with `--no-default-features`) and call `antigravity_gemini_mcp::run_worker()` from your app's Tokio runtime with `BRIDGE_URL` pointing to your hub over Tailscale `http://` (file + bridge tools execute inside the app sandbox).
3. **Keep Tailscale unattended** (if connecting over Tailscale): run `tailscale set --unattended` on Windows/Linux/macOS.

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
