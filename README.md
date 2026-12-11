<h1 align="center">C-Thru</h1>

<p align="center">
  <a href="https://github.com/Qaudy/c-thru-pane/releases"><img src="https://img.shields.io/badge/Version-0.5.0-111110?style=for-the-badge&labelColor=1A1A18" alt="Version 0.5.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Source%20Available-F59E0B?style=for-the-badge&labelColor=1A1A18" alt="Source Available"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%2B-3B82F6?style=for-the-badge&labelColor=1A1A18" alt="Python 3.11+"></a>
  <a href="extension/manifest.json"><img src="https://img.shields.io/badge/Extension-Manifest%20V3-10B981?style=for-the-badge&labelColor=1A1A18" alt="Manifest V3"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Zero--Trust-EF4444?style=for-the-badge&labelColor=1A1A18" alt="Zero-Trust Security"></a>
</p>

<p align="center">
  <a href="#1-install-c-thru">Install</a> · <a href="#2-install-the-browser-extension--pair">Extension</a> · <a href="#3-connect-your-agents-cthru-agents--cthru-wire">Wire Agents</a> · <a href="#side-panel-features">Features</a> · <a href="#guides--reference">Guides &amp; Reference</a>
</p>

**A security-first, non-blocking multi-agent browser companion for Chrome, Vivaldi, Brave, Edge, and Arc.** Let **Antigravity**, **Claude Code**, **Codex**, **Hermes** (and all custom profiles), and any **MCP agent** work alongside you inside your real signed-in browser—without stealing focus, hijacking your window, or running with all-or-nothing permissions.

Run the Hub locally on your laptop or remotely on a Raspberry Pi / VPS over SSH, Tailscale, or any TLS proxy (~35–60 MB RAM, ~0% idle CPU).

```mermaid
flowchart LR
  Agents["Agent CLIs & MCP Clients<br/>(Claude · Codex · Antigravity · Hermes)"]
  Hub["C-Thru Hub<br/>MCP :8766 (localhost) · WS :8765"]
  Ext["Browser Extension (MV3)<br/>Side Panel · CDP · Tab Groups"]
  Comp["Desktop Companion (optional)<br/>cthru companion (wake-only)"]

  Agents -- "MCP (stdio / HTTP)" --> Hub
  Hub -- "WS / WSS (local or Tailscale)" --> Ext
  Hub -. "Wake signal only" .-> Comp
```

---

## 1. Install C-Thru

Install the C-Thru Hub on the computer where your agents run (your laptop, desktop, Raspberry Pi, or VPS). Make sure [Git](https://git-scm.com/install/) is installed and sign in to your agent CLI(s) once in a terminal.

**Linux, macOS, WSL2:**
```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.sh | sh
```
Open a new terminal (inside your distro for WSL2), then start the Hub:
```bash
cthru serve
```

**Native Windows (PowerShell):**
```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.ps1)
```
The installer uses `uv` to install `cthru` and updates your user PATH (it does not start the Hub or configure autostart). Open a new PowerShell window, then run:
```powershell
cthru serve
```
Leave that window open while using C-Thru, or set up [Native Windows logon startup](#native-windows-task-scheduler).

<details>
<summary>Or install directly with <code>uv</code></summary>

```sh
uv tool install --upgrade --from "git+https://github.com/Qaudy/c-thru-pane.git" c-thru-pane && uv tool update-shell
```

</details>

---

## 2. Install the Browser Extension & Pair

### Load the extension zip

1. Download **`c-thru-extension.zip`** from [GitHub Releases](https://github.com/Qaudy/c-thru-pane/releases) and unzip it somewhere permanent (don't delete the unzipped folder).
2. Open your browser's extensions page (`chrome://extensions`, `brave://extensions`, `vivaldi://extensions`, `edge://extensions`, or `arc://extensions`).
3. Turn on **Developer mode**, click **Load unpacked**, and select the unzipped folder containing `manifest.json`.

### Pair & connect

1. On the Hub machine (in a second terminal while `cthru serve` is running), generate a one-time pairing token for this browser (pick any device name, e.g. `my-browser`, `work-brave`, `home-vivaldi`):
   ```sh
   cthru pair my-browser --label "My Browser"
   ```
2. Open **C-Thru** from your browser's Extensions menu, click **Settings** (gear icon), and enter your **Hub WebSocket URL**:
   - **Same computer:** click **Use localhost** (`ws://127.0.0.1:8765/ws`).
   - **Remote Pi / VPS:** expose port `8765` over Tailscale Serve, an SSH tunnel, or a TLS proxy—see [Remote Connections](#local-vs-remote-connections).
3. Enter the same **Device Name** (`my-browser`), paste the pairing token, and click **Save & Connect**. Confirm the status shows **Connected**.

> [!NOTE]
> `ws://` is allowed **only** on loopback (`127.0.0.1`, `localhost`, `[::1]`). Any remote hostname requires `wss://`. Only port `8765` should ever be exposed; port `8766` stays strictly local.

---

## 3. Connect Your Agents (`cthru agents` & `cthru wire`)

Your browser is now connected to the Hub, but your AI agents still need to know C-Thru's browser tools exist. Two commands handle that:

### `cthru agents` — see what C-Thru found

```bash
cthru agents
```

**What it does & why run it:** Scans your machine for installed agent CLIs (`agy`, `claude`, `codex`, `hermes`), any Hermes profiles in `~/.hermes/profiles/*`, and custom entries in `~/.cthru/agents.json`. Run it first to confirm C-Thru sees the exact agents and profiles you want to use before wiring them.

### `cthru wire` — give your agents browser tools

```bash
cthru wire --dry-run   # preview what will be edited without changing any files
cthru wire             # wire all detected agents & Hermes profiles
```

**What it does & why run it:** Without `cthru wire`, an agent can chat in the side panel but has no MCP connection to read or control your attached tabs. `cthru wire` safely adds a `c-thru-pane` MCP server entry (using `cthru stdio --agent <id>`) and mints a dedicated per-agent bound token (`ctmcp_...`) so each agent can only access **its own** tab group. It always creates a `.bak` backup before editing any config and leaves all your other settings untouched:

| Agent | Config file updated by `cthru wire` |
| :--- | :--- |
| **Antigravity (`agy`)** | `~/.gemini/config/mcp_config.json` |
| **Claude Code (`claude`)** | `~/.claude.json` |
| **Codex (`codex`)** | `~/.codex/config.toml` |
| **Hermes (`hermes`)** | `~/.hermes/config.yaml` & `~/.hermes/profiles/<profile>/config.yaml` |

You can also wire a single agent (`cthru wire --agent antigravity`), use localhost HTTP instead of stdio (`cthru wire --http`), or print a ready-to-paste snippet for any custom MCP client (`cthru config-snippets --agent my-bot`).

### Try your first message

1. Pick an agent at the top of the C-Thru side panel and set **Safety Mode** to **Read-Only** in Settings.
2. Open [example.com](https://example.com/), click **+** next to the message box to attach the tab.
3. Ask: **What's the heading on the tab I attached?** You should get back *"Example Domain."*

---

## Side Panel Features

- **See-through, non-blocking automation:** Every click, keystroke, scroll, DOM read, and screenshot runs over per-tab background CDP (`chrome.debugger`)—never stealing focus or switching your active tab.
- **Live per-agent overlays & tab groups:** Each agent gets its own color-coded tab group and a non-interactive (`pointer-events: none`) closed Shadow DOM overlay with a gliding cursor, soft tab border, and top-center working notch with a **Stop** button. Agents can only see tabs you explicitly attach to their group.
- **Element picker:** Click the crosshair icon in the composer to point at any element on the page and attach its DOM context directly to your prompt.
- **Per-agent model selector:** Switch models per agent directly from the composer bar without editing CLI configs.
- **Local files & PDFs:** Attach local `file://` tabs or PDFs (local or web)—C-Thru extracts full PDF text inside the extension via bundled PDF.js while keeping agent navigation and JS execution blocked on local files. *(Enable "Allow access to file URLs" on C-Thru in `chrome://extensions` for local files.)*
- **Terminal-to-browser messaging (`chat_post`):** Agents running in your terminal can post updates directly into the side panel and trigger native desktop notifications when the panel is closed.
- **Persistent sessions:** Chat transcripts and CLI/API session IDs persist on the Hub across browser reloads and Hub restarts.

---

## Guides & Reference

Jump straight to any topic below:

| Topic | What it covers |
| :--- | :--- |
| **[Hermes Gateway API Setup](#hermes-gateway-api-setup)** | Fast streaming over Hermes Gateway (`127.0.0.1:8642`), `cli` vs `auto` vs `api` modes, profile routing & `agents.json` overrides |
| **[Running & Deployment](#running--deployment)** | Local vs. Remote connections (Tailscale Serve, SSH tunnel, Caddy/Nginx/Cloudflare Tunnel) |
| **[Linux Startup (`systemd --user`)](#linux--raspberry-pi-systemd---user)** | Run C-Thru 24/7 on Linux or a headless Raspberry Pi with `cthru install-service` + linger |
| **[macOS Startup (`launchd`)](#macos-launchd-launchagent)** | Auto-start `cthru serve` at login on macOS with a user LaunchAgent |
| **[Windows Startup (Task Scheduler)](#native-windows-task-scheduler)** | Auto-start `cthru serve` at logon on native Windows + WSL2 notes |
| **[Wake a Closed Browser (`cthru companion`)](#wake-a-closed-browser-cthru-companion)** | Let agents launch a closed browser locally or remotely with zero open ports or SSH |
| **[Security & Safety Modes](#security--safety-modes)** | Work Strict, Home Balanced, Read-Only, tab opt-in, redaction, and [SECURITY.md](SECURITY.md) |
| **[Troubleshooting](#troubleshooting)** | Fixes for offline status, missing agents, Codex Git workspace, Hermes CLI, and `file://` tabs |
| **[CLI Reference & MCP Toolset](#cli-reference)** | Every `cthru` command, all 23 MCP browser tools, requirements, updating, uninstalling & dev setup |

---

## Hermes Gateway API Setup

Side-panel chat with **Hermes** and all `~/.hermes/profiles/*` agents supports three transport modes:

| Mode | How it works | Speed | Best for |
| :--- | :--- | :--- | :--- |
| **`cli`** *(default)* | Spawns `hermes [-p <profile>] chat --format stream-json --source cli --oneshot --query-file -` and pipes your prompt over **`stdin`** (never on `argv`). | ~2–5s cold start per turn | Zero-config setups with no gateway running |
| **`auto`** *(recommended with Gateway)* | Streams directly from your running Hermes Gateway API; falls back cleanly to `cli` if the API is unreachable before connecting. | Instant first token (~50ms) | Best of both worlds — fast when gateway is up, resilient when stopped |
| **`api`** | Always streams from the Hermes Gateway HTTP API (fails fast if unreachable). | Instant first token (~50ms) | Always-on Hermes Gateway setups |

Modern Hermes runs a single local API server on `http://127.0.0.1:8642` and routes each profile by path prefix (check with `hermes gateway status`):
- Default Hermes → `http://127.0.0.1:8642/v1/chat/completions`
- Named profiles → `http://127.0.0.1:8642/p/<profile>/v1/chat/completions` (e.g. `/p/ivy/v1`, `/p/athena/v1`)

Pass only the base URL (`http://127.0.0.1:8642`) — C-Thru appends `/p/<profile>/v1/chat/completions` automatically and maintains per-device conversation continuity via `X-Session-Id`:

```bash
# Recommended: use persistent Gateway API when running, fall back to CLI if stopped
cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642

# If your Gateway requires a Bearer token, pass the env var NAME (not the raw key)
CTHRU_HERMES_API_KEY="sk-..." cthru serve \
  --hermes-transport auto \
  --hermes-api-url http://127.0.0.1:8642 \
  --hermes-api-key-env CTHRU_HERMES_API_KEY
```

Supported environment variables: `CTHRU_HERMES_TRANSPORT` (`cli` | `auto` | `api`), `CTHRU_HERMES_API_URL` (default `http://127.0.0.1:8642`), `CTHRU_HERMES_API_KEY_ENV`, and `CTHRU_HERMES_API_KEY`.

<details>
<summary>Per-agent overrides &amp; display names in <code>~/.cthru/agents.json</code></summary>

Per-agent entries override global `cthru serve` flags — useful to rename your default Hermes profile, enable API mode for specific profiles only, or point a standalone profile at its own port:

```json
{
  "hermes": {
    "name": "Argo"
  },
  "ivy": {
    "transport": "api",
    "api_url": "http://127.0.0.1:8642/p/ivy/v1",
    "api_key_env": "HERMES_IVY_API_KEY",
    "api_model": "hermes-agent"
  },
  "standalone-bot": {
    "adapter": "hermes",
    "transport": "api",
    "api_url": "http://127.0.0.1:8643/v1"
  }
}
```

> [!NOTE]
> **Auth & loopback safety:** Hermes API URLs are restricted to loopback (`127.0.0.1`, `localhost`, `::1`) by default and reject embedded credentials. For loopback URLs, C-Thru automatically reads `API_SERVER_KEY` from `~/.hermes/profiles/<profile>/.env` (falling back to `~/.hermes/.env`) when no explicit key env var is set. Passing `--allow-remote-hermes-api` (or `"allow_remote_api": true` per agent) allows remote hosts **only over `https://`** and never auto-reads local `.env` files. Plaintext secrets are never accepted in `agents.json`.

</details>

---

## Running & Deployment

### Local vs. Remote Connections

| Setup | How to connect | Hub WebSocket URL |
| :--- | :--- | :--- |
| **Local (same machine)** | No tunnel or TLS needed—connect directly on loopback. | `ws://127.0.0.1:8765/ws` |
| **Remote via Tailscale Serve *(recommended)*** | On the Hub host, run `tailscale serve --bg --https=8765 http://127.0.0.1:8765`. | `wss://<host>.<tailnet>.ts.net:8765/ws` |
| **Remote via SSH tunnel** | On your browser machine, run `ssh -N -L 8765:127.0.0.1:8765 user@your-server`. | `ws://127.0.0.1:8765/ws` |
| **Remote via Caddy / Nginx / Cloudflare Tunnel** | Proxy `https://your-host.example` → `http://127.0.0.1:8765` with WebSocket upgrade enabled. | `wss://your-host.example/ws` |

> [!IMPORTANT]
> Only port `8765` (`/ws` and `/companion`) should ever be tunneled or proxied. Port `8766` (`/mcp` and `/internal/*`) is strictly bound to `127.0.0.1`.

### Linux & Raspberry Pi (`systemd --user`)

Generate and enable a user service for your installed Hub:

```bash
cthru install-service              # writes ~/.config/systemd/user/c-thru-pane.service (use --dry-run to preview)
systemctl --user daemon-reload
systemctl --user enable --now c-thru-pane
sudo loginctl enable-linger "$USER" # required on headless Pi / Linux so the Hub starts at boot without login
```

**Reboot verification:** reboot without logging in, then confirm your browser extension reconnects automatically (or SSH in and run `cthru doctor`).

<details>
<summary>Customizing paths, timeouts &amp; storage locations</summary>

If you use a custom checkout or `uv` path, override it with `systemctl --user edit c-thru-pane`:

```ini
[Service]
WorkingDirectory=/path/to/c-thru-pane
ExecStart=
ExecStart=/path/to/cthru serve
```

Side-panel chat turns default to a **180s** idle timeout and **900s** wall-clock timeout:

```bash
cthru serve --chat-idle-timeout 180 --chat-wall-timeout 900
```

Hub state lives in `~/.cthru` (`0700` dir, `0600` files; legacy `~/.config/c-thru-pane` installs remain supported automatically), including `workspaces/<device_id>/<agent_id>` and Hub-persisted transcripts under `chats/`.

</details>

### macOS (`launchd` LaunchAgent)

`cthru install-service` is Linux-only (`systemd --user`). On macOS, run `cthru serve` at login with a user LaunchAgent. Stop any foreground `cthru serve` with Ctrl+C first, then run:

```bash
CTHRU_BIN="$(command -v cthru)"
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
cat > "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.cthrupane.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>${CTHRU_BIN}</string>
    <string>serve</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${HOME}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>${HOME}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${HOME}/Library/Logs/c-thru-pane.log</string>
  <key>StandardErrorPath</key>
  <string>${HOME}/Library/Logs/c-thru-pane.log</string>
</dict>
</plist>
EOF
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist"
```

Verify with `cthru doctor` and `cthru status` (logs are written to `~/Library/Logs/c-thru-pane.log`).

**Stop or remove:**
```bash
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist"
rm -f "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist"
```

### Native Windows (Task Scheduler)

C-Thru does not install a native Windows service. `cthru install-service` writes a Linux `systemd --user` unit; `cthru companion install-startup` starts the browser wake helper, not the Hub. On native Windows, use [Task Scheduler](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask) to run `cthru serve` **when you sign in**, not at boot before anyone signs in.

After [installing C-Thru](#1-install-c-thru), open a fresh, **non-elevated Windows PowerShell** window as the same Windows user who installed `cthru` and signed in to the agent CLIs. Stop any foreground `cthru serve` with Ctrl+C before starting the task so the two Hub instances don't compete for the same ports.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $cthru = (Get-Command cthru.exe -CommandType Application).Path
    $action = New-ScheduledTaskAction -Execute $cthru -Argument 'serve' -WorkingDirectory $env:USERPROFILE
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -Action $action `
        -Trigger $trigger -Principal $principal -Settings $settings
}
```

The task runs at standard privileges as your signed-in user, not as `SYSTEM`, and stores no password. It uses the same user config (`%USERPROFILE%\.cthru`, or an existing legacy config) and can use the agent sign-ins saved under that account. It launches `cthru.exe` directly, so it does not load your PowerShell profile or inherit variables set only in your terminal. If your setup needs a custom `CTHRU_HOME` or agent PATH entries, make them available in your Windows user environment and sign out and back in. Don't put tokens or passwords in task arguments.

**Start now and verify:** Run the first line to start the task without signing out, give it a moment, then run the remaining checks:

```powershell
Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' | Select-Object TaskName, State
Get-ScheduledTaskInfo -TaskName 'C-Thru Hub' -TaskPath '\' | Select-Object LastRunTime, LastTaskResult
cthru doctor
cthru status
```

Look for task state `Running` and `PASS` for `hub_ws` and `hub_internal` in `cthru doctor`. If your extension is paired and open, it should show **Connected** and appear in `cthru status`. To test autostart, sign out and back in, then repeat the checks **without** `Start-ScheduledTask`. If the task exits, check `LastTaskResult` and run `cthru serve` in the foreground to see the startup error.

The default listeners stay on loopback (`ws://127.0.0.1:8765/ws` and `http://127.0.0.1:8766/mcp`). No inbound firewall rule is needed; never expose port `8766`.

**Stop or remove:** The first command stops the current run while leaving autostart enabled; run the second as well to remove autostart (confirm when prompted). Neither deletes Hub config, pairing tokens, or agent credentials.

```powershell
Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Unregister-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
```

**Using WSL2 instead?** If `cthru` and your agents live inside a WSL2 distro, install and run the Hub there using the Linux commands and Linux user config. Use the systemd unit only if [systemd is enabled in that distro](https://learn.microsoft.com/en-us/windows/wsl/systemd). The unit does not start WSL at Windows boot or keep the distro alive; the Task Scheduler setup above is for a native Windows `cthru.exe` install.

---

## Wake a Closed Browser (`cthru companion`)

By default, an agent can only interact with a browser that is already open. To let agents **wake a closed browser** (locally or remotely over Tailscale—with zero open ports, zero SSH, and no admin rights), run `cthru companion` inside your desktop login session on the browser machine.

**1. Pair a companion on the Hub** (binds a wake-only `ctc_` token to an existing paired browser device):
```bash
cthru companion pair home-pc --device my-browser
```

**2. Run the companion on the browser machine** (Windows, macOS, or Linux):
```bash
cthru companion run \
  --hub-url wss://<your-hub>/companion \
  --id home-pc \
  --token <ctc_token> \
  --browser chrome \
  --mode auto \
  --save
```
- Supported `--browser` values: `chrome`, `vivaldi`, `brave`, `edge`, `chromium` (auto-detected locally).
- **Consent modes:** `--mode ask` *(default)* shows a native OS prompt before launching; `--mode auto` opens the browser immediately (handy when you're away from home).
- Use `ws://127.0.0.1:8765/companion` on the same machine; remote hosts require `wss://`.
- With `--save`, settings are stored privately (`0600`) in `~/.cthru/companion.json`, so later runs are just `cthru companion run`.

**3. Auto-start at login** (Windows Registry Run key, macOS LaunchAgent, or Linux `systemd --user`):
```bash
cthru companion install-startup --dry-run   # preview
cthru companion install-startup             # install
```

Once connected, `browsers_list` reports online companions and agents can call `browser_wake` to launch your browser. After launch, the extension auto-connects and all normal tab opt-in, blocklist, and approval rules still apply.

> [!NOTE]
> **Zero-trust wake boundary:** Companion tokens (`ctc_`) are rejected on `/ws` and `/mcp`. The Hub can only send `{"type": "wake", "browser": "<allowlisted-id>"}`—never a command line, executable path, URL, or flags. Launches are deduplicated and rate-limited on both the Hub and desktop.

---

## Security & Safety Modes

Every mode enforces hard blocks on browser internals (`chrome://`, `vivaldi://`, `edge://`, `brave://`), password managers, and fail-closed pixel redaction on screenshots.

| Mode | Reads & Scrolls | Clicks, Typing & Forms | Navigation | `javascript_eval` | Best for |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Work Strict** *(default)* | Auto | Prompt every action | Prompt every action | Disabled | Work machines & sensitive browsers |
| **Home Balanced** | Auto | Prompt once per domain/session | Cross-origin prompts | Always prompts | Daily personal browsing |
| **Read-Only** | Auto | Blocked | Blocked | Blocked | Safe inspection & summarization |

- **Strict tab opt-in:** Agents only see and act on tabs you explicitly attach to their tab group; unattached tabs and unapproved popups are invisible to them.
- **Local `file://` safety:** You can manually attach local `file://` tabs or PDFs for reading, while agent-initiated `navigate`, `tabs_create`, and `javascript_eval` remain hard-blocked on `file://`.
- **Fail-closed redaction & sensitive fields:** Password, payment, and OTP fields always require explicit confirmation (or are blocked), and screenshots black out password/payment inputs and cross-origin iframes (failing closed if redaction cannot be computed).
- **Per-agent tokens & emergency controls:** Strict per-agent bound MCP tokens (`ctmcp_`) are enforced by default (`--allow-legacy-shared-token` for legacy migration), all browser-dispatched outputs are wrapped in untrusted-content frames, and a one-click Kill Switch + rate limits protect your browser.

See [SECURITY.md](SECURITY.md) for the full threat model and security architecture.

---

## Troubleshooting

| What you see | What to check |
| :--- | :--- |
| **Offline** or **Disconnected** | Run `cthru doctor` on the Hub machine. Verify `cthru serve` is running, the Hub URL is right, and the device name and token came from the same `cthru pair`. Run `cthru status` to see connected browsers. |
| **Agent missing or not signed in** | Run `cthru agents` on the Hub machine. Sign in to the agent CLI there as the same OS user running the Hub. |
| **Agent replies without browser tools** | Run `cthru wire` on the Hub machine (or `cthru wire --agent <name>`), then start a fresh chat turn. |
| **401 Unauthorized after upgrading to v0.4.7+** | Strict per-agent MCP tokens are now enforced by default. Run `cthru wire` to update agent configs to per-agent tokens (or pass `--allow-legacy-shared-token` to `cthru serve` while migrating). |
| **Codex says "Not inside a trusted directory"** | If the error mentions `--skip-git-repo-check`, initialise Git **only inside that agent's C-Thru workspace** after the first turn creates it: `git -C "$HOME/.cthru/workspaces/my-browser/codex" init` (replace `my-browser` with your device ID). Do not enable global trust or disable sandboxing. |
| **Hermes fails in CLI mode / unavailable session source** | Update the Hub (`cthru update`) and restart it; current C-Thru uses `--source cli`. Test `hermes --version` and a direct `hermes chat` as the same OS user on the Hub machine. |
| **Local `file://` tab won't read** | Open `chrome://extensions`, click **Details** on **C-Thru**, and enable **Allow access to file URLs**, then reload the tab. |

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `cthru serve` | Run the WS Gateway (`:8765`) + localhost MCP Server (`:8766`) |
| `cthru pair <device>` | Pair a new browser device and print its one-time 256-bit token |
| `cthru devices` | List paired devices, permissions, and persisted `last_seen` timestamps |
| `cthru status` | Show live connected devices, attached tabs, and active Hub state |
| `cthru doctor [--json]` | Run non-destructive config, Hub, paired-device, systemd linger, Tailscale, and Hermes API diagnostics |
| `cthru update [--dry-run]` | Update C-Thru Hub to the latest version and restart `c-thru-pane.service` if active |
| `cthru install-service` | Write a Linux `systemd --user` unit (`--dry-run` to preview); for Windows, see [Native Windows (Task Scheduler)](#native-windows-task-scheduler) |
| `cthru revoke <device>` | Immediately revoke a device token and disconnect its live socket |
| `cthru companion pair <id> --device <dev>` | Pair a wake-only desktop companion (`ctc_` token) for a browser device (`list`, `revoke`, `run`, `install-startup`) |
| `cthru agents` | List auto-discovered CLIs, Hermes profiles, and custom agents |
| `cthru wire [--dry-run]` | Wire `c-thru-pane` into detected Antigravity/Claude/Codex/Hermes MCP configs (with per-agent `ctmcp_` tokens) |
| `cthru mcp-token [agent]` | Inspect, rotate (`--rotate`), revoke (`--revoke`), or list (`--list`) per-agent MCP tokens |
| `cthru config-snippets` | Print ready-to-paste MCP configs for any agent slug |
| `cthru stdio --agent <id>` | Bridge an MCP `stdio` client to the local Hub |

<details>
<summary>View all 23 browser automation tools exposed over MCP</summary>

| Category | Tools |
| :--- | :--- |
| **Discovery, Wake & Chat** | `browsers_list`, `browser_wake` *(wake a closed browser via `cthru companion`)*, `chat_post` *(post to the side panel + desktop notification)* |
| **Tabs** | `tabs_context` *(supports `create_if_empty=true`)*, `tabs_create`, `tabs_close` |
| **Reading & Vision** | `read_page` *(open Shadow DOM + `ref` drill-down + `viewport_only`)*, `get_page_text` *(supports PDFs via bundled PDF.js)*, `find_elements`, `screenshot`, `zoom_screenshot` |
| **Interaction** | `click`, `hover`, `drag`, `type_text`, `press_key`, `scroll`, `form_input`, `navigate`, `wait` |
| **Diagnostics & Scripting** | `read_console_messages`, `read_network_requests`, `javascript_eval` *(opt-in)* |

</details>

<details>
<summary>Requirements, updating, uninstalling &amp; development</summary>

### Requirements & Dependencies

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Python** | `3.11+` | Managed automatically if you use `uv`. |
| **Package manager** | [`uv`](https://docs.astral.sh/uv/) *(recommended)* or `pip` | `uv` installs Python + locked deps in seconds. |
| **Runtime Python deps** | `aiohttp>=3.10,<4` | Single runtime dependency — lightweight and fast. |
| **Browser** | Chrome, Vivaldi, Brave, Edge, or Arc | Zero-build Manifest V3 extension — no Node.js or build step required. |
| **Agent CLIs** *(optional)* | `agy`, `claude`, `codex`, `hermes`, or any MCP client | Auto-discovered if installed; MCP works with any external client. |
| **Remote transport** *(optional)* | Tailscale Serve, SSH, Caddy, Nginx, or Cloudflare Tunnel | Only needed if the Hub and browser are on different machines. |
| **Dev / Tests** *(optional)* | `pytest`, `pytest-asyncio`, Node.js `22+` | Node.js is only needed to run `tests/test_extension_policy.mjs`. |

### Updating

```bash
cthru update
```
Pulls/upgrades the Hub, restarts `c-thru-pane.service` on Linux if active, and only prompts you to reload the browser extension when extension files changed.

### Uninstalling

**Linux, macOS, WSL2:**
```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.sh | sh
```

**Windows (PowerShell):** *(Stop and unregister the [Hub logon task](#native-windows-task-scheduler) first.)*
```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.ps1)
```

Removes the Linux `systemd --user` service, `c-thru-pane` / `c_thru_pane` MCP entries from Claude/Codex/Hermes configs, `cthru`, and `~/.cthru` (plus legacy `~/.config/c-thru-pane`). If you wired Antigravity, also run `agy mcp remove c-thru-pane`. Finally, click **Remove** on **C-Thru** in `chrome://extensions`.

### Development & Contributing

Contributions, bug reports, and Pull Requests are welcome! By submitting a PR, you agree to the contributor grant in [LICENSE](LICENSE). See [DESIGN.md](DESIGN.md) and [SECURITY.md](SECURITY.md).

```bash
git clone https://github.com/Qaudy/c-thru-pane.git
cd c-thru-pane
uv sync --extra dev
uv run --offline pytest -q
node tests/test_extension_policy.mjs
```

</details>

---

## License

**Source-Available — All Rights Reserved** © 2026 Qaudy. Free for **personal, non-commercial use** and Pull Requests back to this repository. Commercial use, redistribution, and competing forks/republishing are prohibited without a commercial license. See [LICENSE](LICENSE) for full terms.
