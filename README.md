<h1 align="center">C-Thru</h1>

<p align="center">
  <a href="https://github.com/Qaudy/c-thru-pane/releases"><img src="https://img.shields.io/badge/Version-0.4.6-111110?style=for-the-badge&labelColor=1A1A18" alt="Version 0.4.6"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Source%20Available-F59E0B?style=for-the-badge&labelColor=1A1A18" alt="Source Available"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%2B-3B82F6?style=for-the-badge&labelColor=1A1A18" alt="Python 3.11+"></a>
  <a href="extension/manifest.json"><img src="https://img.shields.io/badge/Extension-Manifest%20V3-10B981?style=for-the-badge&labelColor=1A1A18" alt="Manifest V3"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Zero--Trust-EF4444?style=for-the-badge&labelColor=1A1A18" alt="Zero-Trust Security"></a>
</p>

<p align="center">
  <a href="#quick-install">Quick Install</a> · <a href="#quick-start">Quick Start</a> · <a href="#first-run-troubleshooting">Troubleshooting</a> · <a href="#wake-a-closed-browser-cthru-companion">Companion Wake</a> · <a href="#hermes-transport-cli-stdin-vs-persistent-gateway-api">Hermes Setup</a> · <a href="#safety-modes">Safety Modes</a> · <a href="#mcp-toolset">MCP Tools</a> · <a href="#cli-reference">CLI</a> · <a href="SECURITY.md">Security</a>
</p>

**A security-first, non-blocking multi-agent browser companion for Chrome, Vivaldi, Brave, Edge, and Arc.** Let **Hermes** (and all custom profiles), **Claude Code**, **Codex**, **Antigravity**, and any **MCP agent** work alongside you inside your real signed-in browser—without ever stealing focus, hijacking your window, or running with all-or-nothing permissions.

Run the Hub locally on your laptop or remotely on a Raspberry Pi / VPS over SSH, Tailscale, or any TLS proxy (~35–60 MB RAM, ~0% idle CPU).

<table>
<tr><td><b>See-through &amp; non-blocking</b></td><td>Every click, keystroke, scroll, DOM read, and screenshot runs over per-tab background CDP (<code>chrome.debugger</code>)—never stealing focus or switching your active tab.</td></tr>
<tr><td><b>Live per-agent cursors</b></td><td>Each agent gets its own color-coded tab group and a closed Shadow DOM overlay (<code>pointer-events: none</code>) with a gliding cursor, soft tab border, and top-center working notch with a <b>Stop</b> button—while your own clicks pass straight through.</td></tr>
<tr><td><b>Every agent, one side panel</b></td><td>Auto-discovers <code>hermes</code>, <code>~/.hermes/profiles/*</code>, <code>claude</code>, <code>codex</code>, and <code>agy</code>, plus any external MCP client. Pick page elements to attach to prompts, or let terminal agents message you directly via <code>chat_post</code>.</td></tr>
<tr><td><b>Native Hermes Gateway &amp; CLI</b></td><td>Streams directly from your running Hermes Gateway API (<code>127.0.0.1:8642/p/&lt;profile&gt;/v1</code> with automatic loopback <code>API_SERVER_KEY</code> discovery) or falls back cleanly to CLI <code>stdin</code> (<code>--query-file -</code>).</td></tr>
<tr><td><b>Reactive &amp; remote-ready</b></td><td>Auto-connects on browser launch with a 25s keepalive heartbeat, native desktop approval notifications when the panel is closed, and Hub-persisted chat history (per-browser or shared across home &amp; work browsers).</td></tr>
<tr><td><b>Zero-trust by default</b></td><td>Strict per-agent tab opt-in, CDP isolated-world DOM probes, fail-closed pixel redaction on screenshots (passwords, payment fields, cross-origin iframes), per-agent bound MCP tokens, a Kill Switch, and a 30 actions/min circuit breaker.</td></tr>
</table>

---

## Quick Install

Install C-Thru on the computer where your agents run (your laptop, desktop, Raspberry Pi, or VPS). Make sure [Git](https://git-scm.com/install/) is installed and sign in to your agent once in a terminal.

### Linux, macOS, WSL2

```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.sh | sh
```

Open a new terminal (inside your distro for WSL2), then run `cthru serve` to start the Hub. For Linux background startup, see [the systemd setup](#remote-browsers-and-an-always-on-pi).

### Native Windows (PowerShell)

```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.ps1)
```

The installer uses `uv` to install `cthru` and updates your user PATH; it does not start the Hub or configure autostart. Open a new PowerShell window, then run:

```powershell
cthru serve
```

Leave that window open while using the Hub, or press Ctrl+C and switch to [Windows logon startup](#start-the-hub-at-logon-on-native-windows).

<details>
<summary>Or install directly with <code>uv</code></summary>

```sh
uv tool install --upgrade --from "git+https://github.com/Qaudy/c-thru-pane.git" c-thru-pane && uv tool update-shell
```

</details>

---

## Quick Start

### 1. Start the Hub and pair your browser

On the Hub machine, start the Hub (`cthru serve` in a terminal, unless it's already running via your platform's startup setup), then generate a pairing token in another terminal (pick any device name you like, e.g. `my-chrome`, `work-brave`, `mac-arc`, or `home-vivaldi`):

```sh
cthru pair my-browser --label "My Browser"
```

### 2. Load the extension & connect (Local or Remote)

1. Download and unzip `c-thru-extension.zip` from [GitHub Releases](https://github.com/Qaudy/c-thru-pane/releases).
2. Open your browser's extensions page (`chrome://extensions`, `brave://extensions`, `vivaldi://extensions`, `edge://extensions`, or `arc://extensions`), enable **Developer mode**, click **Load unpacked**, and select the unzipped folder containing `manifest.json`.
3. Open **C-Thru** from your browser's Extensions menu, click **Settings** (gear icon), and enter your **Hub WebSocket URL** based on where the Hub is running:

   **Option A — Local (same computer):**
   - Click **Use localhost** (`ws://127.0.0.1:8765/ws`).

   **Option B — Remote (Raspberry Pi / VPS / another machine):**
   - **Tailscale Serve *(recommended)*:** On the Hub machine, expose port `8765`:
     ```sh
     tailscale serve --bg --https=8765 http://127.0.0.1:8765
     ```
     Then enter `wss://<your-host>.<your-tailnet>.ts.net:8765/ws` in C-Thru's **Hub WebSocket URL**.
   - **SSH tunnel:** On your browser computer, run:
     ```sh
     ssh -N -L 8765:127.0.0.1:8765 user@your-server
     ```
     Then click **Use localhost** (`ws://127.0.0.1:8765/ws`).
   - **Caddy / Nginx / Cloudflare Tunnel:** Proxy `https://your-host.example` → `http://127.0.0.1:8765` (with WebSocket upgrade enabled), then enter `wss://your-host.example/ws`.

4. Enter the same **Device Name** you paired in Step 1 (e.g. `my-browser`), paste the pairing token (keep it private), and click **Save & Connect**. Check that the extension says **Connected**.

> [!NOTE]
> `ws://` is allowed **only** on loopback (`127.0.0.1`, `localhost`, `[::1]`). Any remote hostname requires `wss://`. Only port `8765` should ever be exposed; port `8766` stays strictly local.

### 3. Try one message

1. Choose your agent at the top of the C-Thru panel and select **Read-Only** in settings.
2. Open [example.com](https://example.com/). Click **+** next to the C-Thru message box and attach that tab.
3. Ask: **What’s the heading on the tab I attached?** You should see “Example Domain.” If the agent can reply but has no browser tools, see [Connect your agent's browser tools](#connect-your-agents-browser-tools).

### Common commands at a glance

```bash
cthru serve              # Start the Hub (WS gateway :8765 + local MCP :8766)
cthru pair my-browser    # Generate a one-time pairing token for a browser
cthru doctor             # Diagnose Hub, config, service, tunnel, and Hermes API
cthru status             # Show live connected browsers and attached tabs
cthru agents             # List auto-discovered CLIs and Hermes profiles
cthru wire               # Wire C-Thru MCP tools into detected agent configs
cthru update             # Update C-Thru Hub (auto-restart applies to the Linux service)
cthru install-service    # Write a systemd --user unit (Linux / Pi only)
```

## First-run troubleshooting

| What you see | What to check |
| --- | --- |
| **Offline** or **Disconnected** | On the Hub computer, run `cthru doctor`. Make sure `cthru serve` is still running, the Hub URL is correct, and the device name and pairing token came from the same pairing. Use `cthru status` to see connected browsers. |
| **Agent missing or not signed in** | Run `cthru agents` on the Hub computer. Sign in to the agent there as the same OS user that runs the Hub. The browser computer may be a different machine. |
| **Codex says “Not inside a trusted directory”** | If the error also mentions `--skip-git-repo-check`, [see the Codex workspace fix](#codex-workspace-is-not-a-git-repository). Do not enable global trust or disable sandboxing. |
| **Hermes reports an unavailable session source** | Install the current Hub version using the Quick Install above, then restart it. Current C-Thru uses `cli` as the Hermes CLI session source. For a first setup, start the Hub with `cthru serve --hermes-transport cli` rather than adding a Gateway. A per-agent transport in `agents.json` overrides this flag. |

### Codex workspace is not a Git repository

C-Thru runs Codex in a separate folder for each paired browser and agent, not in the folder where you cloned C-Thru. If Codex's message mentions `--skip-git-repo-check`, it's checking for a Git repository. After the failed turn has created its folder, initialise Git **only in that existing C-Thru workspace**, on the Hub as the user who runs it. For the example browser pairing above and the standard Codex agent, run:

```bash
git -C "$HOME/.cthru/workspaces/my-browser/codex" init
```

Replace `my-browser` and `codex` with the exact device and agent IDs if you used different names. Use the actual config directory if you customised it. This creates local Git metadata only; it does not publish anything or change Codex trust settings. Try the chat again. If it still fails, keep the exact error and `codex --version`: a separate trust or policy message needs a different fix.

### Hermes still fails in CLI mode

Test Hermes directly on the Hub computer as the same OS user, using the same profile as in C-Thru. Check `hermes --version`. If Hermes itself is outdated or cannot start a chat, follow the [Hermes CLI update instructions](https://hermes-agent.nousresearch.com/docs/reference/cli-commands), test it again, then restart the Hub. Updating the browser extension alone doesn't update either the Hub or Hermes.

---

## Advanced setup

- [Start the Hub at logon on native Windows](#start-the-hub-at-logon-on-native-windows)
- [Remote browsers and an always-on Pi](#remote-browsers-and-an-always-on-pi)
- [Agent wiring and config snippets](#connect-your-agents-browser-tools)
- [Hermes Gateway and profiles](#hermes-transport-cli-stdin-vs-persistent-gateway-api)
- [Safety modes](#safety-modes) and [MCP tools](#mcp-toolset)
- [Develop from a checkout](#development--contributing)

<details>
<summary>Complete requirements &amp; port security notes</summary>

> [!IMPORTANT]
> Only port `8765` (`/ws`) should ever be tunneled or proxied for remote browsers. Port `8766` (`/mcp` and `/internal/*`) is strictly bound to `127.0.0.1`. See [SECURITY.md](SECURITY.md) for the full threat model.

## Requirements & Dependencies

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Python** | `3.11+` | Managed automatically if you use `uv`. |
| **Package manager** | [`uv`](https://docs.astral.sh/uv/) *(recommended)* or `pip` | `uv` installs Python + locked deps in seconds (standard `venv` + `pip` also works). |
| **Runtime Python deps** | `aiohttp>=3.10,<4` | Single runtime dependency — lightweight and fast. |
| **Browser** | Chrome, Vivaldi, Brave, Edge, or Arc | Zero-build Manifest V3 extension — no Node.js or build step required. |
| **Agent CLIs** *(optional)* | `claude`, `codex`, `agy`, `hermes`, or any MCP client | Auto-discovered if installed; MCP works with any external client. |
| **Remote transport** *(optional)* | SSH, Tailscale Serve, Caddy, Nginx, or Cloudflare Tunnel | Only needed if the Hub and browser are on different machines. |
| **Dev / Tests** *(optional)* | `pytest`, `pytest-asyncio`, Node.js `18+` | Node.js is only needed to run `tests/test_extension_policy.mjs`. |

**Install `uv` (if you don't have it yet):**
```bash
# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | sh

# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

---

</details>

### Start the Hub at logon on native Windows

C-Thru does not install a native Windows service. `cthru install-service` writes a Linux `systemd --user` unit; `cthru companion install-startup` starts the browser wake helper, not the Hub. On native Windows, use [Task Scheduler](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask) to run `cthru serve` **when you sign in**, not at boot before anyone signs in.

After [installing C-Thru](#native-windows-powershell), open a fresh, **non-elevated Windows PowerShell** window as the same Windows user who installed `cthru` and signed in to the agent CLIs. Stop any foreground `cthru serve` with Ctrl+C before starting the task so the two Hub instances don't compete for the same ports.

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

The task runs at standard privileges as your signed-in user, not as `SYSTEM`, and stores no password. It uses the same user config (`%USERPROFILE%\.cthru`, or the existing legacy config) and can use the agent sign-ins saved under that account. It launches `cthru.exe` directly, so it does not load your PowerShell profile or inherit variables set only in your terminal. If your setup needs a custom `CTHRU_HOME` or agent PATH entries, make them available in your Windows user environment and sign out and back in. Don't put tokens or passwords in task arguments.

**Start now and verify:** Run the first line to start the task without signing out. Give it a moment, then run the remaining lines:

```powershell
Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' | Select-Object TaskName, State
Get-ScheduledTaskInfo -TaskName 'C-Thru Hub' -TaskPath '\' | Select-Object LastRunTime, LastTaskResult
cthru doctor
cthru status
```

Look for task state `Running` and `PASS` for `hub_ws` and `hub_internal` in `cthru doctor`. If your extension is paired and open, it should show **Connected** and appear in `cthru status`. To test autostart, sign out and back in, then repeat the checks **without** `Start-ScheduledTask`. If the task exits, check `LastTaskResult` and try `cthru serve` in the foreground to see the startup error.

The default listeners stay on loopback: `ws://127.0.0.1:8765/ws` for the extension and `http://127.0.0.1:8766/mcp` for local agent tools. No inbound firewall rule is needed; never expose port `8766`.

**Stop or remove:** The first command stops the current run but leaves autostart enabled for your next sign-in. Run the second as well to remove autostart (confirm when prompted). Neither command deletes Hub config, pairing tokens, or agent credentials.

```powershell
Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Unregister-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
```

**Using WSL2 instead?** If `cthru` and your agents live inside a WSL2 distro, install and run the Hub there using the Linux commands and the Linux user's config. Use the systemd unit only if [systemd is enabled in that distro](https://learn.microsoft.com/en-us/windows/wsl/systemd). The unit does not start WSL at Windows boot or keep the distro alive; the native Windows task above is for a Windows `cthru.exe` install.

### Remote browsers and an always-on Pi

Choose how your browser connects to the Hub:

| Setup | How to connect | Hub WebSocket URL |
| :--- | :--- | :--- |
| **Local (same machine)** | No tunnel or TLS needed—connect directly on loopback. | `ws://127.0.0.1:8765/ws` |
| **Remote via SSH tunnel** | Run `ssh -N -L 8765:127.0.0.1:8765 user@your-server` on your browser machine. | `ws://127.0.0.1:8765/ws` |
| **Remote via Tailscale Serve** | Run `tailscale serve --bg --https=8765 http://127.0.0.1:8765` on the hub host. | `wss://<host>.<tailnet>.ts.net:8765/ws` |
| **Remote via Caddy / Nginx / Cloudflare Tunnel** | Proxy `https://your-host.example` → `http://127.0.0.1:8765` with WebSocket upgrade enabled. | `wss://your-host.example/ws` |

> [!NOTE]
> The extension allows `ws://` **only** on loopback (`127.0.0.1`, `localhost`, `[::1]`). Any remote hostname requires `wss://` so tokens and page data never travel unencrypted.

<details>
<summary>Optional: Run 24/7 with <code>systemd --user</code> (headless Pi / Linux) &amp; tune chat timeouts</summary>

Generate and install a service for the Hub already installed on your Pi:

```bash
cthru install-service              # writes ~/.config/systemd/user/c-thru-pane.service (use --dry-run to preview)
systemctl --user daemon-reload
systemctl --user enable --now c-thru-pane
sudo loginctl enable-linger "$USER"       # required on headless Pi / Linux so the Hub starts at boot without login
```

**Headless reboot acceptance check:** reboot the Pi without logging in, then confirm your browser extension reconnects automatically (or SSH in and run `cthru doctor`).

If you prefer copying the template [`deploy/c-thru-pane.service`](deploy/c-thru-pane.service) manually and your checkout or `uv` binary is in a custom path, override it with `systemctl --user edit c-thru-pane`:

```ini
[Service]
WorkingDirectory=/path/to/c-thru-pane
ExecStart=
ExecStart=/path/to/cthru serve
```

Side-panel chat turns default to a **180s** idle timeout and **900s** wall-clock timeout. Override with:

```bash
cthru serve --chat-idle-timeout 180 --chat-wall-timeout 900
```

Chat workspaces live under `workspaces/<device_id>/<agent_id>` and Hub-persisted chat transcripts live under `chats/` (`chats/devices/<device_id>/<agent_id>.json` for **This browser only** or `chats/shared/<agent_id>.json` for **Shared across browsers**, created lazily on the first message and capped at 80 messages/agent) inside `~/.cthru` (`0700` dir, `0600` files; existing `~/.config/c-thru-pane` installs remain supported automatically). Browser-side `chrome.storage.local` stores your Hub URL, device token, safety mode, colors, and an offline cache of the synced chat history.

</details>

### Connect your agent's browser tools

Inspect all detected CLIs (`agy`, `codex`, `claude`, `hermes`), `~/.hermes/profiles/*` profiles, and custom entries from `~/.cthru/agents.json`:

```bash
cthru agents
```

Wire `c-thru-pane` into every detected agent config in one command (creates `.bak` backups first):

```bash
cthru wire --dry-run    # preview changes without modifying files
cthru wire              # wire all detected agents & Hermes profiles (stdio)
cthru wire --agent ivy  # wire a single agent or profile
cthru wire --http       # wire localhost Streamable HTTP instead of stdio
```

Need a snippet for any custom MCP client (`cursor`, `goose`, `my-bot`)?

```bash
cthru config-snippets --agent my-bot
```

---

## Hermes Transport: CLI (stdin) vs. Persistent Gateway API

Side-panel chat with **Hermes** and all `~/.hermes/profiles/*` agents supports three transport modes:

| Mode | How it works | Speed | Best for |
| :--- | :--- | :--- | :--- |
| **`cli`** *(default)* | Spawns `hermes [-p <profile>] chat --format stream-json --source cli --oneshot --query-file -` and pipes your prompt over **`stdin`** (never on `argv`). | ~2–5s cold start per turn | Zero-config setups with no gateway running |
| **`auto`** *(recommended if using Hermes Gateway)* | Streams directly from your running Hermes Gateway API; if the API isn't running or refuses connections before output starts, automatically falls back to `cli`. | Instant first token (~50ms) | Best of both worlds — fast when gateway is up, resilient when it's not |
| **`api`** | Always streams from the Hermes Gateway HTTP API (fails fast if unreachable instead of spawning CLI). | Instant first token (~50ms) | Always-on Hermes Gateway setups |

### How Hermes Gateway routing works (one shared port `8642`)

Modern Hermes runs a single shared local API server on **`http://127.0.0.1:8642`** and routes each profile by path prefix (check yours with `hermes gateway status`):

- Default Hermes → `http://127.0.0.1:8642/v1/chat/completions`
- Named profiles → `http://127.0.0.1:8642/p/<profile>/v1/chat/completions` (e.g. `/p/ivy/v1`, `/p/athena/v1`, `/p/kei/v1`)

You only need to pass the base URL (`http://127.0.0.1:8642`) — C-Thru automatically appends `/p/<profile>/v1/chat/completions` for each profile and maintains per-device conversation continuity via `X-Session-Id`.

#### Option 1: Enable globally via `cthru serve` flags or env vars

```bash
# Recommended: use persistent Gateway API when running, fall back to CLI if stopped
cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642

# If your Hermes API server requires a Bearer token, pass the env var NAME (not the raw key):
CTHRU_HERMES_API_KEY="sk-..." cthru serve \
  --hermes-transport auto \
  --hermes-api-url http://127.0.0.1:8642 \
  --hermes-api-key-env CTHRU_HERMES_API_KEY
```

Supported environment variables: `CTHRU_HERMES_TRANSPORT` (`cli` | `auto` | `api`), `CTHRU_HERMES_API_URL` (default `http://127.0.0.1:8642`), `CTHRU_HERMES_API_KEY_ENV`, and `CTHRU_HERMES_API_KEY`.

#### Option 2: Per-agent / custom-port / display-name overrides in `~/.cthru/agents.json`

Per-agent entries override global `cthru serve` flags — useful if you want to **rename your default Hermes profile** (which lives in `~/.hermes/` rather than `~/.hermes/profiles/` and shows up as `Hermes` by default), configure only specific profiles to use the API, or point a standalone profile at its own port (e.g. `8643`):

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
> **Security & Auth:** Hermes API URLs are restricted to loopback (`127.0.0.1`, `localhost`, `::1`) by default and reject embedded credentials (`user:pass@host`). For **loopback** URLs, C-Thru automatically reads `API_SERVER_KEY` from `~/.hermes/profiles/<profile>/.env` (falling back to `~/.hermes/.env`) if no explicit key env var is set, so `cthru serve --hermes-transport auto` works out of the box with Hermes Gateway (if a profile doesn't have a profile-scoped `API_SERVER_KEY` yet, `auto` mode cleanly falls back to CLI). Passing `--allow-remote-hermes-api` (or `"allow_remote_api": true` per agent) allows remote hosts **only over `https://`** and never auto-reads local `.env` files. Plaintext secrets are never accepted in `agents.json`.

---

## Wake a Closed Browser (`cthru companion`)

By default, an agent can only interact with a browser that is already open. If you want agents to **wake a closed browser** (locally or remotely over Tailscale — with zero open ports, zero SSH, and no admin rights), run `cthru companion` inside your desktop login session on the browser machine.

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
- **Consent modes:** `--mode ask` *(default)* pops a native OS prompt before launching; `--mode auto` opens the browser immediately (useful when you're away from home).
- Use `ws://127.0.0.1:8765/companion` if the Hub and browser are on the same machine; remote hosts require `wss://`.
- With `--save`, settings are stored privately (`0600`) in `~/.cthru/companion.json`, so subsequent runs are just `cthru companion run`.

**3. Auto-start at login** (Windows Registry Run key, macOS LaunchAgent, or Linux `systemd --user`):

```bash
cthru companion install-startup --dry-run   # preview
cthru companion install-startup             # install
```

Once connected, `browsers_list` reports online companions and agents can call `browser_wake` to launch your browser. After launch, the C-Thru extension auto-connects and all normal tab opt-in, blocklist, and approval rules still apply.

> [!NOTE]
> **Zero-trust wake boundary:** Companion tokens (`ctc_`) are rejected on `/ws` and `/mcp`. The Hub can only send `{"type": "wake", "browser": "<allowlisted-id>"}` — never a command line, executable path, URL, or flags. Launches are deduplicated and rate-limited on both the Hub and desktop.

---

## Safety Modes

Every mode enforces hard blocks on browser internals (`chrome://`, `vivaldi://`, `file://`), password managers, and fail-closed pixel redaction on screenshots.

| Mode | Reads & Scrolls | Clicks, Typing & Forms | Navigation | `javascript_eval` | Best for |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Work Strict** *(default)* | Auto | Prompt every action | Prompt every action | Disabled | Work machines & sensitive browsers |
| **Home Balanced** | Auto | Prompt once per domain/session | Cross-origin prompts | Always prompts | Daily personal browsing |
| **Read-Only** | Auto | Blocked | Blocked | Blocked | Safe inspection & summarization |

> [!TIP]
> Sensitive password/payment/OTP fields **always** require explicit confirmation (or are blocked) regardless of domain allowlists, and `type_text` approval cards explicitly call out `[clears field]` and `[submits via Enter]`.

---

## MCP Toolset

<details>
<summary>View all 23 browser automation tools exposed over MCP</summary>

| Category | Tools |
| :--- | :--- |
| **Discovery, Wake & Chat** | `browsers_list`, `browser_wake` *(launch a closed browser via an online `cthru companion`)*, `chat_post` *(post a message from a terminal/MCP agent into the browser side-panel chat + desktop notification)* |
| **Tabs** | `tabs_context` *(supports `create_if_empty=true`)*, `tabs_create`, `tabs_close` |
| **Reading & Vision** | `read_page` *(open Shadow DOM + `ref` drill-down + `viewport_only`)*, `get_page_text`, `find_elements`, `screenshot`, `zoom_screenshot` |
| **Interaction** | `click`, `hover`, `drag`, `type_text`, `press_key`, `scroll`, `form_input`, `navigate`, `wait` |
| **Diagnostics & Scripting** | `read_console_messages`, `read_network_requests`, `javascript_eval` *(opt-in)* |

</details>

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `cthru serve` | Run the WS Gateway (`:8765`) + localhost MCP Server (`:8766`) |
| `cthru pair <device>` | Pair a new browser device and print its one-time 256-bit token |
| `cthru devices` | List paired devices, permissions, and persisted `last_seen` timestamps |
| `cthru status` | Show live connected devices, attached tabs, and active hub state |
| `cthru doctor [--json]` | Run non-destructive config, Hub, paired-device, systemd linger, Tailscale, and Hermes API diagnostics |
| `cthru update [--dry-run]` | Update C-Thru Hub to the latest version and restart `c-thru-pane.service` if active |
| `cthru install-service` | Write a Linux `systemd --user` unit with auto-detected host paths (`--dry-run` to preview); for native Windows, see [logon startup](#start-the-hub-at-logon-on-native-windows) |
| `cthru revoke <device>` | Immediately revoke a device token and disconnect its live socket |
| `cthru companion pair <id> --device <dev>` | Pair a wake-only desktop companion (`ctc_` token) for a browser device (`list`, `revoke`, `run`, `install-startup`) |
| `cthru agents` | List auto-discovered CLIs, Hermes profiles, and custom agents |
| `cthru wire [--dry-run]` | Safely wire `c-thru-pane` into detected agent MCP configs (with per-agent `ctmcp_` tokens) |
| `cthru mcp-token [agent]` | Inspect, rotate (`--rotate`), revoke (`--revoke`), or list (`--list`) per-agent MCP tokens |
| `cthru config-snippets` | Print ready-to-paste MCP configs for any agent slug |
| `cthru stdio --agent <id>` | Bridge an MCP `stdio` client to the local Hub |

---

## Development & Contributing

Contributions, bug reports, and Pull Requests to this repository are welcome! By submitting a PR, you agree to the contributor grant in [LICENSE](LICENSE). See [DESIGN.md](DESIGN.md) for the side panel design system and [SECURITY.md](SECURITY.md) for security invariants (including strict zero `.innerHTML` across all extension JavaScript).

```bash
git clone https://github.com/Qaudy/c-thru-pane.git
cd c-thru-pane
uv sync --extra dev
uv run --offline pytest -q
node tests/test_extension_policy.mjs
```

---

## Uninstall

**Linux, macOS, WSL2:**

```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.sh | sh
```

**Windows (PowerShell):**

If you set up the [Hub logon task](#start-the-hub-at-logon-on-native-windows), stop and unregister it first; the uninstaller does not remove the scheduled task.

```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.ps1)
```

This stops and removes the `systemd --user` service (Linux), surgically removes only the `c-thru-pane` / `c_thru_pane` MCP entries from Claude/Codex/Hermes configs (leaving all other agent settings untouched), uninstalls `cthru`, and deletes `~/.cthru` (and legacy `~/.config/c-thru-pane`). Finally, click **Remove** on **C-Thru** in `chrome://extensions` (and delete any cloned repo folder if you cloned it manually).

---

## License

**Source-Available — All Rights Reserved** © 2026 Qaudy. Free for **personal, non-commercial use** and Pull Requests back to this repository. Commercial use, redistribution, and competing forks/republishing are prohibited without a commercial license. See [LICENSE](LICENSE) for full terms.
