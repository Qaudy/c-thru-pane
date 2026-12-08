<div align="center">

<img src="docs/images/hero-banner.png" alt="C-Thru — Security-first multi-agent browser companion" width="100%" />

**A security-first, non-blocking multi-agent browser companion for Chrome, Vivaldi, Brave, Edge, and Arc.**

Let **Antigravity**, **Codex**, **Claude Code**, **Hermes** (including custom profiles), and any **MCP agent** work alongside you across your home and work browsers—running either **locally on the same machine** or **remotely** over SSH, Tailscale, or any TLS proxy.

[![Version](https://img.shields.io/badge/version-0.4.1-111110?style=flat-square&labelColor=1A1A18)](https://github.com/Qaudy/c-thru-pane)
[![License: Source Available](https://img.shields.io/badge/license-Source%20Available-F59E0B?style=flat-square&labelColor=1A1A18)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3B82F6?style=flat-square&labelColor=1A1A18)](pyproject.toml)
[![Manifest V3](https://img.shields.io/badge/extension-Manifest%20V3-F59E0B?style=flat-square&labelColor=1A1A18)](extension/manifest.json)
[![Security](https://img.shields.io/badge/security-zero--trust-EF4444?style=flat-square&labelColor=1A1A18)](SECURITY.md)

[Requirements](#requirements--dependencies) · [Quick Start](#quick-start) · [Troubleshooting](#first-run-troubleshooting) · [Hermes Setup](#hermes-transport-cli-stdin-vs-persistent-gateway-api) · [Safety Modes](#safety-modes) · [MCP Tools](#mcp-toolset) · [CLI Reference](#cli-reference) · [Security](SECURITY.md)

</div>

---

## Quick Start

**Start here:** one computer, Chrome, and one agent you already use. No Pi or Tailscale needed. The **Hub** is the C-Thru program that connects your browser extension to your agent.

### 1. Install C-Thru

On the computer where your agent runs, make sure [Git](https://git-scm.com/install/) is installed and start your agent once in a terminal to check it is signed in.

Run this **from any folder** (automatically installs `uv` if needed, installs `cthru`, and adds it to your `PATH`):

```sh
# macOS / Linux
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.sh | sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.ps1 | iex"
```

<details>
<summary>Or install directly with <code>uv</code></summary>

```sh
uv tool install --upgrade --from "git+https://github.com/Qaudy/c-thru-pane.git" c-thru-pane && uv tool update-shell
```

</details>

Open a new terminal if `cthru` is not in your current session's `PATH` yet. You don't need `uv run` or a repo clone to use C-Thru.

### 2. Start the Hub and connect Chrome

In one terminal, run `cthru serve` and leave it open. In a second terminal, run:

```sh
cthru pair home-chrome --label "Home Chrome"
```

1. Download and unzip `c-thru-extension.zip` from [GitHub Releases](https://github.com/Qaudy/c-thru-pane/releases).
2. At `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and choose the unzipped folder containing `manifest.json`. Open C-Thru from Chrome's Extensions menu.
3. In C-Thru's settings, click **Use localhost**. Enter `home-chrome` as the **Device Name** and paste the token printed by the pairing command. Keep the token private.
4. Click **Save & Connect**. Check that the extension says **Connected**.

### 3. Try one message

1. Choose your agent at the top of the C-Thru panel and select **Read-Only** in settings.
2. Open [example.com](https://example.com/). Click **+** next to the C-Thru message box and attach that tab.
3. Ask: **What’s the heading on the tab I attached?** You should see “Example Domain.” If the agent can reply but has no browser tools, see [Connect your agent's browser tools](#connect-your-agents-browser-tools).

## First-run troubleshooting

| What you see | What to check |
| --- | --- |
| **Offline** or **Disconnected** | On the Hub computer, run `cthru doctor`. Make sure `cthru serve` is still running, the Hub URL is correct, and the device name and pairing token came from the same pairing. Use `cthru status` to see connected browsers. |
| **Agent missing or not signed in** | Run `cthru agents` on the Hub computer. Sign in to the agent there as the same OS user that runs the Hub. The browser computer may be a different machine. |
| **Codex says “Not inside a trusted directory”** | If the error also mentions `--skip-git-repo-check`, [see the Codex workspace fix](#codex-workspace-is-not-a-git-repository). Do not enable global trust or disable sandboxing. |
| **Hermes reports an unavailable session source** | Install the current Hub version using the Quick Start, then restart it. Current C-Thru uses `cli` as the Hermes CLI session source. For a first setup, start the Hub with `cthru serve --hermes-transport cli` rather than adding a Gateway. A per-agent transport in `agents.json` overrides this flag. |

### Codex workspace is not a Git repository

C-Thru runs Codex in a separate folder for each paired browser and agent, not in the folder where you cloned C-Thru. If Codex's message mentions `--skip-git-repo-check`, it's checking for a Git repository. After the failed turn has created its folder, initialise Git **only in that existing C-Thru workspace**, on the Hub as the user who runs it. For the example browser pairing above and the standard Codex agent, run:

```bash
git -C "$HOME/.config/c-thru-pane/workspaces/home-chrome/codex" init
```

Replace `home-chrome` and `codex` with the exact device and agent IDs if you used different names. Use the actual config directory if you customised it. This creates local Git metadata only; it does not publish anything or change Codex trust settings. Try the chat again. If it still fails, keep the exact error and `codex --version`: a separate trust or policy message needs a different fix.

### Hermes still fails in CLI mode

Test Hermes directly on the Hub computer as the same OS user, using the same profile as in C-Thru. Check `hermes --version`. If Hermes itself is outdated or cannot start a chat, follow the [Hermes CLI update instructions](https://hermes-agent.nousresearch.com/docs/reference/cli-commands), test it again, then restart the Hub. Updating the browser extension alone doesn't update either the Hub or Hermes.

## Advanced setup

- [Remote browsers and an always-on Pi](#remote-browsers-and-an-always-on-pi)
- [Agent wiring and config snippets](#connect-your-agents-browser-tools)
- [Hermes Gateway and profiles](#hermes-transport-cli-stdin-vs-persistent-gateway-api)
- [Safety modes](#safety-modes) and [MCP tools](#mcp-toolset)
- [Develop from a checkout](#development--contributing)

<details>
<summary>How C-Thru works and complete requirements</summary>

## Why C-Thru?

Most browser automation tools hijack your window, steal focus, or run with all-or-nothing permissions. **C-Thru** (`cthru`) is built to stay out of your way while keeping you in complete control:

| Capability | How it works |
| :--- | :--- |
| **See-through & non-blocking** | Every click, keystroke, scroll, DOM read, and screenshot runs over per-tab background CDP (`chrome.debugger`)—never stealing focus or switching your active tab. |
| **Live per-agent cursor & overlay** | A closed Shadow DOM overlay (`pointer-events: none`) renders a Fitts's-law gliding cursor in each agent's custom color, a soft edge border, a top-center working notch with a **Stop** button, and an anti-snooping action tag—while your own clicks pass straight through. |
| **Reactive background tabs & desktop approvals** | Auto-connects on browser launch with a 25s keepalive heartbeat. Terminal/MCP agents can open fresh background tabs without you ever opening the side panel, and approvals pop native desktop notifications when the panel is closed (high-risk/sensitive actions always open the side panel for full inspection). |
| **Multi-agent side panel + Hub-synced chat** | Chat directly with auto-discovered agents (`agy`, `codex`, `claude`, `hermes`, and `~/.hermes/profiles/*`), pick webpage elements to attach to messages, or let terminal agents message you directly in the browser chat via `chat_post`. Chat history persists privately on the Hub (per-browser or shared across browsers). |
| **Zero-trust by default** | Strict per-agent tab opt-in, execution-time policy & origin re-verification, fail-closed pixel redaction for passwords/payment fields and cross-origin iframes, one-click Kill Switch, and a 30 actions/min circuit breaker. |
| **Lightweight & cross-platform** | One async Python (`uv`) daemon (~35–60 MB RAM, ~0% idle CPU) running on **Linux, macOS, and Windows**—paired with a zero-build MV3 extension. |

---

> [!IMPORTANT]
> Only port `8765` (`/ws`) should ever be tunneled or proxied for remote browsers. Port `8766` (`/mcp` and `/internal/*`) is strictly bound to `127.0.0.1`. See [SECURITY.md](SECURITY.md) for the full threat model.

---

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

Chat workspaces live under `workspaces/<device_id>/<agent_id>` and Hub-persisted chat transcripts live under `chats/` (`chats/devices/<device_id>/<agent_id>.json` for **This browser only** or `chats/shared/<agent_id>.json` for **Shared across browsers**, created lazily on the first message and capped at 80 messages/agent) inside `~/.config/c-thru-pane` (`0700` dir, `0600` files). Browser-side `chrome.storage.local` stores your Hub URL, device token, safety mode, colors, and an offline cache of the synced chat history.

</details>

### Connect your agent's browser tools

Inspect all detected CLIs (`agy`, `codex`, `claude`, `hermes`), `~/.hermes/profiles/*` profiles, and custom entries from `~/.config/c-thru-pane/agents.json`:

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

#### Option 2: Per-agent / custom-port / display-name overrides in `~/.config/c-thru-pane/agents.json`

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
<summary>View all 22 browser automation tools exposed over MCP</summary>

| Category | Tools |
| :--- | :--- |
| **Discovery & Chat** | `browsers_list`, `chat_post` *(post a message from a terminal/MCP agent into the browser side-panel chat + desktop notification)* |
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
| `cthru install-service` | Generate and install a `systemd --user` service unit with auto-detected host paths (`--dry-run` to preview) |
| `cthru revoke <device>` | Immediately revoke a device token and disconnect its live socket |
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

## License

**Source-Available — All Rights Reserved** © 2026 Qaudy. Free for **personal, non-commercial use** and Pull Requests back to this repository. Commercial use, redistribution, and competing forks/republishing are prohibited without a commercial license. See [LICENSE](LICENSE) for full terms.
