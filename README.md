<h1 align="center">C-Thru</h1>

<p align="center">
  <a href="https://github.com/Qaudy/c-thru-pane/releases"><img src="https://img.shields.io/badge/Version-1.4.0-111110?style=for-the-badge&labelColor=1A1A18" alt="Version 1.4.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Source%20Available-F59E0B?style=for-the-badge&labelColor=1A1A18" alt="Source Available"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%2B-3B82F6?style=for-the-badge&labelColor=1A1A18" alt="Python 3.11+"></a>
  <a href="extension/manifest.json"><img src="https://img.shields.io/badge/Extension-Manifest%20V3-10B981?style=for-the-badge&labelColor=1A1A18" alt="Manifest V3"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Zero--Trust-EF4444?style=for-the-badge&labelColor=1A1A18" alt="Zero-Trust Security"></a>
</p>

<p align="center">
  <a href="#1-install-c-thru">Install</a> · <a href="#2-install-the-browser-extension--pair">Extension</a> · <a href="#3-connect-your-agents-cthru-agents--cthru-wire">Wire Agents</a> · <a href="#side-panel-features">Features</a> · <a href="#safety-modes">Safety</a> · <a href="#manual--guides">Manual &amp; Guides</a>
</p>

**A security-first, non-blocking multi-agent browser companion for Chrome, Vivaldi, Brave, Edge, and Arc.** Let **Antigravity**, **Claude Code**, **Codex**, **Hermes** (and all custom profiles), and any **MCP agent** work alongside you inside your real signed-in browser—without stealing focus, hijacking your window, or running with all-or-nothing permissions.

Run the Hub locally on your laptop or remotely on a Raspberry Pi / VPS over SSH, Tailscale, or any TLS proxy (~35–60 MB RAM, ~0% idle CPU).

<p align="center">
  <img src="docs/assets/cthru-hero.jpg" alt="C-Thru side panel alongside a dark-mode GitHub tab showing the live orange agent viewport border, top-center working notch with Stop button, gliding Claude cursor, and a navigate approval card" width="100%">
</p>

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
*Architecture: Local agent CLIs connect to the Hub over localhost MCP (`:8766`); the Hub bridges commands over WebSocket (`:8765`) to your browser extension (and optional wake-only desktop companion).*

---

## 1. Install C-Thru

Install the C-Thru Hub on the computer where your agents run (laptop, desktop, Raspberry Pi, or VPS). Make sure [Git](https://git-scm.com/install/) is installed and sign in to your agent CLI(s) once in a terminal.

**Linux, macOS, WSL2:**
```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.sh | sh
```
Open a new terminal, then start the Hub:
```bash
cthru serve
```

**Native Windows (PowerShell):**
```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/install.ps1)
```
Open a new PowerShell window, then start the Hub:
```powershell
cthru serve
```
*(For background startup at login on Linux, macOS, or Windows, see [Running, Deployment & Startup](docs/deployment-and-startup.md).)*

<details>
<summary>Or install directly with <code>uv</code></summary>

```bash
uv tool install --upgrade --from "git+https://github.com/Qaudy/c-thru-pane.git" c-thru-pane && uv tool update-shell
```

</details>

---

## 2. Install the Browser Extension & Pair

1. Download **`c-thru-extension.zip`** from [GitHub Releases](https://github.com/Qaudy/c-thru-pane/releases) and unzip it somewhere permanent.
2. Open your browser's extensions page (`chrome://extensions`, `brave://extensions`, `vivaldi://extensions`, `edge://extensions`, or `arc://extensions`), enable **Developer mode**, click **Load unpacked**, and select the unzipped folder containing `manifest.json`.
3. On the Hub machine (in a second terminal while `cthru serve` is running), generate a pairing token (shown once and reused on reconnect) for your browser:
   ```bash
   cthru pair my-browser --label "My Browser"
   ```
4. Open **C-Thru** from your browser's Extensions menu, click **Settings** (gear icon), and enter:
   - **Hub WebSocket URL:** click **Use localhost** (`ws://127.0.0.1:8765/ws`) if on the same machine, or enter your `wss://` URL for a remote Hub ([Remote Connections](docs/deployment-and-startup.md#local-vs-remote-connections)).
   - **Device Name:** `my-browser` (exact match from Step 3).
   - **Pairing Token:** paste the token from Step 3 and click **Save & Connect**. Confirm the status shows **Connected**.

---

## 3. Connect Your Agents (`cthru agents` & `cthru wire`)

Your browser is connected, and now your agents need MCP access and usage guidelines. Two commands handle that:

### `cthru agents` — see what C-Thru found

```bash
cthru agents
```
**What it does & why run it:** Lists detected CLIs (`agy`, `claude`, `codex`, `hermes`), any Hermes profiles in `~/.hermes/profiles/*`, and custom entries in `~/.cthru/agents.json` so you can confirm what will be wired.

### `cthru wire` — give your agents browser tools & the `c-thru-pane` skill

```bash
cthru wire --dry-run   # preview changes without modifying files
cthru wire             # wire MCP configs + install SKILL.md (use --no-skills to skip skills)
```
**What it does & why run it:**
- Adds a `c-thru-pane` MCP server entry (`cthru stdio --agent <id>`) with a dedicated per-agent bound token (`ctmcp_...`) so each agent can only access **its own** attached tabs.
- Installs the bundled `c-thru-pane` `SKILL.md` into each detected agent's skills directory so agents know **when to use C-Thru vs. local tools/memory/APIs**.
- Always creates a `.bak` backup before editing any config file and leaves all other settings untouched. See [Agents, Wiring & Hermes Setup](docs/agents-and-hermes.md) for full details.

### Try your first message

1. Pick an agent at the top of the C-Thru side panel and set **Safety Mode** to **Read-Only** in Settings.
2. Open [example.com](https://example.com/) and click **`+`** in the message box at the bottom of the side panel to attach it.
3. Ask: **What's the heading on the tab I attached?** You should get back *"Example Domain."*

---

## Side Panel Features

- **Past chats:** **New chat** keeps the old chat on your Hub for 30 days. The clock icon lists, searches and reopens them, and the agent carries on where it left off.
- **Open it from the keyboard:** **Alt+C** opens the panel (Control+Shift+C on a Mac). Change it at `chrome://extensions/shortcuts`.
- **See-through, non-blocking automation:** Clicks, typing, scrolls, DOM reads, multi-frame iframe reads (including rich-text editors like TinyMCE/CKEditor), and overlay-free screenshots run over background CDP (`chrome.debugger`) without stealing focus or switching tabs.
- **Batched actions, smart waits, JS dialogs & file uploads:** Agents can chain up to 15 actions in a single `batch` call with per-step safety checks, settle early on DOM/network quiet via `wait`, resolve `alert` / `confirm` / `prompt` / `beforeunload` dialogs via `handle_dialog`, open `target="_blank"` clicks in background tabs without stealing focus, and upload files/dropzones (bytes-only, explicit approval) via `file_upload`.
- **Site notes that agents learn from:** Agents save short, dated tips about how a site works, and side-panel chat hands them only the tips for the site in the active tab (`site_notes_get` / `site_notes_set`, stored in `~/.cthru/site_notes.json`, secrets redacted). Add your own note or remove tips anytime under **Settings → Site Notes**.
- **Per-agent isolation & live overlays:** Attached tabs are isolated per agent in session memory by default (no unwanted Saved Tab Group bookmarks; opt into native Chrome Tab Groups anytime under **Settings → Browser Tabs → Use Chrome Tab Groups**). Active tabs show a non-interactive (`pointer-events: none`) closed Shadow DOM overlay with a gliding cursor, soft border, and top-center **Stop** notch.
- **Show an agent once:** Press **+** → **Show Claude how** and do a task in the open tab. Check the steps, mark what changes each time, and any agent can repeat it from **Activity**, with its normal approvals. Passwords, card details and one-time codes are never recorded.
- **Hand off, watch and schedule:** Pass a task and its tabs to another agent in one step, get notified when part of a page changes (no AI used), or run a prompt on a timer, read-only by default.
- **Asks on sites you don't trust:** When a chat involves a site you haven't trusted, Claude and Antigravity ask before running commands or changing files on your Hub machine, and Codex can only read. See **Settings → Sites You Use**.
- **Element picker, model selector & saved-chat indicators:** Point at any element on a page to attach its DOM context to a prompt, switch models per agent right from the composer, and see saved-chat and live-replying indicators in the agent switcher.
- **Local files & PDFs:** Attach local `file://` tabs or PDFs (local or web)—C-Thru extracts full PDF text inside the extension via bundled PDF.js while keeping agent navigation and JS execution blocked on local files. *(Enable "Allow access to file URLs" on C-Thru in `chrome://extensions` for local files.)*
- **Dark & Light themes + custom agent colors:** Switch themes under **Settings → Appearance** and customize per-agent accent colors.
- **Terminal-to-browser messaging (`chat_post`) & persistent sessions:** Terminal agents can post updates into the side panel (with desktop notifications when closed), and chat transcripts + CLI sessions persist across Hub restarts.

---

## Safety Modes

Every mode hard-blocks browser internals (`chrome://`, `vivaldi://`, `edge://`, `brave://`), password managers, and enforces fail-closed screenshot redaction.

| Mode | Reads | Scrolls & Hovers | Clicks, Typing & Forms | Navigation | `javascript_eval` | Best for |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Work Strict** *(default)* | Auto | Prompt | Prompt every action | Prompt every action | Disabled | Work machines & sensitive browsers |
| **Home Balanced** | Auto | Auto | Prompt once per site | Cross-origin prompts | Always prompts | Daily personal browsing |
| **Autonomous** | Auto | Auto | Auto (opted-in tabs) | Auto (non-blocked) | Always prompts | Hands-free agent runs on trusted tabs |
| **Read-Only** | Auto | Blocked | Blocked | Blocked | Blocked | Safe inspection & summarization |

Password, payment, OTP fields, and uninspectable cross-origin payment iframes **always** require explicit approval (or are blocked in Work Strict), even in Autonomous mode. See [SECURITY.md](SECURITY.md) for the full threat model.

---

## Manual & Guides

| Category | Guide | What it covers |
| :--- | :--- | :--- |
| **How-To** | **[Running, Deployment & Startup](docs/deployment-and-startup.md)** | Tailscale / SSH / TLS proxies, Linux `systemd`, macOS `launchd`, Windows Task Scheduler, WSL2, `cthru companion` wake, Updating & Uninstalling |
| **How-To** | **[Agents, Wiring & Hermes Setup](docs/agents-and-hermes.md)** | `cthru agents` / `cthru wire`, `SKILL.md` installation, Hermes Gateway API (`cli`/`auto`/`api`), `agents.json` overrides |
| **Reference** | **[CLI & MCP Reference](docs/cli-and-mcp-reference.md)** | All 15 `cthru` commands & flags, environment variables, `~/.cthru` layout, all 28 MCP tools, requirements |
| **Runbook** | **[Troubleshooting](docs/troubleshooting.md)** | Fixes for offline status, 401 after upgrade, Windows locks, `file://` tabs, Hermes CLI, and corrupt `state.json` |
| **Explanation** | **[Security Architecture](SECURITY.md)** & **[Design System](DESIGN.md)** | Zero-trust threat model, vulnerability reporting, and side-panel visual design tokens |

---

## Development & License

```bash
git clone https://github.com/Qaudy/c-thru-pane.git
cd c-thru-pane
uv sync --extra dev
uv run --offline pytest -q
node tests/test_extension_policy.mjs
```

**Source-Available — All Rights Reserved** © 2026 Qaudy. Free for **personal, non-commercial use** and Pull Requests back to this repository. See [LICENSE](LICENSE) for full terms.
