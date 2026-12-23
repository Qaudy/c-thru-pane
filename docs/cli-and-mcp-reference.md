# CLI & MCP Reference

---

## CLI Commands

Global flag: `-v` / `--verbose` enables debug logging.

| Command | Key Flags | Description |
| :--- | :--- | :--- |
| `cthru serve` | `--ws-port`, `--mcp-port`, `--chat-idle-timeout`, `--chat-wall-timeout`, `--allow-legacy-shared-token`, `--hermes-transport`, `--hermes-api-url`, `--hermes-api-key-env`, `--allow-remote-hermes-api` | Run the WS Gateway (`:8765`) + localhost MCP Server (`:8766`) |
| `cthru pair <device>` | `--label`, `--no-chat`, `--no-mcp` | Pair a browser device and print its 256-bit token (shown once, reused on reconnect) |
| `cthru devices` | — | List paired devices, permissions, and persisted `last_seen` timestamps |
| `cthru log` | `-n`, `--agent` | Show what agents did, kept across Hub restarts |
| `cthru status` | `--mcp-port` | Show live connected devices, attached tabs, and Hub state |
| `cthru doctor` | `--json`, `--ws-port`, `--mcp-port`, `--hermes-api-url` | Run non-destructive config, Hub, paired-device, systemd linger, Tailscale, and Hermes API diagnostics |
| `cthru update` | `--dry-run`, `--no-restart`, `--repo-url` | Update C-Thru Hub (auto-restarts Linux `systemd` service or hands off cleanly on Windows) |
| `cthru install-service` | `--dry-run`, `--ws-port`, `--mcp-port`, `--hermes-transport`, `--output` | Write a Linux `systemd --user` unit (`MemoryMax=2G`, inherits `PATH`) |
| `cthru revoke <device>` | `--mcp-port` | Immediately revoke a device token and disconnect its live socket |
| `cthru companion` | `pair`, `list`, `revoke`, `run`, `install-startup` | Manage wake-only desktop companions (`ctc_` tokens) |
| `cthru agents` | `--json` | List auto-discovered CLIs, Hermes profiles, and custom agents |
| `cthru wire` | `--agent`, `--dry-run`, `--stdio`, `--http`, `--no-skills` | Wire `c-thru-pane` MCP configs + install `SKILL.md` across detected agents |
| `cthru mcp-token [agent]` | `--rotate`, `--revoke`, `--list` | Manage per-agent bound MCP tokens (`ctmcp_...`); omitting `<agent>` shows the legacy global token |
| `cthru config-snippets` | `--agent` | Print ready-to-paste Tailscale & MCP config snippets |
| `cthru stdio` | `--agent`, `--device`, `--mcp-port` | Bridge an MCP `stdio` client to the local Hub |

---

## Environment Variables & Config Layout

| Variable | Purpose |
| :--- | :--- |
| `CTHRU_HOME` | Override config directory (default: `~/.cthru`, with automatic legacy fallback to `~/.config/c-thru-pane`) |
| `CTHRU_REPO_URL` | Override Git URL used by `install.sh` / `install.ps1` |
| `CTHRU_HERMES_TRANSPORT` | Default Hermes transport (`cli`, `auto`, or `api`) |
| `CTHRU_HERMES_API_URL` | Base URL for Hermes Gateway API (default: `http://127.0.0.1:8642`) |
| `CTHRU_HERMES_API_KEY_ENV` | Env var name holding Hermes Gateway Bearer token |
| `CTHRU_HERMES_API_KEY` | Optional Hermes Gateway Bearer token |
| `CTHRU_AGENT` / `CTHRU_DEVICE` / `CTHRU_SCOPED_TOKEN` | Injected automatically by the side-panel chat runner for `cthru stdio` device locking |

**Config directory (`~/.cthru`, mode `0700`, files `0600`):**
- `state.json` — paired devices, companions, per-agent token hashes, ports
- `admin.token` / `mcp.token` / `agent_tokens/<agent>.token` — local auth credentials
- `agents.json` — optional custom agents, display names, and Hermes overrides
- `chats/` — persisted side-panel transcripts (`devices/<device>/`, `shared/`, `sessions/`); each `past/` folder holds chats closed with **New chat**, deleted after 30 days (at most 200 per folder)
- `trusted_sites.json` — sites where side-panel agents may use their own tools without asking (managed in **Settings → Sites You Use**)
- `site_habits.json` — how many days you chatted about each site, per agent (domains only, never pages; clear it in **Settings → Sites You Use**)
- `automations/<device>.json` — watches and schedules for one browser (managed in **Settings → Automations**), and recorded tasks (in **Activity**)
- `activity.jsonl` — what agents did (secret-redacted; rotates to `activity.old.jsonl` at 5 MB)
- `site_notes.json` — per-site `your_note` plus up to 8 dated `agent_tips` (secret-redacted, managed in **Settings → Site Notes**); sites unused for 90 days move to `site_notes.archive.json` unless you wrote a note there
- `workspaces/<device>/<agent>/` — isolated CLI working directories
- `companion.json` — saved `cthru companion` settings (browser machine)

---

## MCP Toolset (28 Tools)

| Category | Tools |
| :--- | :--- |
| **Discovery, Wake & Chat** | `browsers_list`, `browser_wake` *(wake a closed browser via `cthru companion`)*, `chat_post`, `handoff` *(always needs approval)* *(post into side panel + desktop notification)* |
| **Tabs** | `tabs_context` *(supports `create_if_empty=true`)*, `tabs_create`, `tabs_close` |
| **Reading & Vision** | `read_page` *(open Shadow DOM, `include_iframes` with `f1_e1` refs, inline `<select>` options, `ref` drill-down, `viewport_only`)*, `get_page_text` *(supports PDFs via bundled PDF.js)*, `find_elements`, `screenshot`, `zoom_screenshot` *(overlay-free, fail-closed redaction, auto-scaled to 1568px)* |
| **Interaction & Batching** | `click` *(background new-tab handling + `opened_tabs`)*, `hover`, `drag`, `type_text`, `press_key`, `scroll`, `form_input`, `file_upload` *(bytes-only inputs & dropzones, `accept` validation, 2.5 MiB cap, always prompts in Strict/Balanced)*, `navigate`, `wait` *(elapsed-time credit + DOM/network quiet settling)*, `handle_dialog` *(`alert` / `confirm` / `prompt` / `beforeunload`)*, `batch` *(1–15 sequential steps with per-step safety checks)* |
| **Site Notes** | `site_notes_get`, `site_notes_set` *(short per-site tips with automatic secret redaction; `site_notes_get` without a domain lists site names only; `site_notes_set` takes `replaces` to fix or delete a tip and only works for sites in the agent's attached tabs)* |
| **Diagnostics & Scripting** | `read_console_messages`, `read_network_requests` *(scoped to `current_page_only=true` by default, filters extension noise, labels redirects, returns `{total, returned, failed}` summary, supports `resource_types` & `failed_only`)*, `javascript_eval` *(opt-in; disabled in Work Strict)* |

---

## Requirements & Dependencies

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **Python** | `3.11+` | Managed automatically by `uv`. |
| **Package manager** | [`uv`](https://docs.astral.sh/uv/) *(recommended)* or `pip` | `uv` installs Python + locked deps in seconds. |
| **Runtime Python deps** | `aiohttp>=3.10,<4` | Single runtime dependency. |
| **Browser** | Chrome, Vivaldi, Brave, Edge, or Arc | Zero-build Manifest V3 extension. |
| **Agent CLIs** *(optional)* | `agy`, `claude`, `codex`, `hermes`, or any MCP client | Auto-discovered if installed. |
| **Dev / Tests** *(optional)* | `pytest`, `pytest-asyncio`, Node.js `22+` | Node.js is only needed to run `tests/test_extension_policy.mjs`. |
