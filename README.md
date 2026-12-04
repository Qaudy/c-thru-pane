# C-Thru Pane (`cthru`)

A lightweight, **security-first**, non-blocking multi-agent browser companion and Raspberry Pi hub that lets **Antigravity**, **Codex**, **Claude**, and **Hermes** work alongside you inside **Chrome, Vivaldi, Brave, Edge, and Arc** across your home and work devices.

- **See-through & non-blocking:** All agent clicks, typing, scrolling, DOM reads, and screenshots run over per-tab background CDP (`chrome.debugger`)—never stealing focus or switching tabs while you browse.
- **"Seeing them walk":** Live closed-Shadow-DOM visual overlay (`pointer-events: none`) renders an agent-colored glow border, gliding cursor, element highlights, click ripples, and a floating **Pause** pill while letting your own clicks pass right through.
- **Chat + MCP in one:** Chat directly with your auto-discovered agents (including built-ins and `~/.hermes/profiles/*` profiles like `ivy`, `kei`, `athena`) inside the extension pane, **and** let any terminal/Pi agent drive your browsers over `stdio` or Streamable HTTP MCP.
- **Zero-config auto-discovery + one-command wiring:** Detects installed CLIs (`agy`, `codex`, `claude`, `hermes`) and `~/.hermes/profiles/*` automatically, supports custom overrides in `~/.config/c-thru-pane/agents.json`, and wires MCP configs safely with `cthru wire` (creating `.bak` backups first).
- **Chrome + Vivaldi ready:** Uses native `chrome.sidePanel` and `chrome.tabGroups` where available, and falls back gracefully to a docked popup window and session-persisted opt-in tab sets on Vivaldi builds using Tab Stacks.
- **Built for Raspberry Pi + Tailscale:** One async Python (`uv`) daemon (~35–60 MB RAM, ~0% idle CPU, bounded in-memory buffers so your SD card isn't thrashed). Zero-build MV3 extension—no Node required on any machine.

Read [SECURITY.md](SECURITY.md) for the full threat model and security guarantees.

---

## 1. Install & Start the Pi Hub

```bash
git clone https://github.com/Qaudy/c-thru-pane.git
cd c-thru-pane
uv sync
```

Start the Hub (WS Gateway on `127.0.0.1:8765`, strictly localhost-only MCP Server on `127.0.0.1:8766`):

```bash
uv run cthru serve
```

Side-panel chat turns time out after 180 seconds without a line of agent output or exit, or after 900 seconds total. Set `cthru serve --chat-idle-timeout SECONDS --chat-wall-timeout SECONDS` to change those limits.

Chat workspaces use `workspaces/<device_id>/<agent_id>` under the hub's state directory. Existing flat workspaces stay available for manual recovery. If a legacy directory occupies a new device directory's path, the hub moves it under `workspaces/.legacy/` before creating the device directory.

### Expose the Extension Gateway Privately via Tailscale Serve

Only port `8765` (`/ws`) is exposed to your private tailnet—never expose port `8766` (`/mcp`)!

```bash
tailscale serve --bg --https=8765 http://127.0.0.1:8765
```

Check your tailnet hostname with `tailscale status`; your Hub URL will be:
```
wss://<your-pi-name>.<your-tailnet>.ts.net:8765/ws
```

### Optional: Run 24/7 with `systemd --user`

```bash
mkdir -p ~/.config/systemd/user
cp deploy/c-thru-pane.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now c-thru-pane
```

---

## 2. Pair Each Browser (Home Vivaldi, Work Chrome, etc.)

Create a unique, revocable 256-bit token per browser/device:

```bash
uv run cthru pair home-vivaldi --label "Home Vivaldi"
uv run cthru pair work-chrome --label "Work Chrome"
```

Manage or instantly disconnect a device anytime:
```bash
uv run cthru devices
uv run cthru status
uv run cthru revoke work-chrome
```

---

## 3. Load the Extension (Chrome, Vivaldi, Brave, Edge — Zero Build Step)

1. Copy the [`extension/`](extension/) folder to your Mac, Windows, or Linux machine (no `npm install` or build step needed).
2. Open your extensions page:
   - **Chrome / Brave / Edge:** `chrome://extensions`
   - **Vivaldi:** `vivaldi://extensions`
3. Enable **Developer mode**, click **Load unpacked**, and select the `extension/` folder.
4. Click the **C-Thru Pane** toolbar icon (opens the native Side Panel in Chrome, or a slim side window in Vivaldi if Side Panel isn't enabled; in Vivaldi you can also add it as a Web Panel!).
5. Open the **Settings** tab:
   - **Pi Hub WebSocket URL:** `wss://<your-pi>.<your-tailnet>.ts.net:8765/ws`
   - **Device Name:** `home-vivaldi` (or `work-chrome`)
   - **Pairing Token:** paste the token printed by `cthru pair`
   - **Safety Mode:**
     - **Work Strict** (recommended on work machines): read-only auto, every click/type/nav prompts, `javascript_eval` disabled.
     - **Home Balanced:** reads & scrolls auto, prompt once per domain per session, `javascript_eval` & cross-origin nav always prompt.
     - **Read-Only:** inspection only.
6. Click **Save Settings** → **Connect**.
7. Click **+ Attach Tab** (or drag any tab into an agent's color-coded Tab Group in Chrome) to opt a tab in!

---

## 4. Auto-Discover & Wire Your Agents on the Pi

Inspect all auto-discovered built-ins, Hermes profiles (`~/.hermes/profiles/*`), and custom entries from `~/.config/c-thru-pane/agents.json`:

```bash
uv run cthru agents
```

Wire `c-thru-pane` into all detected configs (`~/.claude.json`, `~/.codex/config.toml`, `~/.hermes/config.yaml`, and every `~/.hermes/profiles/<profile>/config.yaml`) with one command (defaults to `--stdio` so side-panel chats inherit `CTHRU_SCOPED_TOKEN` device locking, and creates `.bak` backups before editing):

```bash
uv run cthru wire --dry-run   # preview changes without touching files
uv run cthru wire             # wire all detected agents & Hermes profiles (stdio)
uv run cthru wire --agent ivy # wire a single agent or Hermes profile
uv run cthru wire --http      # alternatively wire localhost Streamable HTTP
```

Need a manual snippet for a specific agent, profile, or any custom MCP client (`cursor`, `goose`, `my-bot`)?

```bash
uv run cthru config-snippets
uv run cthru config-snippets --agent ivy
uv run cthru config-snippets --agent my-bot
```

Each agent identifies itself via `--agent <slug>` (or `?agent=<slug>`) so it gets its own isolated color-coded tab group/set:
- **Built-ins:** **Antigravity** (Blue), **Codex** (Emerald), **Claude Code** (Orange), **Hermes** (Purple)
- **Hermes Profiles (`~/.hermes/profiles/<name>`):** Automatically discovered with deterministic WCAG-AA palette colors and launched with `hermes -p <name> chat -q ...`
- **Any Custom MCP Agent (`[a-z0-9][a-z0-9._-]{0,31}`):** Connect with `cthru stdio --agent <slug>` or `?agent=<slug>` for instant dynamic color & tab-group isolation — or customize names, colors, or `"hidden": true` in `~/.config/c-thru-pane/agents.json`.

---

## 5. Development & Tests

```bash
uv sync --extra dev
uv run --offline pytest -q
node tests/test_extension_policy.mjs
```
