# Agents, Wiring & Hermes Setup

---

## Auto-Discovery & Wiring (`cthru agents` & `cthru wire`)

### 1. Inspect detected agents

```bash
cthru agents
cthru agents --json
```

Lists installed built-in CLIs (`agy`, `claude`, `codex`, `hermes`), every profile under `~/.hermes/profiles/*`, and custom entries in `~/.cthru/agents.json`.

### 2. Wire MCP tools & install the `c-thru-pane` skill

```bash
cthru wire --dry-run            # preview all config & skill changes without writing
cthru wire                      # wire all detected agents + install SKILL.md (stdio)
cthru wire --agent antigravity  # wire a single agent or Hermes profile
cthru wire --http               # wire localhost Streamable HTTP instead of stdio
cthru wire --no-skills          # wire MCP config only; skip installing SKILL.md
```

What `cthru wire` writes (creating `.bak` backups first):

| Agent | MCP Config File | Installed Skill (`SKILL.md`) |
| :--- | :--- | :--- |
| **Antigravity (`agy`)** | `~/.gemini/config/mcp_config.json` | `~/.gemini/config/skills/c-thru-pane/SKILL.md` |
| **Claude Code (`claude`)** | `~/.claude.json` | `~/.claude/skills/c-thru-pane/SKILL.md` |
| **Codex (`codex`)** | `~/.codex/config.toml` | `~/.codex/skills/c-thru-pane/SKILL.md` |
| **Hermes (`hermes` + profiles)** | `~/.hermes/config.yaml` & `~/.hermes/profiles/<profile>/config.yaml` | `~/.hermes/skills/c-thru-pane/SKILL.md` |

Each agent receives its own bound per-agent MCP token (`ctmcp_...`, stored `0600` in `~/.cthru/agent_tokens/<agent>.token`). Strict per-agent token enforcement is **on by default** (`cthru serve --allow-legacy-shared-token` is available for legacy migration).

Need a snippet for any custom MCP client (`cursor`, `goose`, `my-bot`)?

```bash
cthru config-snippets --agent my-bot
```

---

## Hermes Gateway API Setup (`cli` vs. `auto` vs. `api`)

Side-panel chat with **Hermes** and all `~/.hermes/profiles/*` agents supports three transport modes:

| Mode | How it works | Speed | Best for |
| :--- | :--- | :--- | :--- |
| **`cli`** *(default)* | Spawns `hermes [-p <profile>] chat --format stream-json --source cli --oneshot --query-file -` and pipes your prompt over **`stdin`**. | ~2–5s cold start | Zero-config setups without a running Gateway |
| **`auto`** *(recommended with Gateway)* | Streams directly from Hermes Gateway API; falls back to `cli` only if the API is unreachable before connecting (never replays mid-turn disconnects). | Instant first token (~50ms) | Fast when Gateway is up, resilient when stopped |
| **`api`** | Always streams from Hermes Gateway HTTP API (fails fast if unreachable). | Instant first token (~50ms) | Always-on Hermes Gateway setups |

### Shared Gateway Port (`8642`) Routing

Modern Hermes runs one shared local API server on `http://127.0.0.1:8642` and routes profiles by path prefix (check with `hermes gateway status`):
- Default Hermes → `http://127.0.0.1:8642/v1/chat/completions`
- Named profiles → `http://127.0.0.1:8642/p/<profile>/v1/chat/completions`

Pass only the base URL (`http://127.0.0.1:8642`) — C-Thru appends `/p/<profile>/v1/chat/completions` automatically and preserves conversation continuity via `X-Session-Id`.

*Linux / macOS:*
```bash
cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642

# If your Gateway requires a Bearer token, pass the env var NAME (not the raw key):
CTHRU_HERMES_API_KEY="sk-..." cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642 --hermes-api-key-env CTHRU_HERMES_API_KEY
```

*Windows (PowerShell):*
```powershell
cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642

# With a Bearer token env var:
$env:CTHRU_HERMES_API_KEY = "sk-..."
cthru serve --hermes-transport auto --hermes-api-url http://127.0.0.1:8642 --hermes-api-key-env CTHRU_HERMES_API_KEY
```

### Per-Agent Overrides in `~/.cthru/agents.json`

Override display names, transport modes, or custom ports per agent/profile:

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
> **Auth & loopback safety:** Hermes API URLs are restricted to loopback (`127.0.0.1`, `localhost`, `::1`) by default and reject embedded credentials. For loopback URLs, C-Thru auto-reads `API_SERVER_KEY` from `~/.hermes/profiles/<profile>/.env` (falling back to `~/.hermes/.env` and process env) when no explicit key env var is set. Passing `--allow-remote-hermes-api` (or `"allow_remote_api": true`) allows remote hosts **only over `https://`** and never reads local `.env` files. Plaintext secrets are never accepted in `agents.json`.
