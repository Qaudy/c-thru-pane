# Security Architecture — C-Thru Pane

C-Thru Pane gives AI agents running on your Raspberry Pi controlled access to live browsers (Chrome, Vivaldi, Brave, Edge) on your home and work machines. Because browsers hold authenticated sessions and load untrusted web content, **security is enforced at every layer**—never relying solely on LLM prompts.

---

## 1. Network & Transport Isolation

| Surface | Bind Address | Exposure | Authentication |
| :--- | :--- | :--- | :--- |
| **Extension WS Gateway (`/ws`)** | `127.0.0.1:8765` | Fronted via `tailscale serve` (private tailnet + automatic TLS `wss://`) | Per-device 256-bit Bearer token sent in the **first WebSocket auth frame** (never in URL query params) |
| **Local Agent MCP Server (`/mcp`)** | `127.0.0.1:8766` | **Strictly localhost-only** (never exposed via Tailscale Serve) | Ephemeral device-locked session token (`cts_`), per-agent bound 256-bit token (`ctmcp_`, `agent_tokens/<agent>.token`, `0600`), or legacy global `mcp.token` (disable via `--strict-agent-tokens`) + strict `Host` allowlist + rejection of `Origin`/`Referer`/`Sec-Fetch-Site` headers. Local `/internal/*` CLI admin routes use a separate `admin.token` (`ctadm_`, `0600`). |

- **No plaintext remote WS:** The Chrome extension refuses `ws://` for any non-localhost address; remote hubs MUST use `wss://`.
- **Token storage:** Mode-`0600` `state.json` stores SHA-256 digests for device, per-agent MCP, global MCP, and admin tokens. Plaintext local tokens live in mode-`0600` files (`agent_tokens/<agent>.token`, `mcp.token`, `admin.token`) inside the mode-`0700` state directory (`~/.cthru/`, with automatic legacy fallback to `~/.config/c-thru-pane/`). Per-agent tokens cryptographically bind requests to a single normalized `agent_id` (conflicting `?agent=` or `X-Agent-Name` claims return `403` and are audited; manage via `cthru mcp-token <agent> [--rotate | --revoke]`). Device bearer tokens are displayed once at pairing time. The Pi verifies tokens with constant-time comparison (`hmac.compare_digest`).
- **Brute-force rate limiting:** Repeated failed WebSocket auth attempts trigger per-peer exponential cooldowns.
- **Live revocation:** The running hub's admin endpoint immediately disconnects a revoked device. The gateway also checks disk state before admitting new chat turns and sweeps live connections every five seconds to detect revocation or re-pairing even when the browser sends no pings.

---

## 2. Zero-Trust Enforcement Inside Chrome

Even if an agent on the Pi is prompt-injected or compromised, **the Chrome extension itself is the ultimate policy enforcement point**:

1. **Explicit Tab Opt-In Boundary:**
   - Each agent (`antigravity`, `codex`, `claude`, `hermes`) is confined to its own color-coded Chrome Tab Group.
   - An agent can only list, read, or interact with tabs it created inside its group or tabs you explicitly attached (`+ Attach This Tab` or dragged into the group). All other open tabs are invisible and rejected by `tabId`.
2. **Hard-Blocked Origins & Schemes:**
   - Never allowed (cannot be overridden by agents): `chrome://`, `chrome-extension://`, `edge://`, `about:`, `view-source:`, `devtools://`, Chrome Web Store, and a configurable sensitive domain blocklist (defaulting to major password managers & auth vaults).
   - **Local `file://` tabs:** Agent-initiated `navigate("file://...")` and `tabs_create("file://...")` are **always hard-blocked** in both Hub and extension, and `javascript_eval` is disabled on `file://` tabs. A user can explicitly attach an already-open local file tab (e.g., a local PDF) if they enable Chrome's **"Allow access to file URLs"** toggle in `chrome://extensions`; the agent is pinned strictly to that exact file URL (`origin === "null"`).
3. **Tiered Action Permissions + Home/Work Presets:**
   - **Work Strict (default for new devices):** Read-only actions auto-run on opted-in tabs; every click, keystroke, form edit, navigation, or tab creation prompts with an inline **Allow Once / Allow Domain (Session) / Deny** card; `javascript_eval` is **hard-disabled**.
   - **Home Balanced:** Reads/scrolls auto-run; interactive actions prompt once per domain per session; `javascript_eval` and cross-origin navigation always prompt with full preview.
   - **Read-Only:** Blocks all mutating actions regardless of prompts.
4. **Sensitive Data Redaction Before Leaving Chrome:**
   - Password fields (`type="password"`, credit card / OTP `autocomplete` fields) have their values **masked** (`[REDACTED]`) before leaving the browser and trigger a high-risk warning if targeted for input.
   - `read_network_requests` automatically scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Proxy-Authorization`, `X-Auth-Token`, and `X-Csrf-Token` headers inside Chrome before transmission.
5. **Runaway Circuit Breaker & Instant Kill Switch:**
   - Per-agent rate limit (default 30 mutating actions/minute) automatically pauses runaway loops.
   - The persistent **Kill / Pause** switch in the Side Panel and the floating **Pause** pill on the active tab immediately cancel in-flight actions and detach `chrome.debugger`.

---

## 3. Prompt-Injection & Extension Hygiene

- **Untrusted Data Framing:** Every webpage output returned via MCP (`read_page`, `get_page_text`, `tabs_context`, `navigate`, `click`, `screenshot` metadata, `read_console_messages`, `read_network_requests`, `javascript_eval`) is wrapped in per-call random-nonce untrusted-content delimiters, with query and fragment secrets (`?code=`, `#access_token=`) scrubbed. Browser error details use the same delimiters in a separate content block from the hub's error summary.
- **Live TOCTOU Re-Validation & Persistent Kill Switch:** The extension re-checks tab opt-in, URL blocklists, and origin consistency inside the per-tab execution queue right before running each action, and persists the Kill Switch (`cthru_paused`) across service-worker and browser restarts.
- **Closed Shadow DOM Overlay & Known Browser Limits:** The live visual cursor, glow border, and floating Pause pill live inside a `mode: 'closed'` Shadow DOM with `e.isTrusted` checks. Note that in Chromium, untrusted page JS in the main world can still remove/hide DOM host nodes or trigger `window.open()` into an existing Chrome Tab Group—so explicit approval prompts and the Side Panel's persistent Kill Switch remain the primary security boundary.
- **Safe Subprocess Execution for Side-Panel Chat:** Agent CLIs are invoked via `asyncio.create_subprocess_exec` (`shell=False`) with allowlisted binaries, validated session IDs, process-group `SIGTERM -> SIGKILL` cleanup, and dedicated `0700` session working directories. Claude side-panel turns run with `--strict-mcp-config` and an ephemeral device-locked `cts_` token; `cthru stdio` also honors `CTHRU_SCOPED_TOKEN`. (For Codex, Antigravity, and Hermes direct-HTTP global configs, configure them via `cthru stdio` if you want per-chat device locking.)
