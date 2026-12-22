# Security Architecture & Threat Model

C-Thru Pane gives AI agents running on your Hub host (laptop, desktop, Raspberry Pi, or VPS) controlled access to live signed-in browsers (Chrome, Vivaldi, Brave, Edge, and Arc). Because the browser holds banking, email, and work sessions, C-Thru is designed **zero-trust by default**.

## 1. Network & Transport Boundaries

| Interface | Bind / Exposure | Authentication | Guardrails |
| :--- | :--- | :--- | :--- |
| **Extension WebSocket (`/ws`)** | `127.0.0.1:8765` (exposed remotely only via Tailscale Serve, SSH tunnel, or TLS reverse proxy) | 256-bit per-device token (`ctdev_...`) sent in the **first WS JSON frame** (never in query strings) | Rejects query-string tokens (`400`), rejects web `Origin` headers (`403`), enforces `wss://` for non-loopback URLs, validates `protocol_version`, per-IP auth lockout (`429`) |
| **Companion WebSocket (`/companion`)** | `127.0.0.1:8765` (same transport as `/ws`) | 256-bit wake-only token (`ctc_...`) sent in the first WS JSON frame | `ctc_` tokens are rejected on `/ws` and `/mcp`. Hub can only send `{"type": "wake", "browser": "<allowlisted-id>"}`—never a command line, binary path, URL, or flags. Rate-limited and deduplicated on both Hub and desktop. |
| **Local MCP Server (`/mcp`)** | `127.0.0.1:8766` **strictly local** (never exposed remotely) | Per-agent bound token (`ctmcp_...`) or ephemeral turn-scoped token (`cts_...`) **enforced by default** (`--allow-legacy-shared-token` for legacy migration) | DNS-rebinding `Host` allowlist (`127.0.0.1`/`localhost`/`[::1]`), strict `Origin`/`Sec-Fetch-Site`/`Referer` checks, per-agent session isolation, 25 actions/min soft per-agent limit |
| **Internal Admin (`/internal/*`)** | `127.0.0.1:8766` **strictly local** | Dedicated `admin.token` (`ctadm_...`) | Never accepts MCP, device, or companion tokens |

All Hub config files live under `~/.cthru` (`0700` directory, `0600` files; legacy `~/.config/c-thru-pane` installs remain supported). Token hashes use SHA-256 with constant-time comparison (`hmac.compare_digest`). If `state.json` becomes unreadable or corrupted on disk, auth and dispatch fail closed until fixed.

## 2. Browser Isolation & Safety Controls

- **Strict Per-Agent Tab Opt-In:** Agents can only see and act on tabs explicitly admitted to that agent (`+ Attach tab` or approved `tabs_create`). Unattached tabs and unapproved `window.open` / `target="_blank"` child tabs are invisible to agents. Detach revokes access *before* calling `chrome.tabs.ungroup()`.
- **No Focus Stealing:** All agent actions run over background CDP (`chrome.debugger`) without activating tabs or focusing windows.
- **Hard-Blocked URLs & Local `file://` Rules:** Browser internals (`chrome://`, `vivaldi://`, `edge://`, `brave://`, `chrome-extension://`) and password managers are always blocked. Users may manually attach local `file://` tabs/PDFs for reading, while agent-initiated `navigate`, `tabs_create`, and `javascript_eval` remain hard-blocked on `file://`.
- **Hardened PDF Extraction:** PDF fetches use `redirect: "error"`, verify final URL parity, fail closed on unreadable streams, and enforce a 25 MiB streaming byte cap.
- **Sensitive Inputs & Embedded Payment Frames:** Password, payment, and OTP inputs—and uninspectable cross-origin iframes (e.g. embedded Stripe card forms)—always require explicit user approval (or are blocked in Work Strict), regardless of session-approved domains.
- **Embedded Sites:** In Home Balanced, approving a site for the session does not cover a different site embedded in it; actions inside that iframe prompt for its own domain. Outside Work Strict, `read_page` still returns the text of cross-origin iframes the browser keeps in the page's process (typically sibling subdomains; Chromium isolates unrelated sites).
- **Fail-Closed Screenshot Redaction:** Screenshots black out password/payment inputs and cross-origin iframes; if redaction geometry cannot be computed, the screenshot fails closed.
- **Untrusted-Content Framing:** All browser-dispatched tool results are wrapped in randomized nonce frames (`[BEGIN UNTRUSTED BROWSER DATA ...]`) to defend against prompt injection. Only Hub-local structured tools (`browsers_list`, `browser_wake`, `chat_post`) return raw JSON.
- **Emergency Controls:** One-click Kill/Pause switch cancels active agent chats and browser actions, clears session approvals, and detaches CDP; 30 actions/min extension circuit breaker auto-pauses on runaway loops.

## 3. Subprocess & CLI Safety

- Side-panel chat adapters launch allowlisted CLIs (`agy`, `claude`, `codex`, `hermes`) via `create_subprocess_exec` (never shell strings). Claude, Codex, and Hermes receive prompts over `stdin` rather than command-line arguments, keeping prompts out of process lists and avoiding OS argument-length limits.
- Session IDs, model names, device IDs, and Hermes profile names pass strict regex validators to prevent flag injection.
- Claude side-panel turns receive a transient `0600` `O_NOFOLLOW` scoped MCP config outside the agent workspace, revoked immediately when the turn finishes or cancels.
- Side-panel agents keep their own tools (including shell and file access), so a hostile page could try to steer one into using them on the Hub machine. Once a chat involves a site you have not trusted (an attached tab, a page it read, or a page Claude fetched itself), Claude's and Antigravity's own tools need your approval in the browser, whatever your CLI settings or safety mode allow, and Codex runs with a read-only sandbox. No answer means no. Only you can trust a site, in the browser; email, social, forum and code-hosting sites always ask.
- When Hermes runs over its API and flags a command as dangerous by its own rules, C-Thru shows its question in the browser and passes on your answer. Its rules are narrower: reading a private file or uploading one is not flagged.
- The untrusted-site check does not cover Hermes, web search results, output of commands an agent ran itself, or agents used outside the side panel. Only attach pages you trust to Hermes. Trusting a site trusts everything it shows, including text written by other people.
- Only you can create watches and schedules, in the side panel; agents have no tool for it. A watch opens the exact page you picked in a background tab outside every agent's group, reads that one element and closes the tab. Read-only runs (the default) are enforced by the Hub: no clicking, typing, navigating or scripts, no shell or file changes for Claude or Antigravity, and a read-only sandbox for Codex. Hermes keeps its own tools even then. Runs that are not read-only follow your normal safety mode.
- Handing a task to another agent also hands over the list of untrusted sites, so it can't be used to avoid the questions above.
- What agents did is logged to `activity.jsonl` in the config directory (0600, secrets redacted). An agent with shell access runs as your user and could edit that file, so treat it as a record, not as tamper-proof evidence.

## 4. Trust Boundaries & Out of Scope

- **Same-OS-user compromise:** Any process running as your local OS user on the Hub machine can read `0600` files in `~/.cthru`. C-Thru protects your browser from prompt injections and cross-agent tab leakage at the protocol boundary, not from a compromised host OS account.
- **User-approved actions:** Actions explicitly approved by the user on an opted-in tab are expected behavior.

## 5. Supported Versions & Reporting a Vulnerability

| Version | Supported |
| :--- | :--- |
| `0.7.x` | Yes |
| `< 0.7.0` | Upgrade to latest |

To report a security vulnerability privately, please use **GitHub Security Advisories** (`Security` → `Advisories` → `New draft security advisory` on [Qaudy/c-thru-pane](https://github.com/Qaudy/c-thru-pane/security/advisories)) rather than opening a public issue. Include reproduction steps and affected versions.
