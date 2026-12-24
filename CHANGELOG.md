# Changelog

All notable changes to **C-Thru Pane** are documented here.

## v1.4.0 — 2026-12-24

### Added
- **Show an agent once:** press **+**, then **Show Claude how**, and do a task in the open tab. C-Thru writes down the steps, you check them and save, and any agent can repeat the task from **Activity**. Mark the values that change and it asks for them each time. The agent follows the steps with its normal approvals. Passwords, card details and one-time codes are never recorded, and other typed text stays hidden and is not saved unless you choose to keep it.

## v1.3.0 — 2026-12-23

### Added
- **Past chats:** New chat now keeps the old chat on the Hub for 30 days (up to 200) instead of deleting it. The clock icon lists and searches them across agents. A reopened chat carries on with the agent's own memory, or with the saved messages if the agent no longer has it, and it remembers which sites you haven't trusted.

### Fixed
- A chat no longer gets stuck on an error when the agent's own app has deleted the conversation. It carries on from the saved messages.

## v1.2.0 — 2026-12-23

### Added
- **Undo for New chat:** a cleared chat can be brought back for 8 seconds.
- **Queue a message while an agent works:** it's sent when the agent finishes. If the agent fails or you press Stop, it goes back in the message box instead.
- **Retry** on a message that failed.
- **Unsent text is kept** for each agent, also when the panel closes. It's held in memory only and is gone when the browser quits.
- **A pulsing dot** in the agent selector when another agent has replied, in that agent's colour. An agent that is still working now shows a spinner in the list.
- The panel shows how long an agent has been working.
- **Alt+C opens the panel** (Control+Shift+C on a Mac). Change it at `chrome://extensions/shortcuts`.
- Chat errors say what happened and what to do next, with buttons such as Retry, Reconnect and Switch agent.

### Changed
- More room for the chat: the agent selector, New chat, Pause, Activity and Settings share one bar, Attach tab is the **+** in the message box, and the message box is slimmer. The connection only shows when something is wrong.
- Approval prompts take up much less of the panel. Long commands show three lines and **Show all of it**, and the site's address now comes before the page's own title.

## v1.1.1 — 2026-12-23

### Added
- **Antigravity asks first too:** in side-panel chats that involve a site you haven't trusted, Antigravity's own tools (shell, files, web) need your approval in the panel, like Claude's. Read-only schedules now block them as well.
- **Hermes's own questions show up in the panel:** when Hermes (over its API) flags a command as dangerous, you now get Allow and Deny in C-Thru. Before, nothing appeared and the chat hung.

### Fixed
- Side-panel Hermes forgot earlier messages in the same chat when it ran through the Hermes API, because C-Thru sent the session ID under a name Hermes doesn't read.
- `cthru status` printed a long error when run within seconds of a Hub restart. It now says the Hub may still be starting.

## v1.1.0 — 2026-12-22

### Added
- **Asks before an agent uses your Hub machine:** when a side-panel chat involves a site you haven't trusted, Claude's own tools (shell, files, web fetches) need your approval, shown in full in the panel. **Allow, and trust this site** stops the questions for that site. Codex runs with a read-only sandbox in those chats. Trust is set only by you, under **Settings → Sites You Use**; email, social, forum and code-hosting sites always ask.
- **Lasting activity log:** what agents did is kept across Hub restarts in `activity.jsonl` (private, secrets redacted, size-limited). Read it with `cthru log`.
- **Every side-panel agent starts with the page:** Codex, Antigravity and Hermes now get the snapshot of the active tab that only Claude had, which saves them a step.
- **Easier updates:** when newer files are in the extension's folder, the side panel offers a one-click **Reload**. It also says when the Hub is the older one, and `cthru status` and `cthru doctor` name any browser on a different version.
- **Learns the sites you use:** C-Thru counts, on your Hub only, how many days you chat about each site and with which agent. **Settings → Sites You Use** shows the list, suggests trusting sites you use often, and can clear the history. It never trusts a site by itself.
- **Hand off to another agent:** **Hand off** on the newest reply passes the task, the tabs you tick and the last reply to another agent. Agents can ask to do it themselves with the new `handoff` tool, which always needs your approval of the full brief.
- **Watches:** pick an element on a page and press **Watch** to get a notification when it changes, passes a number, or says something. Checks open the page briefly in a background tab and use no AI. Optionally an agent then takes over with a prompt.
- **Schedules:** run a prompt with an agent on a timer, under **Settings → Automations**. Runs are read-only unless you say otherwise, and pause themselves after three failures.

### Fixed
- Checkboxes and fields wrapped in their label (`<label><input> I agree</label>`) now show their name to agents, and can be found by it.
- Very long text could freeze the Hub for half a minute while it was checked for secrets.
- The whole Hub froze for several seconds while listing Antigravity's models (on browser connect and `cthru status`). The list now loads in the background.
- `cthru doctor` warns when an older service file caps the Hub at 180 MB, which slowed side-panel agents down. New installs already use 2 GB.

## v1.0.3 — 2026-12-22

### Added
- **Site notes agents actually use:** side-panel chat now includes the saved tips for the site in the active tab (that site only, and only when they are new to the chat). Each site keeps an optional note of yours, which agents cannot change, and up to 8 short dated tips from agents. Existing notes are converted automatically.
- **Reminder after real work:** after 10 browser actions on a site without a saved tip, the tool result carries one line asking the agent to save what it learned. Nothing is added at startup.
- **Automatic tidy-up:** sites no agent has used for 90 days move to `site_notes.archive.json` the next time notes are saved. Sites with a note of yours are never archived.

### Changed
- Side-panel Claude streams its reply token by token and needs fewer model round-trips per turn.
- `site_notes_get` without a domain returns site names only, and `site_notes_set` adds one tip at a time (`replaces` fixes or deletes one) for sites open in the agent's attached tabs. `example.com` and `www.example.com` now share an entry.

### Fixed
- A damaged `site_notes.json` was silently overwritten by the next save; it is now kept as `site_notes.damaged-<time>.json`.

### Security Fixes
- **Embedded sites need their own approval:** in Home Balanced, approving a site for the session no longer covers actions inside a cross-origin iframe on it.
- **Approval prompts show the full text:** typed text, form values, and dialog replies are no longer cut short, and notifications too long to show in full no longer offer one-click Allow.

## v1.0.2 — 2026-12-21

### Added
- **Turn-finished notifications:** when a side-panel chat turn finishes or fails while the panel is closed, C-Thru shows a desktop notification with the start of the reply (or the error). Clicking it opens the panel. Cancelled turns stay silent.
- **Lint gates in CI:** `ruff` (correctness rules) for the Hub and ESLint (`eslint.config.mjs`) for the extension now run on every push and pull request.

### Fixed
- A corrupt or unreadable config made every `cthru` command crash with `NameError` instead of reporting which file failed to load.
- A browser tool call that arrived while the extension was still finishing its Hub handshake could hang until the agent's timeout instead of being told to retry.
- Saving or deleting a site note in Settings failed silently; errors now show in the panel's error banner and a successful save shows "Saved".

### Changed
- Side panel: 46px header, flat hairline Settings sections instead of cards within cards, smaller page titles, and a connection status that wraps instead of truncating in narrow panels.

## v1.0.1 — 2026-12-20

Security hardening release addressing all findings from the `v1.0.0` security sweep.

### Security Fixes
- **Fail-closed cross-origin & `about:blank` new-tab clicks:** `handleClickOpenedTabs` now enforces same-origin checks in both `Work Strict` and `Home Balanced` (never auto-opening/auto-attaching cross-origin or opaque-origin `_blank` / `window.open` tabs without user approval) and refuses to auto-attach delayed `about:blank` popups outside `Autonomous` mode.
- **`file_upload` safety parity:** Wired `file_upload` into `SENSITIVE_TARGET_TOOLS`, `assertSafeTarget`, `INTERACTIVE_NAV_TOOLS`, `canAllowDomain` exclusions, and `file://` denial; added `mime_type` to approval summaries and strict base64 padding validation.
- **`site_notes_set` policy & secret redaction:** Enforced browser Pause / `Read-Only` checks on agent `site_notes_set`, protected user-authored (`updated_by="user"`) notes from agent overwrite/deletion, and expanded `sanitize_site_note_text` (idempotently on write and load) to redact quoted/JSON/colon secrets, JWTs, AWS, GitHub, OpenAI/Anthropic, Slack tokens, and PEM private keys.
- **Windows compatibility & updater hardening:** Antigravity (`agy`) now passes `--settings` via a private `0600` per-turn file in `runtime/` (compatible with Windows `.cmd`/`.bat` shims); Windows `cthru update` enforces printable-ASCII `--repo-url`, escapes Unicode single quotes, creates its temp `.ps1` exclusively in private `runtime/`, and resolves `cthru` via `Get-Command -CommandType Application`.

## v1.0.0 — 2026-12-18

First stable `1.0` release.

### Highlights
- **Cross-platform `cthru update`:** Works smoothly across **Linux** (`systemd --user`), **macOS** (`launchctl kickstart -k` for `com.cthrupane.hub`), and **Windows** (detached PowerShell unlock + `'C-Thru Hub'` Scheduled Task restart), automatically refreshes wired agent skills (`cthru wire`, skippable with `--no-wire`), and prints clear numbered step progress and version deltas.
- **File uploads (`file_upload`):** Upload 1–10 files (base64 bytes only, never host file paths; 2.5 MiB total decoded cap) to `<input type="file">` (including open Shadow DOM and iframes) or drag-and-drop dropzones (`ref` or `x`/`y`). Validates plain filenames and `<input accept>`, lists available file inputs on target mismatch, and always requires explicit user approval in Work Strict and Home Balanced modes.
- **Per-page network log scoping:** `read_network_requests` now defaults to `current_page_only=true` (tracking top-frame navigation generations and true `wallTime` request timestamps) so failures from earlier pages in the same tab do not pollute the current page's summary. Pass `current_page_only=false` to inspect earlier pages in the tab.
- **Background new-tab clicks:** Left-clicks on `target="_blank"` links and `window.open` popups open in the background without stealing focus, auto-attach to the agent's tab group (with URL blocklist and Work Strict cross-origin checks), and return `opened_tabs: [{ tab_id, url }]` directly in the `click` result.
- **ETag-cached GitHub Releases update checker:** Extension checks GitHub Releases using `If-None-Match` (`304 Not Modified` does not count against GitHub's rate limit) with a 60-second cooldown on side-panel open, a 5-minute background alarm, and an on-demand **Check for updates** button in Settings.
- **Full 28-tool MCP browser suite:** Includes `batch` (1–15 steps with per-step safety checks), `handle_dialog` (`alert`/`confirm`/`prompt`/`beforeunload`), smart quiet-settling `wait`, multi-frame iframe reading (`include_iframes`, `f1_e1` refs including TinyMCE/srcdoc), hub-persisted per-site notes (`site_notes_get`/`site_notes_set` + Settings UI with secret redaction), inline `<select>` options in `read_page`, overlay-free redacted screenshots, and instant per-agent chat scroll preservation.
- **All 4 first-class CLI adapters verified:** Claude Code, Antigravity (`agy` with scoped session-only MCP allow-rule), Codex, and Hermes (including multi-profile support).

## v0.8.0 — 2026-12-18
- Added ETag-cached 60s/5m GitHub Releases update checker and manual **Check for updates** button in Settings.
- Added background `target="_blank"` / `window.open` click handling with `opened_tabs` and stronger `batch` steering.

## v0.7.0 – v0.7.5 — 2026-12-17 – 2026-12-18
- Implemented `batch`, `handle_dialog`, rich action outcomes, smart quiet-settling `wait`, background-tab layout nudge & 1568px screenshot scaling, multi-frame iframe reading (`f1_e1`, TinyMCE/srcdoc), and hub-persisted per-site notes (`site_notes_get`/`site_notes_set` + Settings UI).
- Fixed `agy` headless MCP permissions (`--settings`), model selector presets, instant chat scroll preservation, overlay hiding during screenshots, inline `<select>` options, and clean redirect/summary network logs.
