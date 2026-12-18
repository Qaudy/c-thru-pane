# Running, Deployment & Startup

This guide covers connecting remote browsers, running C-Thru automatically at startup on Linux, macOS, and Windows, waking closed browsers with `cthru companion`, and updating or uninstalling C-Thru.

---

## Local vs. Remote Connections

| Setup | How to connect | Hub WebSocket URL |
| :--- | :--- | :--- |
| **Local (same machine)** | No tunnel or TLS needed—connect directly on loopback. | `ws://127.0.0.1:8765/ws` |
| **Remote via Tailscale Serve *(recommended)*** | On the Hub host, run `tailscale serve --bg --https=8765 http://127.0.0.1:8765`. | `wss://<host>.<tailnet>.ts.net:8765/ws` |
| **Remote via SSH tunnel** | On your browser machine, run `ssh -N -L 8765:127.0.0.1:8765 user@your-server`. | `ws://127.0.0.1:8765/ws` |
| **Remote via Caddy / Nginx / Cloudflare Tunnel** | Proxy `https://your-host.example` → `http://127.0.0.1:8765` with WebSocket upgrade enabled. | `wss://your-host.example/ws` |

> [!IMPORTANT]
> Only port `8765` (`/ws` and `/companion`) should ever be tunneled or proxied. Port `8766` (`/mcp` and `/internal/*`) stays strictly bound to `127.0.0.1`. `ws://` is allowed only on loopback; any remote hostname requires `wss://`.

---

## Always-On Startup

### Linux & Raspberry Pi (`systemd --user`)

Generate and enable a user service for your installed Hub (preserves your current `PATH` and sets `MemoryMax=2G`):

```bash
cthru install-service              # writes ~/.config/systemd/user/c-thru-pane.service (--dry-run to preview)
systemctl --user daemon-reload
systemctl --user enable --now c-thru-pane
sudo loginctl enable-linger "$USER" # required on headless Pi / Linux so the Hub starts at boot without login
```

**Verify after reboot:** reboot without logging in, then confirm your browser extension reconnects automatically (or SSH in and run `cthru doctor`).

To customize paths or chat timeouts (defaults: `180s` idle, `900s` wall-clock), run `systemctl --user edit c-thru-pane`:

```ini
[Service]
WorkingDirectory=/path/to/c-thru-pane
ExecStart=
ExecStart=/path/to/cthru serve --chat-idle-timeout 180 --chat-wall-timeout 900
```

### macOS (`launchd` LaunchAgent)

`cthru install-service` is Linux-only (`systemd --user`). On macOS, run `cthru serve` at login with a user LaunchAgent. Stop any foreground `cthru serve` with Ctrl+C first:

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

Verify with `cthru doctor` and `cthru status` (logs: `~/Library/Logs/c-thru-pane.log`). After `cthru update` on macOS, restart the LaunchAgent with:

```bash
launchctl kickstart -k "gui/$(id -u)/com.cthrupane.hub"
```

**Stop or remove:**
```bash
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist"
rm -f "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist"
```

### Native Windows (Task Scheduler)

On native Windows, use Task Scheduler to run `cthru serve` **when you sign in** (not as `SYSTEM`). Open a fresh, **non-elevated PowerShell** window as the same user who installed `cthru` and signed in to your agent CLIs. Stop any foreground `cthru serve` first:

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
        -Trigger $trigger -Principal $principal -Settings $settings -Force
}
```

**Start now and verify:**
```powershell
Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' | Select-Object TaskName, State
cthru doctor
cthru status
```

**Stop or remove:**
```powershell
Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'
Unregister-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -Confirm:$false
```

**Using WSL2 instead?** Install and run `cthru` inside your WSL2 distro with the Linux commands. Use `systemd --user` only if systemd is enabled in that distro.

---

## Wake a Closed Browser (`cthru companion`)

Let agents wake a closed browser locally or remotely (zero open ports, zero SSH, no admin rights). Supported browsers: `chrome`, `vivaldi`, `brave`, `edge`, `chromium` *(Arc is not supported by `cthru companion`)*.

**1. Pair a companion on the Hub** (binds a wake-only `ctc_` token to an existing paired browser device):
```bash
cthru companion pair home-pc --device my-browser
```

**2. Run the companion on the browser machine** (`--mode ask` prompts via native OS dialog; `--mode auto` opens immediately; `--save` stores settings `0600` in `~/.cthru/companion.json`):

*Linux / macOS:*
```bash
cthru companion run --hub-url wss://<your-hub>/companion --id home-pc --token <ctc-token> --browser chrome --mode auto --save
```

*Windows (PowerShell):*
```powershell
cthru companion run --hub-url wss://<your-hub>/companion --id home-pc --token <ctc-token> --browser chrome --mode auto --save
```
*(Use `ws://127.0.0.1:8765/companion` if the Hub and browser are on the same machine.)*

**3. Auto-start at login** (Windows Registry Run key, macOS LaunchAgent, or Linux `systemd --user`):
```bash
cthru companion install-startup --dry-run
cthru companion install-startup
```
*(Takes effect on next login; run `cthru companion run` to start immediately in the current session.)*

---

## Updating & Uninstalling

### Update

```bash
cthru update
```

- **Linux:** pulls/upgrades the Hub, refreshes wired agent skills (`cthru wire`), restarts `c-thru-pane.service` if active, and notifies you if the extension changed.
- **macOS:** pulls/upgrades the Hub, refreshes wired agent skills (`cthru wire`), restarts the `com.cthrupane.hub` LaunchAgent via `launchctl kickstart -k` if loaded, and notifies you if the extension changed.
- **Windows:** hands off to a temporary PowerShell updater so `cthru.exe` unlocks cleanly, refreshes wired skills, stops and restarts the `'C-Thru Hub'` Scheduled Task if running, and notifies you if the extension version changed.
- Pass `--no-wire` to skip skill refresh, `--no-restart` to skip service restart, or `--dry-run` to preview commands.

### Uninstall

**Linux, macOS, WSL2:**
```bash
curl -LsSf https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.sh | sh
```

**Windows (PowerShell):**
```powershell
iex (irm https://raw.githubusercontent.com/Qaudy/c-thru-pane/main/uninstall.ps1)
```

Both uninstallers stop and remove C-Thru's startup services (Linux `systemd` Hub & companion, macOS `launchd` Hub & companion, Windows `'C-Thru Hub'` Scheduled Task & Companion Run key), surgically remove `c-thru-pane` / `c_thru_pane` MCP entries from Antigravity, Claude, Codex, and Hermes configs, remove installed `c-thru-pane` `SKILL.md` folders, uninstall `cthru`, and delete `~/.cthru` (plus legacy `~/.config/c-thru-pane` / `CTHRU_HOME`). Finally, click **Remove** on **C-Thru** in `chrome://extensions`.
