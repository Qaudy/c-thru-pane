# Troubleshooting

| What you see | What to check / Fix |
| :--- | :--- |
| **Offline** or **Disconnected** | Run `cthru doctor` on the Hub machine. Verify `cthru serve` is running, the Hub URL is right (`ws://` on localhost only, `wss://` remotely), and the Device Name and token came from the same `cthru pair`. Run `cthru status` to see connected browsers. |
| **Agent missing or not signed in** | Run `cthru agents` on the Hub machine. Sign in to the agent CLI there as the same OS user running the Hub. If using `systemd`, re-run `cthru install-service` so your current `PATH` (including nvm/npm dirs) is captured. |
| **Agent replies without browser tools** | Run `cthru wire` on the Hub machine (or `cthru wire --agent <name>`), then start a fresh chat turn. |
| **401 Unauthorized after upgrading to v0.4.7+** | Strict per-agent MCP tokens are now enforced by default. Run `cthru wire` to switch agent configs to per-agent tokens, or start the Hub with `cthru serve --allow-legacy-shared-token` while migrating. |
| **Windows `Access is denied` during install/upgrade** | A running `cthru serve` or `cthru stdio` process is holding a lock on `uv\tools\c-thru-pane`. Stop `'C-Thru Hub'` (`Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\'`) and re-run `cthru update` (or `install.ps1`). |
| **Local `file://` tab won't read** | Open `chrome://extensions`, click **Details** on **C-Thru**, enable **Allow access to file URLs**, and reload the tab. |
| **Hermes fails in CLI mode** | Run `cthru update` and restart the Hub. Test `hermes --version` and a direct `hermes chat` as the same OS user on the Hub machine. |
| **Codex says "Not inside a trusted directory"** | Modern C-Thru passes `--skip-git-repo-check` automatically. If an older Codex build still requires a Git folder, initialize Git only inside that agent's workspace (`git -C "$HOME/.cthru/workspaces/<device>/codex" init` on Unix, or `git -C "$env:USERPROFILE\.cthru\workspaces\<device>\codex" init` in PowerShell). |
| **Corrupt `state.json`** | C-Thru fails auth closed if `state.json` is malformed. Inspect `~/.cthru/state.json` (or `%USERPROFILE%\.cthru\state.json`) for JSON syntax errors; once fixed, the Hub recovers automatically without restarting. |
