#!/usr/bin/env sh
# C-Thru one-line uninstaller for macOS and Linux.
# Safely removes the systemd user service, surgical MCP config entries, global CLI, and ~/.cthru (plus legacy ~/.config/c-thru-pane).
set -eu

echo "Uninstalling C-Thru..."

# 1. Stop and remove systemd --user service (Linux only)
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now c-thru-pane >/dev/null 2>&1 || true
  rm -f "$HOME/.config/systemd/user/c-thru-pane.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

# 2. Surgically remove ONLY c-thru-pane / c_thru_pane MCP entries (keeps all other agent settings intact)
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY'
import json, pathlib, re

home = pathlib.Path.home()

claude = home / ".claude.json"
if claude.is_file():
    try:
        data = json.loads(claude.read_text(encoding="utf-8"))
        if isinstance(data.get("mcpServers"), dict) and "c-thru-pane" in data["mcpServers"]:
            data["mcpServers"].pop("c-thru-pane")
            claude.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"  Removed MCP entry from {claude}")
    except Exception:
        pass

codex = home / ".codex" / "config.toml"
if codex.is_file():
    try:
        lines = codex.read_text(encoding="utf-8").splitlines(keepends=True)
        out, skip = [], False
        for line in lines:
            s = line.strip()
            if s.startswith("["):
                skip = bool(re.match(r"^\[mcp_servers\.c-thru-pane(\..+)?\]$", s))
            if not skip:
                out.append(line)
        if len(out) != len(lines):
            codex.write_text("".join(out), encoding="utf-8")
            print(f"  Removed MCP entry from {codex}")
    except Exception:
        pass

profiles_dir = home / ".hermes" / "profiles"
hermes_files = [home / ".hermes" / "config.yaml"]
if profiles_dir.is_dir():
    hermes_files.extend(sorted(profiles_dir.glob("*/config.yaml")))
for cfg in hermes_files:
    if not cfg.is_file():
        continue
    try:
        lines = cfg.read_text(encoding="utf-8").splitlines(keepends=True)
        out, skip_indent = [], None
        for line in lines:
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if skip_indent is not None:
                if stripped.strip() == "" or indent > skip_indent:
                    continue
                skip_indent = None
            if re.match(r"^c_thru_pane\s*:", stripped):
                skip_indent = indent
                continue
            out.append(line)
        if len(out) != len(lines):
            cfg.write_text("".join(out), encoding="utf-8")
            print(f"  Removed MCP entry from {cfg}")
    except Exception:
        pass
PY
fi

# 3. Uninstall global uv tool
if command -v uv >/dev/null 2>&1; then
  uv tool uninstall c-thru-pane >/dev/null 2>&1 || true
elif [ -x "$HOME/.local/bin/uv" ]; then
  "$HOME/.local/bin/uv" tool uninstall c-thru-pane >/dev/null 2>&1 || true
fi

# 4. Remove C-Thru config, tokens, workspaces, and chat history
rm -rf "$HOME/.cthru" "$HOME/.config/c-thru-pane"

echo ""
echo "C-Thru uninstalled. Your agents and their other settings were left untouched."
echo "Final steps:"
echo "  1. Open chrome://extensions and click Remove on C-Thru (and delete the unzipped extension folder)."
echo "  2. If you cloned the repo manually, delete that folder too (e.g. rm -rf ~/c-thru-pane)."
