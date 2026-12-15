#!/usr/bin/env sh
# C-Thru one-line uninstaller for macOS and Linux.
# Safely removes startup services, surgical MCP config entries, installed skills, global CLI, and config dirs.
set -eu

echo "Uninstalling C-Thru..."

# 1. Stop and remove systemd --user services (Linux) or launchd LaunchAgents (macOS)
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now c-thru-pane >/dev/null 2>&1 || true
  systemctl --user disable --now c-thru-companion >/dev/null 2>&1 || true
  rm -f "$HOME/.config/systemd/user/c-thru-pane.service" "$HOME/.config/systemd/user/c-thru-companion.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

if [ "$(uname -s)" = "Darwin" ] && command -v launchctl >/dev/null 2>&1; then
  UID_NUM="$(id -u)"
  for plist in "$HOME/Library/LaunchAgents/com.cthrupane.hub.plist" "$HOME/Library/LaunchAgents/com.cthrupane.companion.plist"; do
    if [ -f "$plist" ]; then
      launchctl bootout "gui/$UID_NUM" "$plist" >/dev/null 2>&1 || true
      rm -f "$plist"
      echo "  Removed LaunchAgent $plist"
    fi
  done
fi

# 2. Surgically remove ONLY c-thru-pane / c_thru_pane MCP entries (keeps all other agent settings intact)
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY'
import json, pathlib, re

home = pathlib.Path.home()

for json_cfg in (home / ".claude.json", home / ".gemini" / "config" / "mcp_config.json"):
    if json_cfg.is_file():
        try:
            data = json.loads(json_cfg.read_text(encoding="utf-8"))
            if isinstance(data.get("mcpServers"), dict) and "c-thru-pane" in data["mcpServers"]:
                data["mcpServers"].pop("c-thru-pane")
                tmp = json_cfg.with_name(json_cfg.name + ".cthru.tmp")
                tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                tmp.replace(json_cfg)
                print(f"  Removed MCP entry from {json_cfg}")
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
                header = s.split("#", 1)[0].strip()
                skip = bool(re.match(r'^\[mcp_servers\.(?:"c-thru-pane"|\'c-thru-pane\'|c-thru-pane)(\..+)?\]$', header))
            if not skip:
                out.append(line)
        if len(out) != len(lines):
            tmp = codex.with_name(codex.name + ".cthru.tmp")
            tmp.write_text("".join(out), encoding="utf-8")
            tmp.replace(codex)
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
        out = []
        in_mcp = False
        skip_indent = None
        for line in lines:
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if skip_indent is not None:
                if stripped.strip() == "" or indent > skip_indent:
                    continue
                skip_indent = None
            if indent == 0 and stripped.strip() and not stripped.startswith("#"):
                in_mcp = bool(re.match(r"^mcp_servers\s*:", stripped))
            if in_mcp and indent > 0 and re.match(r"""^(?:["']?c_thru_pane["']?)\s*:""", stripped):
                skip_indent = indent
                continue
            out.append(line)
        if len(out) != len(lines):
            tmp = cfg.with_name(cfg.name + ".cthru.tmp")
            tmp.write_text("".join(out), encoding="utf-8")
            tmp.replace(cfg)
            print(f"  Removed MCP entry from {cfg}")
    except Exception:
        pass
PY
fi

# 3. Remove installed c-thru-pane SKILL.md folders
for skill_dir in \
  "$HOME/.gemini/config/skills/c-thru-pane" \
  "$HOME/.claude/skills/c-thru-pane" \
  "$HOME/.codex/skills/c-thru-pane" \
  "$HOME/.hermes/skills/c-thru-pane"
do
  if [ -d "$skill_dir" ]; then
    rm -rf "$skill_dir"
    echo "  Removed skill $skill_dir"
  fi
done

# 4. Uninstall global uv tool
if command -v uv >/dev/null 2>&1; then
  uv tool uninstall c-thru-pane >/dev/null 2>&1 || true
elif [ -x "$HOME/.local/bin/uv" ]; then
  "$HOME/.local/bin/uv" tool uninstall c-thru-pane >/dev/null 2>&1 || true
fi

# 5. Remove C-Thru config, tokens, workspaces, and chat history
rm -rf "$HOME/.cthru" "$HOME/.config/c-thru-pane"
if [ -n "${XDG_CONFIG_HOME:-}" ] && [ -d "$XDG_CONFIG_HOME/c-thru-pane" ]; then
  rm -rf "$XDG_CONFIG_HOME/c-thru-pane"
fi
if [ -n "${CTHRU_HOME:-}" ] && [ -d "$CTHRU_HOME" ]; then
  rm -rf "$CTHRU_HOME"
fi

echo ""
echo "C-Thru uninstalled. Your agents and their other settings were left untouched."
echo "Final steps:"
echo "  1. Open chrome://extensions and click Remove on C-Thru (and delete the unzipped extension folder)."
echo "  2. If you cloned the repo manually, delete that folder too (e.g. rm -rf ~/c-thru-pane)."
