# C-Thru one-line uninstaller for Windows (PowerShell).
# Safely removes surgical MCP config entries, the global CLI, and ~/.cthru (plus legacy ~/.config/c-thru-pane).
$ErrorActionPreference = "SilentlyContinue"

Write-Host "Uninstalling C-Thru..."

$pyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } else { $null }
if ($pyCmd) {
    @'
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
'@ | & $pyCmd -
}

if (Get-Command uv -ErrorAction SilentlyContinue) {
    uv tool uninstall c-thru-pane | Out-Null
}

foreach ($dir in @(
    (Join-Path $env:USERPROFILE ".cthru"),
    (Join-Path $env:USERPROFILE ".config\c-thru-pane")
)) {
    if (Test-Path $dir) {
        Remove-Item -Recurse -Force $dir
    }
}

Write-Host ""
Write-Host "C-Thru uninstalled. Your agents and their other settings were left untouched."
Write-Host "Final steps:"
Write-Host "  1. Open chrome://extensions and click Remove on C-Thru (and delete the unzipped extension folder)."
Write-Host "  2. If you cloned the repo manually, delete that folder too."
