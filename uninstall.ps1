# C-Thru one-line uninstaller for Windows (PowerShell).
# Safely stops Hub/companion startup entries, removes surgical MCP entries & skills, uninstalls cthru, and deletes config dirs.
$ErrorActionPreference = "Continue"

Write-Host "Uninstalling C-Thru..."

# 1. Stop and unregister Hub scheduled task, companion startup Run key, and running cthru processes
try {
    $task = Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "  Removed Scheduled Task 'C-Thru Hub'"
    }
} catch {}

try {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    if (Get-ItemProperty -Path $runKey -Name "C-Thru Pane Companion" -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $runKey -Name "C-Thru Pane Companion" -ErrorAction SilentlyContinue
        Write-Host "  Removed Companion login startup entry"
    }
} catch {}

Get-Process | Where-Object { $_.Path -like '*uv\tools\c-thru-pane*' } | Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process cthru -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

# 2. Surgically remove ONLY c-thru-pane / c_thru_pane MCP entries using native PowerShell (no system Python needed)
foreach ($jsonPath in @(
    (Join-Path $env:USERPROFILE ".claude.json"),
    (Join-Path $env:USERPROFILE ".gemini\config\mcp_config.json")
)) {
    if (Test-Path $jsonPath) {
        try {
            $data = Get-Content -LiteralPath $jsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($data.mcpServers -and $data.mcpServers.PSObject.Properties['c-thru-pane']) {
                $data.mcpServers.PSObject.Properties.Remove('c-thru-pane')
                $data | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
                Write-Host "  Removed MCP entry from $jsonPath"
            }
        } catch {
            Write-Warning "  Could not update ${jsonPath}: $_"
        }
    }
}

$codexPath = Join-Path $env:USERPROFILE ".codex\config.toml"
if (Test-Path $codexPath) {
    try {
        $lines = Get-Content -LiteralPath $codexPath -Encoding UTF8
        $out = New-Object System.Collections.Generic.List[string]
        $skip = $false
        foreach ($line in $lines) {
            $trim = $line.Trim()
            if ($trim.StartsWith("[")) {
                $hdr = ($trim -split '#', 2)[0].Trim()
                $skip = $hdr -match '^\[mcp_servers\.(?:"c-thru-pane"|''c-thru-pane''|c-thru-pane)(\..+)?\]$'
            }
            if (-not $skip) { $out.Add($line) }
        }
        if ($out.Count -ne $lines.Count) {
            Set-Content -LiteralPath $codexPath -Value $out -Encoding UTF8
            Write-Host "  Removed MCP entry from $codexPath"
        }
    } catch {
        Write-Warning "  Could not update ${codexPath}: $_"
    }
}

$hermesFiles = New-Object System.Collections.Generic.List[string]
$defaultHermes = Join-Path $env:USERPROFILE ".hermes\config.yaml"
if (Test-Path $defaultHermes) { $hermesFiles.Add($defaultHermes) }
$profilesDir = Join-Path $env:USERPROFILE ".hermes\profiles"
if (Test-Path $profilesDir) {
    Get-ChildItem -LiteralPath $profilesDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $cfg = Join-Path $_.FullName "config.yaml"
        if (Test-Path $cfg) { $hermesFiles.Add($cfg) }
    }
}
foreach ($cfg in $hermesFiles) {
    try {
        $lines = Get-Content -LiteralPath $cfg -Encoding UTF8
        $out = New-Object System.Collections.Generic.List[string]
        $inMcp = $false
        $skipIndent = $null
        foreach ($line in $lines) {
            $stripped = $line.TrimStart(' ')
            $indent = $line.Length - $stripped.Length
            if ($null -ne $skipIndent) {
                if ($stripped.Trim() -eq "" -or $indent -gt $skipIndent) { continue }
                $skipIndent = $null
            }
            if ($indent -eq 0 -and $stripped.Trim() -ne "" -and -not $stripped.StartsWith("#")) {
                $inMcp = $stripped -match '^mcp_servers\s*:'
            }
            if ($inMcp -and $indent -gt 0 -and $stripped -match '^(?:["'']?c_thru_pane["'']?)\s*:') {
                $skipIndent = $indent
                continue
            }
            $out.Add($line)
        }
        if ($out.Count -ne $lines.Count) {
            Set-Content -LiteralPath $cfg -Value $out -Encoding UTF8
            Write-Host "  Removed MCP entry from $cfg"
        }
    } catch {
        Write-Warning "  Could not update ${cfg}: $_"
    }
}

# 3. Remove installed c-thru-pane SKILL.md folders
foreach ($skillDir in @(
    (Join-Path $env:USERPROFILE ".gemini\config\skills\c-thru-pane"),
    (Join-Path $env:USERPROFILE ".claude\skills\c-thru-pane"),
    (Join-Path $env:USERPROFILE ".codex\skills\c-thru-pane"),
    (Join-Path $env:USERPROFILE ".hermes\skills\c-thru-pane")
)) {
    if (Test-Path $skillDir) {
        Remove-Item -Recurse -Force -LiteralPath $skillDir -ErrorAction SilentlyContinue
        Write-Host "  Removed skill $skillDir"
    }
}

# 4. Uninstall global uv tool (checking fallback ~/.local/bin/uv.exe too)
$uvExe = (Get-Command uv -ErrorAction SilentlyContinue).Source
if (-not $uvExe) {
    $fallbackUv = Join-Path $env:USERPROFILE ".local\bin\uv.exe"
    if (Test-Path $fallbackUv) { $uvExe = $fallbackUv }
}
if ($uvExe) {
    & $uvExe tool uninstall c-thru-pane | Out-Null
}

# 5. Remove C-Thru config, tokens, workspaces, and chat history
$dirsToRemove = @(
    (Join-Path $env:USERPROFILE ".cthru"),
    (Join-Path $env:USERPROFILE ".config\c-thru-pane")
)
if ($env:CTHRU_HOME) { $dirsToRemove += $env:CTHRU_HOME }
foreach ($dir in ($dirsToRemove | Select-Object -Unique)) {
    if (Test-Path $dir) {
        Remove-Item -Recurse -Force -LiteralPath $dir -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "C-Thru uninstalled. Your agents and their other settings were left untouched."
Write-Host "Final steps:"
Write-Host "  1. Open chrome://extensions and click Remove on C-Thru (and delete the unzipped extension folder)."
Write-Host "  2. If you cloned the repo manually, delete that folder too."
