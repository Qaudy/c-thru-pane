# C-Thru one-line installer for Windows (PowerShell).
# Installs uv (if missing), installs/upgrades cthru globally, and ensures the uv bin directory is on PATH.
$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:CTHRU_REPO_URL) { $env:CTHRU_REPO_URL } else { "git+https://github.com/Qaudy/c-thru-pane.git" }

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required to install C-Thru. Install Git first: https://git-scm.com/install/"
}

$localBin = Join-Path $env:USERPROFILE ".local\bin"
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    if (Test-Path (Join-Path $localBin "uv.exe")) {
        $env:PATH = "$localBin;$env:PATH"
    } elseif (Test-Path (Join-Path $cargoBin "uv.exe")) {
        $env:PATH = "$cargoBin;$env:PATH"
    } else {
        Write-Host "Installing uv..."
        Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
        $env:PATH = "$localBin;$cargoBin;$env:PATH"
    }
}

$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if (-not $uvCmd) {
    throw "uv was not found on PATH after installation. Open a new PowerShell window and retry."
}

# If upgrading over a running Hub, stop it cleanly so Windows releases locks on cthru.exe
$wasTaskRunning = $false
try {
    $task = Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') {
        $wasTaskRunning = $true
        Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
    }
} catch {}
Get-Process | Where-Object { $_.Path -like '*uv\tools\c-thru-pane*' } | Stop-Process -Force -ErrorAction SilentlyContinue
Get-Process cthru -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "Installing C-Thru (cthru)..."
& $uvCmd.Source tool install --force --upgrade --from $RepoUrl c-thru-pane
$installRc = $LASTEXITCODE
if ($installRc -ne 0) {
    if ($wasTaskRunning) {
        Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
    }
    throw "uv tool install failed (exit code $installRc)."
}
& $uvCmd.Source tool update-shell | Out-Null

if (Test-Path $localBin) {
    $env:PATH = "$localBin;$env:PATH"
}

if ($wasTaskRunning) {
    Write-Host "Restarting C-Thru Hub scheduled task..."
    Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\' -ErrorAction SilentlyContinue
}

$cthruCmd = Get-Command cthru -ErrorAction SilentlyContinue
if ($cthruCmd) {
    Write-Host ""
    Write-Host "C-Thru installed: $($cthruCmd.Source)"
    Write-Host "Next: run 'cthru serve' (open a new PowerShell window if 'cthru' is not recognised yet)."
} else {
    Write-Host ""
    Write-Host "C-Thru installed. Open a new PowerShell window, then run 'cthru serve'."
}
