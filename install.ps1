# C-Thru one-line installer for Windows (PowerShell).
# Installs uv (if missing), installs/upgrades cthru globally, and ensures the uv bin directory is on PATH.
$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:CTHRU_REPO_URL) { $env:CTHRU_REPO_URL } else { "git+https://github.com/Qaudy/c-thru-pane.git" }

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "Installing uv..."
    Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    $localBin = Join-Path $env:USERPROFILE ".local\bin"
    if (Test-Path $localBin) {
        $env:PATH = "$localBin;$env:PATH"
    }
}

Write-Host "Installing C-Thru (cthru)..."
uv tool install --upgrade --from $RepoUrl c-thru-pane
uv tool update-shell | Out-Null

$legacyDir = Join-Path $env:USERPROFILE ".config\c-thru-pane"
$cthruDir = Join-Path $env:USERPROFILE ".cthru"
if (-not (Test-Path $legacyDir) -and -not (Test-Path $cthruDir)) {
    New-Item -ItemType Directory -Path $cthruDir -Force | Out-Null
}

$cthruCmd = Get-Command cthru -ErrorAction SilentlyContinue
if ($cthruCmd) {
    Write-Host ""
    Write-Host "C-Thru installed: $($cthruCmd.Source)"
    Write-Host "Next: run 'cthru serve' (open a new terminal if 'cthru' is not recognised yet)."
} else {
    Write-Host ""
    Write-Host "C-Thru installed. Open a new PowerShell window, then run 'cthru serve'."
}
