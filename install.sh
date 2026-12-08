#!/usr/bin/env sh
# C-Thru one-line installer for macOS and Linux.
# Installs uv (if missing), installs/upgrades cthru globally, and ensures ~/.local/bin is on PATH.
set -eu

REPO_URL="${CTHRU_REPO_URL:-git+https://github.com/Qaudy/c-thru-pane.git}"

if ! command -v uv >/dev/null 2>&1; then
  if [ -x "$HOME/.local/bin/uv" ]; then
    export PATH="$HOME/.local/bin:$PATH"
  elif [ -x "$HOME/.cargo/bin/uv" ]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  else
    echo "Installing uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  fi
fi

echo "Installing C-Thru (cthru)..."
uv tool install --upgrade --from "$REPO_URL" c-thru-pane
uv tool update-shell >/dev/null 2>&1 || true

# Create ~/.cthru home directory (0700) for new installs unless legacy ~/.config/c-thru-pane exists
if [ ! -d "$HOME/.config/c-thru-pane" ] && [ ! -e "$HOME/.cthru" ]; then
  mkdir -p "$HOME/.cthru"
  chmod 700 "$HOME/.cthru" 2>/dev/null || true
fi

export PATH="$HOME/.local/bin:$PATH"

if command -v cthru >/dev/null 2>&1; then
  echo ""
  echo "C-Thru installed: $(command -v cthru)"
  echo "Next: open a new terminal (or run 'export PATH=\"\$HOME/.local/bin:\$PATH\"') and run:"
  echo "  cthru serve"
else
  echo "Installed, but 'cthru' was not found on PATH. Open a new terminal or add \$HOME/.local/bin to PATH." >&2
  exit 1
fi
