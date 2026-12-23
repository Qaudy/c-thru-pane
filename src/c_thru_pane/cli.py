"""Command-line interface for C-Thru Pane (`cthru`)."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import math
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

from aiohttp import web

from .activity import read_activity
from .agents import ENV_VAR_NAME_RE, VALID_TRANSPORTS, discover_agents
from .chat_runner import (
    DEFAULT_CHAT_IDLE_TIMEOUT,
    DEFAULT_CHAT_WALL_TIMEOUT,
    DEFAULT_HERMES_API_URL,
    DEFAULT_HERMES_TRANSPORT,
    AgentChatRunner,
)
from .companion import CompanionSettings, install_companion_startup, run_companion
from .protocol import BROWSER_NAMES
from .config import ConfigStore, default_config_dir
from .hub import BridgeHub
from .mcp_server import build_mcp_app
from .security import normalize_agent_id, validate_device_id
from .stdio_bridge import run_stdio_bridge
from .wire import install_agent_skills, render_config_snippets, wire_agents
from .ws_gateway import build_ws_gateway_app


async def _run_servers(
    store: ConfigStore,
    ws_port: int,
    mcp_port: int,
    *,
    chat_idle_timeout: float,
    chat_wall_timeout: float,
    strict_agent_tokens: bool = True,
    hermes_transport: str = DEFAULT_HERMES_TRANSPORT,
    hermes_api_url: str = DEFAULT_HERMES_API_URL,
    hermes_api_key_env: str | None = None,
    allow_remote_hermes_api: bool = False,
) -> None:
    created_mcp = store.ensure_mcp_token()
    created_admin = store.ensure_admin_token()
    hub = BridgeHub(store)
    chat_runner = AgentChatRunner(
        store,
        hub=hub,
        mcp_port=mcp_port,
        idle_timeout=chat_idle_timeout,
        wall_timeout=chat_wall_timeout,
        hermes_transport=hermes_transport,
        hermes_api_url=hermes_api_url,
        hermes_api_key_env=hermes_api_key_env,
        allow_remote_hermes_api=allow_remote_hermes_api,
    )

    ws_app = build_ws_gateway_app(store, hub, chat_handler=chat_runner)
    mcp_app = build_mcp_app(store, hub, port=mcp_port, strict_agent_tokens=strict_agent_tokens)

    ws_runner = web.AppRunner(ws_app)
    mcp_runner = web.AppRunner(mcp_app)
    await ws_runner.setup()
    await mcp_runner.setup()

    ws_site = web.TCPSite(ws_runner, "127.0.0.1", ws_port)
    mcp_site = web.TCPSite(mcp_runner, "127.0.0.1", mcp_port)
    try:
        try:
            await ws_site.start()
        except OSError as exc:
            exc._cthru_port = ws_port  # type: ignore[attr-defined]
            raise
        try:
            await mcp_site.start()
        except OSError as exc:
            exc._cthru_port = mcp_port  # type: ignore[attr-defined]
            raise
    except OSError:
        await ws_runner.cleanup()
        await mcp_runner.cleanup()
        raise

    # Fill the model-list cache now, so the first browser to connect does not wait for it.
    warm_models = asyncio.create_task(asyncio.to_thread(hub.list_agents))
    automations = asyncio.create_task(hub.automations.run_forever())

    print("C-Thru Pane Hub running:")
    print(f"  Extension WS Gateway (expose via tailscale serve): ws://127.0.0.1:{ws_port}/ws")
    print(f"  Local Agent MCP Server (strictly localhost-only):  http://127.0.0.1:{mcp_port}/mcp")
    print(f"  Config dir (0700): {store.config_dir}")
    if created_mcp:
        print(f"  Created local MCP token at:   {store.mcp_token_path} (chmod 0600)")
    if created_admin:
        print(f"  Created local admin token at: {store.admin_token_path} (chmod 0600)")
    print("Press Ctrl+C to stop.", flush=True)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        await stop_event.wait()
    finally:
        warm_models.cancel()
        automations.cancel()
        await ws_runner.cleanup()
        await mcp_runner.cleanup()


def _local_admin_request(
    store: ConfigStore,
    path: str,
    *,
    method: str = "GET",
    mcp_port: int | None = None,
) -> dict | None:
    """Call localhost admin endpoint bypassing HTTP_PROXY so tokens never leak to external proxies."""
    port = mcp_port or store.config.mcp_port
    token = store.read_local_admin_token()
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except OSError:  # includes URLError, and the TimeoutError of a Hub that is still starting
        return None


def _cmd_pair(store: ConfigStore, args: argparse.Namespace) -> int:
    rec, token = store.pair_device(
        args.device_id,
        label=args.label or args.device_id,
        allow_chat=not args.no_chat,
        allow_mcp=not args.no_mcp,
    )
    print(f"Paired device '{rec.device_id}' (label: {rec.label})")
    print(f"  allow_chat={rec.allow_chat}  allow_mcp={rec.allow_mcp}")
    print("\nCopy this device token into the C-Thru Pane side panel (shown ONCE):")
    print(f"\n  {token}\n")
    print("Expose the WS gateway privately on your tailnet with:")
    print(f"  tailscale serve --bg --https=8765 http://127.0.0.1:{store.config.ws_port}")
    print("Then set Hub URL in your browser to:  wss://<your-pi>.<tailnet>.ts.net:8765/ws")
    return 0


def _cmd_devices(store: ConfigStore) -> int:
    store.reload_if_changed()
    if not store.config.devices:
        print("No paired devices yet. Run: cthru pair <device-id>")
        return 0
    for dev in store.config.devices.values():
        status = "REVOKED" if dev.revoked else "active"
        seen = (
            datetime.fromtimestamp(dev.last_seen).strftime("%Y-%m-%d %H:%M:%S")
            if dev.last_seen
            else "never"
        )
        print(
            f"- {dev.device_id:18s} [{status:7s}] chat={dev.allow_chat} mcp={dev.allow_mcp} last_seen={seen}"
        )
    return 0


def _cmd_revoke(store: ConfigStore, device_id: str, mcp_port: int | None = None) -> int:
    try:
        clean_id = validate_device_id(device_id)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    quoted = urllib.parse.quote(clean_id, safe="")
    live = _local_admin_request(
        store, f"/internal/revoke/{quoted}", method="POST", mcp_port=mcp_port
    )
    ok = store.revoke_device(clean_id)
    if not ok and not (live and live.get("revoked")):
        print(f"Unknown device '{clean_id}'", file=sys.stderr)
        return 1
    extra = " and disconnected active WebSocket" if live else ""
    print(f"Revoked device '{clean_id}'{extra}.")
    return 0


def _cmd_status(store: ConfigStore, mcp_port: int | None = None) -> int:
    port = mcp_port or store.config.mcp_port
    data = _local_admin_request(store, "/internal/status", method="GET", mcp_port=port)
    if data is None:
        print(f"Hub is not running on 127.0.0.1:{port}, or is still starting. Try again in a few seconds.")
        return 1
    browsers = data.get("browsers") or []
    if not browsers:
        print("Hub is running. No browsers currently connected.")
        return 0
    print(f"Hub is running. Connected browsers ({len(browsers)}):")
    for b in browsers:
        state = "PAUSED" if b["paused"] else "active"
        print(
            f"- {b['device_id']} ({b['label']}) | {state} | mode={b['safety_mode']} | tabs={b['attached_tabs_by_agent']}"
        )
    for line in _version_mismatches(browsers, data.get("hub_version")):
        print(f"  ! {line}")
    return 0


def _version_mismatches(browsers: list[Any], hub_version: Any) -> list[str]:
    """One line per connected browser whose extension version differs from the running Hub's."""
    if not isinstance(hub_version, str) or not hub_version:
        return []
    return [
        f"{b['device_id']} runs extension v{b['extension_version']}, but the Hub is v{hub_version} — "
        "update the older one (`cthru update`, or Reload in the C-Thru side panel)."
        for b in browsers
        if isinstance(b, dict) and b.get("extension_version") not in (None, hub_version)
    ]


def _cmd_mcp_token(
    store: ConfigStore,
    *,
    agent: str | None = None,
    rotate: bool = False,
    revoke: bool = False,
    list_tokens: bool = False,
) -> int:
    if list_tokens:
        agents = store.list_agent_mcp_tokens()
        if not agents:
            print("No per-agent bound MCP tokens configured yet. Run: cthru mcp-token <agent>")
            return 0
        for aid in agents:
            print(aid)
        return 0

    if agent is not None:
        try:
            clean_agent = normalize_agent_id(agent)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if revoke:
            removed = store.revoke_agent_mcp_token(clean_agent)
            if not removed:
                print(f"No bound MCP token found for agent '{clean_agent}'.", file=sys.stderr)
                return 1
            print(f"Revoked bound MCP token for agent '{clean_agent}'.")
            return 0
        if rotate:
            tok = store.rotate_agent_mcp_token(clean_agent)
            print(f"Rotated bound MCP token for '{clean_agent}' (saved to {store.agent_token_path(clean_agent)}):")
            print(tok)
            return 0
        tok, _ = store.ensure_agent_mcp_token(clean_agent)
        print(tok)
        return 0

    if revoke:
        print("--revoke requires an agent ID (e.g. `cthru mcp-token claude --revoke`).", file=sys.stderr)
        return 1

    if rotate:
        tok = store.ensure_mcp_token(rotate=True)
        print(f"Rotated MCP token (saved to {store.mcp_token_path}):")
        print(tok)
    else:
        store.ensure_mcp_token(rotate=False)
        print(store.read_local_mcp_token() or "")
    return 0


def _cmd_agents(store: ConfigStore, *, as_json: bool = False) -> int:
    registry = discover_agents(store)
    if as_json:
        print(json.dumps([spec.to_wire_dict() for spec in registry.values()], indent=2))
        return 0
    if not registry:
        print("No agents discovered.")
        return 0
    print(f"{'ID':16s} {'NAME':16s} {'ADAPTER':12s} {'PROFILE':14s} {'COLOR':9s} {'INSTALLED':9s} SOURCE")
    for spec in registry.values():
        prof = spec.profile or "-"
        inst = "yes" if spec.installed else "no"
        print(
            f"{spec.id:16s} {spec.name:16s} {spec.adapter:12s} {prof:14s} "
            f"{spec.color:9s} {inst:9s} {spec.source}"
        )
    return 0


def _cmd_wire(store: ConfigStore, args: argparse.Namespace) -> int:
    transport = "http" if args.http else "stdio"
    try:
        results = wire_agents(
            store,
            agent_filter=args.agent,
            transport=transport,
            dry_run=args.dry_run,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not results:
        print(
            "No supported agent configs or CLIs detected (~/.gemini/config, ~/.claude.json, ~/.codex, ~/.hermes).\n"
            "Pass --agent <antigravity|claude|codex|hermes|<profile>> to wire a specific config, or run `cthru config-snippets`."
        )
        return 0

    skill_results: list = []
    if not getattr(args, "no_skills", False):
        skill_results = install_agent_skills(results, dry_run=args.dry_run)

    mode_label = "DRY RUN — " if args.dry_run else ""
    print(f"{mode_label}C-Thru Pane MCP wiring ({transport} transport):")
    had_error = False
    for r in (*results, *skill_results):
        loc = str(r.path) if r.path is not None else "(manual)"
        if r.status == "wired":
            bak = f" (backup: {r.backup_path})" if r.backup_path else ""
            print(f"  [wired]      {r.target:24s} -> {loc}{bak}")
        elif r.status == "would_wire":
            bak = f" (would backup to: {r.backup_path})" if r.backup_path else " (would create)"
            print(f"  [would-wire] {r.target:24s} -> {loc}{bak}")
        elif r.status == "unchanged":
            print(f"  [unchanged]  {r.target:24s} -> {loc}")
        elif r.status == "manual":
            print(f"  [manual]     {r.target:24s} — {r.detail}")
        else:
            had_error = True
            print(f"  [error]      {r.target:24s} -> {loc}: {r.detail}", file=sys.stderr)
    return 1 if had_error else 0


def _cmd_config_snippets(store: ConfigStore, *, agent_id: str | None = None) -> int:
    try:
        print(render_config_snippets(store, agent_id=agent_id), end="")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def _detect_project_root() -> Path | None:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file() and (parent / "src" / "c_thru_pane").is_dir():
            return parent
    return None


def _detect_uv_binary() -> str | None:
    found = shutil.which("uv")
    if found:
        return str(Path(found).resolve())
    names = ("uv.exe", "uv") if os.name == "nt" else ("uv",)
    for name in names:
        local_uv = Path.home() / ".local" / "bin" / name
        if local_uv.is_file() and os.access(local_uv, os.X_OK):
            return str(local_uv)
    return None


def _systemd_quote(arg: str) -> str:
    if any(ch.isspace() or ch in {'"', "\\"} for ch in arg):
        escaped = arg.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return arg


def _render_systemd_unit(
    *,
    ws_port: int = 8765,
    mcp_port: int = 8766,
    hermes_transport: str = DEFAULT_HERMES_TRANSPORT,
    uv_bin: str | None = None,
    project_root: Path | None = None,
) -> str:
    if project_root is not None and uv_bin is not None:
        working_dir = str(project_root)
        cmd = [uv_bin, "run", "cthru", "serve"]
    else:
        working_dir = str(project_root) if project_root is not None else "%h"
        cmd = [sys.executable, "-m", "c_thru_pane.cli", "serve"]

    if ws_port != 8765:
        cmd.extend(["--ws-port", str(ws_port)])
    if mcp_port != 8766:
        cmd.extend(["--mcp-port", str(mcp_port)])
    if hermes_transport != DEFAULT_HERMES_TRANSPORT:
        cmd.extend(["--hermes-transport", hermes_transport])

    exec_start = " ".join(_systemd_quote(part) for part in cmd)
    cur_path = os.environ.get("PATH", "").strip()
    lines = [
        "# Generated by `cthru install-service`",
        "[Unit]",
        "Description=C-Thru Pane Multi-Agent Hub",
        "After=network-online.target tailscaled.service",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={working_dir}",
        *([f"Environment={_systemd_quote(f'PATH={cur_path}')}"] if cur_path else []),
        f"ExecStart={exec_start}",
        "Restart=on-failure",
        "RestartSec=3",
        "MemoryMax=2G",
        "NoNewPrivileges=true",
        "PrivateTmp=true",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ]
    return "\n".join(lines)


def _cmd_install_service(args: argparse.Namespace) -> int:
    for label, port in (("--ws-port", args.ws_port), ("--mcp-port", args.mcp_port)):
        if not (1 <= port <= 65535):
            print(f"Invalid {label} '{port}' (must be 1-65535).", file=sys.stderr)
            return 1

    uv_bin = _detect_uv_binary()
    project_root = _detect_project_root()
    unit_text = _render_systemd_unit(
        ws_port=args.ws_port,
        mcp_port=args.mcp_port,
        hermes_transport=args.hermes_transport,
        uv_bin=uv_bin,
        project_root=project_root,
    )

    if args.dry_run:
        print(unit_text, end="")
        return 0

    output_path = (
        Path(args.output).expanduser()
        if args.output
        else Path.home() / ".config" / "systemd" / "user" / "c-thru-pane.service"
    )
    if output_path.is_symlink():
        print(f"Refusing to overwrite symlink: {output_path}", file=sys.stderr)
        return 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(unit_text, encoding="utf-8")
    try:
        os.chmod(output_path, 0o644)
    except OSError:
        pass

    print(f"Wrote systemd user service to: {output_path}")
    print("\nNext steps:")
    print("  systemctl --user daemon-reload")
    print("  systemctl --user enable --now c-thru-pane")
    print('  sudo loginctl enable-linger "$USER"   # required on headless Linux/Pi to start at boot without login')
    print("\nAcceptance test:")
    print("  Reboot without logging in, then verify the browser extension reconnects or run: cthru doctor")
    return 0


def _tcp_probe(host: str, port: int, *, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _fetch_internal_status(store: ConfigStore, mcp_port: int) -> tuple[dict | None, str | None]:
    """Fetch /internal/status bypassing HTTP_PROXY; never exposes tokens in return values."""
    token = store.read_local_admin_token() or store.read_local_mcp_token()
    url = f"http://127.0.0.1:{mcp_port}/internal/status"
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                return data, None
            return None, f"127.0.0.1:{mcp_port}/internal/status returned unexpected payload."
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return None, (
                f"127.0.0.1:{mcp_port}/internal/status rejected local credentials (HTTP {exc.code})."
            )
        return None, f"127.0.0.1:{mcp_port}/internal/status returned HTTP {exc.code}."
    except (urllib.error.URLError, OSError, TimeoutError):
        return None, (
            f"127.0.0.1:{mcp_port}/internal/status is not reachable — start the Hub with: cthru serve"
        )
    except json.JSONDecodeError:
        return None, f"127.0.0.1:{mcp_port}/internal/status returned invalid JSON."


def _check_systemd_linger() -> bool:
    user = os.environ.get("USER") or getpass.getuser()
    if user and Path(f"/var/lib/systemd/linger/{user}").exists():
        return True
    loginctl = shutil.which("loginctl")
    if loginctl and user:
        try:
            proc = subprocess.run(
                [loginctl, "show-user", user, "-p", "Linger", "--value"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip().lower() == "yes":
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    return False


DEFAULT_UPDATE_REPO_URL = "git+https://github.com/Qaudy/c-thru-pane.git"


def _git_rev_head(git_bin: str, project_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(project_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            rev = proc.stdout.strip()
            return rev or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _git_extension_changed(
    git_bin: str,
    project_root: Path,
    old_head: str | None,
    new_head: str | None,
) -> bool:
    if not old_head or not new_head or old_head == new_head:
        return False
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(project_root), "diff", "--name-only", old_head, new_head, "--", "extension/"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def _read_installed_extension_version() -> str | None:
    try:
        proc = subprocess.run(
            [sys.executable, "-c", "import c_thru_pane; print(getattr(c_thru_pane, '__extension_version__', ''))"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            ver = proc.stdout.strip()
            return ver or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _ps_single_quote(value: str) -> str:
    # PowerShell treats ASCII ' and Unicode curly single quotes (\u2018-\u201b) as delimiters
    escaped = value
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        escaped = escaped.replace(q, q + q)
    return "'" + escaped + "'"


def _platform_label() -> str:
    if sys.platform == "darwin":
        return "macOS"
    if sys.platform == "win32":
        return "Windows"
    if sys.platform.startswith("linux"):
        return "Linux"
    return sys.platform


def _restart_hub_service() -> tuple[str, str]:
    """Restart the OS background service for C-Thru Hub if installed & active.

    Returns (status, message) where status is 'restarted', 'skipped', or 'failed'.
    """
    if sys.platform.startswith("linux"):
        systemctl_bin = shutil.which("systemctl")
        if not systemctl_bin:
            return "skipped", "systemctl not found"
        try:
            active_proc = subprocess.run(
                [systemctl_bin, "--user", "is-active", "c-thru-pane"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if active_proc.returncode == 0 and active_proc.stdout.strip() == "active":
                restart_proc = subprocess.run(
                    [systemctl_bin, "--user", "restart", "c-thru-pane"],
                    check=False,
                )
                if restart_proc.returncode == 0:
                    return "restarted", "Restarted systemd user service: c-thru-pane"
                return (
                    "failed",
                    "Failed to restart c-thru-pane.service — run: systemctl --user restart c-thru-pane",
                )
        except (OSError, subprocess.SubprocessError) as exc:
            return "failed", f"Could not check systemd service: {exc}"
        return "skipped", "No active systemd service (c-thru-pane)"

    if sys.platform == "darwin":
        launchctl_bin = shutil.which("launchctl")
        plist = Path.home() / "Library" / "LaunchAgents" / "com.cthrupane.hub.plist"
        if not launchctl_bin or not plist.exists():
            return "skipped", "No macOS LaunchAgent installed (com.cthrupane.hub)"
        uid = os.getuid() if hasattr(os, "getuid") else None
        if uid is None:
            return "skipped", "Could not determine user UID for launchctl"
        target = f"gui/{uid}/com.cthrupane.hub"
        try:
            check_proc = subprocess.run(
                [launchctl_bin, "print", target],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if check_proc.returncode == 0:
                kick_proc = subprocess.run(
                    [launchctl_bin, "kickstart", "-k", target],
                    check=False,
                )
                if kick_proc.returncode == 0:
                    return "restarted", f"Restarted macOS LaunchAgent: {target}"
                return (
                    "failed",
                    f"Failed to restart LaunchAgent — run: launchctl kickstart -k {target}",
                )
        except (OSError, subprocess.SubprocessError) as exc:
            return "failed", f"Could not check macOS LaunchAgent: {exc}"
        return "skipped", "macOS LaunchAgent not currently loaded"

    return "skipped", f"Manual restart if running in background ({_platform_label()})"


def _launch_windows_self_update(
    uv_bin: str,
    repo_url: str,
    *,
    old_ext_ver: str = "",
    no_restart: bool = False,
    no_wire: bool = False,
) -> int:
    """Spawn a detached PowerShell updater that waits for cthru.exe to exit before running uv."""
    import tempfile
    import uuid

    if (
        not repo_url.isascii()
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch in "'\"`$;|&<>()" for ch in repo_url)
    ):
        print("Error: --repo-url contains disallowed characters.", file=sys.stderr)
        return 1

    ps_bin = shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"
    runtime_dir = default_config_dir() / "runtime"
    try:
        runtime_dir.mkdir(parents=True, exist_ok=True)
        script_dir = runtime_dir
    except OSError:
        script_dir = Path(tempfile.gettempdir())
    script_path = script_dir / f"cthru_update_{uuid.uuid4().hex}.ps1"
    pid = os.getpid()
    allow_restart = "$false" if no_restart else "$true"
    allow_wire = "$false" if no_wire else "$true"
    script_text = "\n".join(
        [
            "$ErrorActionPreference = 'Continue'",
            f"$parentPid = {pid}",
            f"$uvBin = {_ps_single_quote(uv_bin)}",
            f"$repoUrl = {_ps_single_quote(repo_url)}",
            f"$oldExtVer = {_ps_single_quote(old_ext_ver)}",
            f"$allowRestart = {allow_restart}",
            f"$allowWire = {allow_wire}",
            "Write-Host 'C-Thru Pane Updater (Windows)' -ForegroundColor Cyan",
            "try { Wait-Process -Id $parentPid -Timeout 15 -ErrorAction SilentlyContinue } catch {}",
            "Start-Sleep -Milliseconds 300",
            "$wasTaskRunning = $false",
            "try {",
            "  $task = Get-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\\' -ErrorAction SilentlyContinue",
            "  if ($task -and $task.State -eq 'Running') {",
            "    $wasTaskRunning = $true",
            "    Write-Host '[1/3] Stopping C-Thru Hub scheduled task...'",
            "    Stop-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\\' -ErrorAction SilentlyContinue",
            "  }",
            "} catch {}",
            "Get-Process | Where-Object { $_.Path -like '*uv\\tools\\c-thru-pane*' } | Stop-Process -Force -ErrorAction SilentlyContinue",
            "Get-Process cthru -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
            "Start-Sleep -Milliseconds 300",
            "Write-Host '[1/3] Upgrading C-Thru Hub via uv...'",
            "& $uvBin tool install --force --upgrade --from $repoUrl 'c-thru-pane'",
            "$rc = $LASTEXITCODE",
            "if ($rc -eq 0 -and $allowWire) {",
            "  Write-Host '[2/3] Refreshing wired agent skills (cthru wire)...'",
            "  $cthruCmd = Get-Command -CommandType Application cthru -ErrorAction SilentlyContinue",
            "  if ($cthruCmd) { & $cthruCmd.Source wire | Out-Null }",
            "}",
            "if ($allowRestart -and $wasTaskRunning) {",
            "  Write-Host '[3/3] Restarting C-Thru Hub scheduled task...'",
            "  Start-ScheduledTask -TaskName 'C-Thru Hub' -TaskPath '\\' -ErrorAction SilentlyContinue",
            "}",
            "if ($rc -eq 0) {",
            "  Write-Host ''",
            "  Write-Host 'C-Thru Hub updated.' -ForegroundColor Green",
            "  try {",
            "    $toolPy = Join-Path $env:APPDATA 'uv\\tools\\c-thru-pane\\Scripts\\python.exe'",
            "    if (-not (Test-Path $toolPy)) { $toolPy = Join-Path $env:LOCALAPPDATA 'uv\\tools\\c-thru-pane\\Scripts\\python.exe' }",
            "    if ($oldExtVer -and (Test-Path $toolPy)) {",
            "      $newExtVer = (& $toolPy -c 'import c_thru_pane; print(c_thru_pane.__extension_version__)' 2>$null).Trim()",
            "      if ($newExtVer -and $newExtVer -ne $oldExtVer) {",
            "        Write-Host \"Extension updated ($oldExtVer -> $newExtVer) — download c-thru-extension.zip from:\" -ForegroundColor Yellow",
            "        Write-Host \"  https://github.com/Qaudy/c-thru-pane/releases/tag/v$newExtVer\"",
            "        Write-Host 'and click Reload in chrome://extensions.'",
            "      }",
            "    }",
            "  } catch {}",
            "} else {",
            "  Write-Host \"Update failed with exit code $rc.\" -ForegroundColor Red",
            "}",
            "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue",
            "exit $rc",
            "",
        ]
    )
    fd = os.open(str(script_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(script_text)
    except Exception:
        script_path.unlink(missing_ok=True)
        raise
    subprocess.Popen(
        [ps_bin, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
        close_fds=True,
    )
    print("Handing off update to PowerShell so cthru.exe can unlock and upgrade cleanly...")
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    from . import __extension_version__, __version__

    repo_url = str(getattr(args, "repo_url", None) or DEFAULT_UPDATE_REPO_URL).strip()
    if not (repo_url.startswith("https://") or repo_url.startswith("git+https://")):
        print("Error: --repo-url must start with https:// or git+https://", file=sys.stderr)
        return 1

    uv_bin = _detect_uv_binary()
    project_root = _detect_project_root()
    is_git_checkout = project_root is not None and (project_root / ".git").exists()
    use_git_mode = is_git_checkout and not getattr(args, "force_tool", False)
    no_restart = bool(getattr(args, "no_restart", False))
    no_wire = bool(getattr(args, "no_wire", False))

    git_bin: str | None = None
    commands: list[list[str]] = []
    if use_git_mode:
        git_bin = shutil.which("git")
        if not git_bin:
            print("Error: git not found on PATH.", file=sys.stderr)
            return 1
        commands.append([git_bin, "-C", str(project_root), "pull", "--ff-only"])
        if uv_bin:
            commands.append([uv_bin, "sync", "--directory", str(project_root)])
    else:
        if not uv_bin:
            print("Error: uv not found on PATH. Re-run the installer from README.md.", file=sys.stderr)
            return 1
        commands.append([uv_bin, "tool", "install", "--force", "--upgrade", "--from", repo_url, "c-thru-pane"])

    if args.dry_run:
        print(f"C-Thru Pane Updater — dry run (v{__version__} · {_platform_label()})")
        print("Would execute:")
        for cmd in commands:
            print(f"  {' '.join(cmd)}")
        if not no_wire:
            print("  cthru wire   (refresh wired skills & MCP configs)")
        if not no_restart:
            print(f"  restart background service if active ({_platform_label()})")
        return 0

    if sys.platform == "win32" and not use_git_mode:
        assert uv_bin is not None
        return _launch_windows_self_update(
            uv_bin,
            repo_url,
            old_ext_ver=__extension_version__,
            no_restart=no_restart,
            no_wire=no_wire,
        )

    old_head = _git_rev_head(git_bin, project_root) if (use_git_mode and git_bin and project_root) else None
    old_ext_ver = __extension_version__
    mode_label = "git checkout" if use_git_mode else "uv tool"
    print(f"C-Thru Pane Updater (v{__version__} · {_platform_label()} · {mode_label})")
    print("[1/3] Upgrading C-Thru Hub...")

    for cmd in commands:
        print(f"  $ {' '.join(cmd)}")
        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            print(f"Error: update step failed with exit code {proc.returncode}.", file=sys.stderr)
            if use_git_mode:
                print("Hint: commit or stash local changes, or run `git pull` manually.", file=sys.stderr)
            else:
                print("Hint: verify internet access and `uv --version`, then retry `cthru update`.", file=sys.stderr)
            return proc.returncode

    if use_git_mode and git_bin and project_root:
        new_head = _git_rev_head(git_bin, project_root)
        extension_updated = _git_extension_changed(git_bin, project_root, old_head, new_head)
        new_ext_ver = None
    else:
        new_ext_ver = _read_installed_extension_version()
        extension_updated = bool(old_ext_ver and new_ext_ver and new_ext_ver != old_ext_ver)

    if no_wire:
        print("[2/3] Skipping agent skill refresh (--no-wire).")
    else:
        print("[2/3] Refreshing wired agent skills...")
        wire_cmd: list[str] | None = None
        if use_git_mode and uv_bin and project_root:
            wire_cmd = [uv_bin, "run", "--directory", str(project_root), "cthru", "wire"]
        else:
            cthru_bin = shutil.which("cthru")
            if cthru_bin:
                wire_cmd = [cthru_bin, "wire"]
        if wire_cmd:
            wire_proc = subprocess.run(wire_cmd, capture_output=True, text=True, check=False)
            if wire_proc.returncode == 0:
                wired_count = sum(1 for ln in wire_proc.stdout.splitlines() if "[wired]" in ln)
                if wired_count:
                    print(f"  Refreshed {wired_count} wired target(s).")
                else:
                    print("  Agent skills & MCP configs already up to date.")
            else:
                print("  Warning: `cthru wire` failed — run `cthru wire` manually to refresh skills.", file=sys.stderr)
        else:
            print("  Skipped (cthru binary not on PATH; run `cthru wire` manually).")

    if no_restart:
        print("[3/3] Skipping background service restart (--no-restart).")
    else:
        print("[3/3] Checking background service...")
        svc_status, svc_msg = _restart_hub_service()
        if svc_status == "failed":
            print(f"  Warning: {svc_msg}", file=sys.stderr)
        else:
            print(f"  {svc_msg}")

    if new_ext_ver and new_ext_ver != old_ext_ver:
        print(f"\nC-Thru Hub updated (v{old_ext_ver} -> v{new_ext_ver}).")
    else:
        print("\nC-Thru Hub updated.")
    if extension_updated:
        if use_git_mode:
            print("Extension files changed — click Reload on C-Thru in chrome://extensions.")
        else:
            print(
                f"Extension updated ({old_ext_ver} -> {new_ext_ver}) — download c-thru-extension.zip from:"
            )
            print(f"  https://github.com/Qaudy/c-thru-pane/releases/tag/v{new_ext_ver}")
            print("and click Reload in chrome://extensions.")
    return 0


def _cmd_log(store: ConfigStore, lines: int, agent: str | None) -> int:
    recent = deque(
        (e for e in read_activity(store.config_dir) if agent is None or e.get("agent_id") == agent), maxlen=max(lines, 1)
    )
    if not recent:
        print("Nothing logged yet.")
    for e in recent:
        when = datetime.fromtimestamp(float(e.get("ts") or 0)).strftime("%Y-%m-%d %H:%M:%S")
        rest = " ".join(
            f"{k}={json.dumps(v, ensure_ascii=False) if isinstance(v, str) and not v.isalnum() else v}"
            for k, v in e.items()
            if k not in {"ts", "event"}
        )
        print(f"{when}  {e.get('event')}  {rest}")
    return 0


def _cmd_doctor(store: ConfigStore, args: argparse.Namespace) -> int:
    ws_port = args.ws_port if args.ws_port is not None else store.config.ws_port
    mcp_port = args.mcp_port if args.mcp_port is not None else store.config.mcp_port
    hermes_api_url = args.hermes_api_url

    checks: list[dict[str, str]] = []

    def add_check(name: str, status: str, message: str) -> None:
        checks.append({"name": name, "status": status, "message": message})

    # 1. Config directory & state.json
    if not store.config_dir.exists():
        add_check(
            "config_dir",
            "WARN",
            f"{store.config_dir} does not exist yet (created on first `cthru serve` or `cthru pair`).",
        )
    elif not store.config_dir.is_dir():
        add_check("config_dir", "FAIL", f"{store.config_dir} exists but is not a directory.")
    else:
        perm_warn = ""
        if os.name == "posix":
            mode = stat.S_IMODE(store.config_dir.stat().st_mode)
            if mode != 0o700:
                perm_warn = f" (mode {mode:04o}, expected 0700 — run: chmod 700 {store.config_dir})"

        if store.state_path.exists():
            try:
                parsed_state = json.loads(store.state_path.read_text(encoding="utf-8"))
                if not isinstance(parsed_state, dict):
                    raise ValueError("state.json root is not an object")
            except (OSError, ValueError, json.JSONDecodeError):
                add_check("config_dir", "FAIL", f"{store.state_path} is unreadable or corrupt JSON.")
            else:
                if perm_warn:
                    add_check("config_dir", "WARN", f"{store.config_dir} readable{perm_warn}")
                else:
                    add_check("config_dir", "PASS", f"{store.config_dir} (0700) and state.json are readable.")
        else:
            if perm_warn:
                add_check("config_dir", "WARN", f"{store.config_dir} exists{perm_warn}; state.json not created yet.")
            else:
                add_check("config_dir", "WARN", f"{store.config_dir} exists, but state.json is not created yet.")

    # 2. Hub WS port
    ws_up = _tcp_probe("127.0.0.1", ws_port, timeout=1.0)
    if ws_up:
        add_check("hub_ws", "PASS", f"127.0.0.1:{ws_port} is listening.")
    else:
        add_check("hub_ws", "FAIL", f"127.0.0.1:{ws_port} is not reachable — start the Hub with: cthru serve")

    # 3. Hub Internal Status
    status_data, status_err = _fetch_internal_status(store, mcp_port)
    connected_browsers: int | None = None
    if status_data is not None:
        raw_browsers = status_data.get("browsers")
        browsers = raw_browsers if isinstance(raw_browsers, list) else []
        raw_agents = status_data.get("agents")
        agents = raw_agents if isinstance(raw_agents, list) else []
        connected_browsers = len(browsers)
        add_check(
            "hub_internal",
            "PASS",
            f"127.0.0.1:{mcp_port}/internal/status OK ({connected_browsers} browser(s) connected, {len(agents)} agent(s) available).",
        )
        mismatches = _version_mismatches(browsers, status_data.get("hub_version"))
        if mismatches:
            add_check("versions", "WARN", " ".join(mismatches))
    else:
        add_check("hub_internal", "FAIL", status_err or f"127.0.0.1:{mcp_port}/internal/status unreachable.")

    # 4. Paired devices
    active_devices = sum(1 for d in store.config.devices.values() if not d.revoked)
    revoked_devices = sum(1 for d in store.config.devices.values() if d.revoked)
    if active_devices == 0:
        add_check(
            "paired_devices",
            "WARN",
            f"0 active paired devices ({revoked_devices} revoked) — run: cthru pair <device>",
        )
    elif connected_browsers is not None and connected_browsers >= 1:
        add_check(
            "paired_devices",
            "PASS",
            f"{connected_browsers} browser(s) connected ({active_devices} active paired, {revoked_devices} revoked).",
        )
    elif connected_browsers == 0:
        add_check(
            "paired_devices",
            "WARN",
            f"{active_devices} active paired device(s), 0 browsers connected — Hub is up; check extension Settings (URL/device/token) or your SSH/Tailscale tunnel.",
        )
    else:
        add_check(
            "paired_devices",
            "PASS",
            f"{active_devices} active paired device(s) ({revoked_devices} revoked); Hub is not running so live connections cannot be checked.",
        )

    # 5. Linux systemd --user & linger
    if sys.platform.startswith("linux"):
        unit_path = Path.home() / ".config" / "systemd" / "user" / "c-thru-pane.service"
        if unit_path.exists():
            cap = re.search(r"^MemoryMax=(\d+)M\s*$", unit_path.read_text(encoding="utf-8", errors="replace"), re.M)
            if cap and int(cap[1]) < 1024:
                add_check(
                    "systemd_memory",
                    "WARN",
                    f"{unit_path} caps the Hub and its chat agents at {cap[1]} MB, which slows chats down. Set "
                    "MemoryMax=2G in it, then run: systemctl --user daemon-reload && "
                    "systemctl --user restart c-thru-pane.service",
                )
            if _check_systemd_linger():
                add_check("systemd_user", "PASS", f"{unit_path} installed and loginctl linger is enabled.")
            else:
                add_check(
                    "systemd_user",
                    "WARN",
                    f'{unit_path} installed, but loginctl linger is disabled — run: sudo loginctl enable-linger "$USER"',
                )
        else:
            add_check(
                "systemd_user",
                "INFO",
                "User service not installed (optional; run `cthru install-service` for 24/7 headless boot).",
            )

    # 6. Tailscale Serve (optional)
    tailscale_bin = shutil.which("tailscale")
    if tailscale_bin:
        try:
            proc = subprocess.run(
                [tailscale_bin, "serve", "status"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if proc.returncode == 0 and f":{ws_port}" in proc.stdout:
                add_check("tailscale_serve", "PASS", f"Tailscale Serve appears to proxy :{ws_port}.")
            elif proc.returncode == 0:
                add_check(
                    "tailscale_serve",
                    "INFO",
                    f"Tailscale installed, but :{ws_port} not found in `tailscale serve status` (ignore if using localhost or SSH tunnel).",
                )
            else:
                add_check("tailscale_serve", "INFO", "Tailscale installed, could not query `tailscale serve status`.")
        except (OSError, subprocess.SubprocessError):
            add_check("tailscale_serve", "INFO", "Tailscale installed, `tailscale serve status` timed out or failed.")

    # 7. Hermes Gateway API (optional)
    parsed_hermes = urllib.parse.urlparse(hermes_api_url)
    hermes_host = parsed_hermes.hostname or ""
    hermes_port = parsed_hermes.port or (443 if parsed_hermes.scheme == "https" else 80)
    if hermes_host in {"127.0.0.1", "localhost", "::1"}:
        if _tcp_probe(hermes_host, hermes_port, timeout=0.5):
            add_check(
                "hermes_api",
                "PASS",
                f"Hermes Gateway API reachable at {hermes_host}:{hermes_port} (consider `cthru serve --hermes-transport auto`).",
            )
        else:
            add_check(
                "hermes_api",
                "INFO",
                f"Hermes Gateway API not listening at {hermes_host}:{hermes_port} (CLI mode still works).",
            )
    else:
        add_check(
            "hermes_api",
            "INFO",
            f"Skipping TCP probe for non-loopback Hermes API URL ({hermes_host or 'unconfigured'}).",
        )

    has_fail = any(c["status"] == "FAIL" for c in checks)
    if args.as_json:
        print(json.dumps({"ok": not has_fail, "checks": checks}, indent=2))
    else:
        print("C-Thru Pane Doctor:")
        for c in checks:
            print(f"  [{c['status']}] {c['name']}: {c['message']}")
        n_pass = sum(1 for c in checks if c["status"] == "PASS")
        n_warn = sum(1 for c in checks if c["status"] == "WARN")
        n_fail = sum(1 for c in checks if c["status"] == "FAIL")
        print(f"Summary: {n_pass} passed, {n_warn} warnings, {n_fail} failed")

    return 1 if has_fail else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cthru", description="C-Thru Pane — Multi-agent browser hub")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Pi Hub (WS gateway + local MCP server)")
    p_serve.add_argument("--ws-port", type=int, default=None)
    p_serve.add_argument("--mcp-port", type=int, default=None)
    p_serve.add_argument(
        "--chat-idle-timeout", type=float, default=DEFAULT_CHAT_IDLE_TIMEOUT,
        help="Maximum seconds without a line of agent output or exit (default: %(default)s)",
    )
    p_serve.add_argument(
        "--chat-wall-timeout", type=float, default=DEFAULT_CHAT_WALL_TIMEOUT,
        help="Maximum seconds per chat turn (default: %(default)s)",
    )
    tok_group = p_serve.add_mutually_exclusive_group()
    tok_group.add_argument(
        "--strict-agent-tokens",
        action="store_true",
        help="Reject legacy global mcp.token and require per-agent or scoped tokens (now enabled by default)",
    )
    tok_group.add_argument(
        "--allow-legacy-shared-token",
        action="store_true",
        help="Allow legacy shared mcp.token for migration (disables strict per-agent token enforcement)",
    )
    env_hermes_transport = (os.environ.get("CTHRU_HERMES_TRANSPORT") or DEFAULT_HERMES_TRANSPORT).strip().lower()
    p_serve.add_argument(
        "--hermes-transport",
        choices=["cli", "api", "auto"],
        default=env_hermes_transport,
        help="Hermes chat transport: cli (stdin), api (persistent gateway HTTP), or auto (API with CLI fallback)",
    )
    p_serve.add_argument(
        "--hermes-api-url",
        default=os.environ.get("CTHRU_HERMES_API_URL") or DEFAULT_HERMES_API_URL,
        help="Base URL for Persistent Hermes Gateway API (default: %(default)s)",
    )
    p_serve.add_argument(
        "--hermes-api-key-env",
        default=os.environ.get("CTHRU_HERMES_API_KEY_ENV") or None,
        help="Environment variable name holding the Hermes API bearer token",
    )
    p_serve.add_argument(
        "--allow-remote-hermes-api",
        action="store_true",
        default=False,
        help="Allow non-loopback Hermes API URLs (requires https://)",
    )

    p_companion = sub.add_parser("companion", help="Manage outbound desktop browser launch helpers")
    helpers = p_companion.add_subparsers(dest="operation", required=True)
    pair = helpers.add_parser("pair", help="Pair or rotate a companion on the Hub")
    pair.add_argument("companion_id")
    pair.add_argument("--device", required=True)
    pair.add_argument("--label", default="")
    helpers.add_parser("list", help="List paired companions on the Hub")
    helpers.add_parser("revoke").add_argument("companion_id")
    run = helpers.add_parser("run", help="Connect from the graphical desktop login session")
    run.add_argument("--hub-url")
    run.add_argument("--id", dest="companion_id")
    run.add_argument("--token")
    run.add_argument("--browser", choices=BROWSER_NAMES)
    run.add_argument("--mode", choices=["auto", "ask"])
    run.add_argument("--save", action="store_true", help="Save these settings before connecting")
    helpers.add_parser("install-startup").add_argument("--dry-run", action="store_true")

    p_pair = sub.add_parser("pair", help="Create or rotate a pairing token for a browser device")
    p_pair.add_argument("device_id", help="Short device name, e.g. home-vivaldi or work-chrome")
    p_pair.add_argument("--label", default="", help="Friendly display label")
    p_pair.add_argument("--no-chat", action="store_true", help="Disable side-panel chat from this device")
    p_pair.add_argument("--no-mcp", action="store_true", help="Disable MCP control of this device")

    sub.add_parser("devices", help="List paired browser devices")

    p_revoke = sub.add_parser("revoke", help="Revoke and immediately disconnect a browser device")
    p_revoke.add_argument("device_id")
    p_revoke.add_argument("--mcp-port", type=int, default=None)

    p_status = sub.add_parser("status", help="Show live connected browsers from the running hub")
    p_status.add_argument("--mcp-port", type=int, default=None)

    p_log = sub.add_parser("log", help="Show what agents did (kept across Hub restarts)")
    p_log.add_argument("-n", "--lines", type=int, default=40, help="How many recent entries (default: 40)")
    p_log.add_argument("--agent", default=None, help="Only this agent")

    p_tok = sub.add_parser(
        "mcp-token",
        help="Show, rotate, or revoke the local MCP bearer token (global or per-agent bound)",
    )
    p_tok.add_argument(
        "agent",
        nargs="?",
        default=None,
        help="Agent ID for a per-agent bound token (omit for legacy global token)",
    )
    tok_action = p_tok.add_mutually_exclusive_group()
    tok_action.add_argument("--rotate", action="store_true", help="Mint a fresh token")
    tok_action.add_argument("--revoke", action="store_true", help="Revoke an agent's bound token")
    tok_action.add_argument("--list", action="store_true", dest="list_tokens", help="List agents with bound tokens")

    p_stdio = sub.add_parser("stdio", help="Run thin stdio MCP shim connected to local hub")
    p_stdio.add_argument("--agent", default="antigravity")
    p_stdio.add_argument("--device", default=None)
    p_stdio.add_argument("--mcp-port", type=int, default=None)

    p_agents = sub.add_parser("agents", help="List auto-discovered and custom agents")
    p_agents.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_wire = sub.add_parser(
        "wire",
        help="Safely wire c-thru-pane MCP config into Claude Code, Codex, Hermes, and Hermes profiles",
    )
    p_wire.add_argument("--agent", default=None, help="Wire only a specific agent or Hermes profile")
    p_wire.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    p_wire.add_argument(
        "--no-skills",
        action="store_true",
        help="Skip installing the c-thru-pane SKILL.md guidance file into agent skill directories",
    )
    wire_tx = p_wire.add_mutually_exclusive_group()
    wire_tx.add_argument(
        "--stdio",
        action="store_true",
        help="Use stdio bridge (default; inherits CTHRU_SCOPED_TOKEN device locking)",
    )
    wire_tx.add_argument("--http", action="store_true", help="Use localhost Streamable HTTP transport")

    p_snippets = sub.add_parser(
        "config-snippets",
        help="Print Tailscale and MCP configs (all agents or a specific --agent)",
    )
    p_snippets.add_argument("--agent", default=None, help="Print snippet for a specific agent or profile")

    p_install_svc = sub.add_parser(
        "install-service",
        help="Generate and install a systemd --user service unit with detected host paths",
    )
    p_install_svc.add_argument("--dry-run", action="store_true", help="Print unit file without writing")
    p_install_svc.add_argument("--ws-port", type=int, default=8765, help="Hub WebSocket port (default: 8765)")
    p_install_svc.add_argument("--mcp-port", type=int, default=8766, help="Hub local MCP port (default: 8766)")
    p_install_svc.add_argument(
        "--hermes-transport",
        choices=["cli", "auto", "api"],
        default=DEFAULT_HERMES_TRANSPORT,
        help="Hermes chat transport for the service (default: %(default)s)",
    )
    p_install_svc.add_argument(
        "--output",
        default=None,
        help="Custom output path (default: ~/.config/systemd/user/c-thru-pane.service)",
    )

    p_doctor = sub.add_parser(
        "doctor",
        help="Run non-destructive connection, config, and service diagnostics",
    )
    p_doctor.add_argument("--ws-port", type=int, default=None, help="Hub WebSocket port (default: 8765)")
    p_doctor.add_argument("--mcp-port", type=int, default=None, help="Hub local MCP port (default: 8766)")
    p_doctor.add_argument(
        "--hermes-api-url",
        default=os.environ.get("CTHRU_HERMES_API_URL") or DEFAULT_HERMES_API_URL,
        help="Base URL for Persistent Hermes Gateway API (default: %(default)s)",
    )
    p_doctor.add_argument("--json", action="store_true", dest="as_json", help="Output structured JSON")

    p_update = sub.add_parser(
        "update",
        help="Update C-Thru Hub, refresh wired skills, and restart the background service (Linux/macOS/Windows)",
    )
    p_update.add_argument("--dry-run", action="store_true", help="Print update commands without executing")
    p_update.add_argument("--no-restart", action="store_true", help="Skip restarting the background Hub service")
    p_update.add_argument("--no-wire", action="store_true", help="Skip refreshing wired agent skills via `cthru wire`")
    p_update.add_argument("--repo-url", default=DEFAULT_UPDATE_REPO_URL, help="Git HTTPS repository URL for uv tool install")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        store = ConfigStore()
    except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
        cfg_dir = default_config_dir()
        print(
            f"Error: failed to load C-Thru config at {cfg_dir / 'state.json'}: {exc}",
            file=sys.stderr,
        )
        return 1

    if args.command == "companion":
        try:
            if args.operation == "pair":
                record, token = store.pair_companion(args.companion_id, args.device, args.label)
                print(f"Companion {record.companion_id} paired to {record.device_id}\n{token}")
            elif args.operation == "list":
                for rec in store.list_companions():
                    print(rec.companion_id, rec.device_id, "revoked" if rec.revoked else "paired", rec.label, sep="\t")
            elif args.operation == "revoke":
                if not store.revoke_companion(args.companion_id):
                    raise ValueError("Unknown companion ID")
                print(f"Revoked {args.companion_id}")
            elif args.operation == "install-startup":
                print(install_companion_startup(dry_run=args.dry_run))
            else:
                settings = CompanionSettings.load(hub_url=args.hub_url, companion_id=args.companion_id,
                                                  token=args.token, browser=args.browser, mode=args.mode)
                if args.save:
                    settings.save()
                asyncio.run(run_companion(settings))
        except (OSError, ValueError, TypeError, subprocess.CalledProcessError) as exc:
            p_companion.exit(1, f"Companion configuration or startup failed: {exc}\n")
        return 0
    if args.command == "serve":
        if not all(
            math.isfinite(seconds) and seconds > 0
            for seconds in (args.chat_idle_timeout, args.chat_wall_timeout)
        ):
            p_serve.error("Chat timeouts must be finite and positive")
        if args.hermes_transport not in VALID_TRANSPORTS:
            p_serve.error(f"Invalid --hermes-transport '{args.hermes_transport}'")
        if args.hermes_api_key_env and not ENV_VAR_NAME_RE.fullmatch(args.hermes_api_key_env):
            p_serve.error(
                f"Invalid --hermes-api-key-env '{args.hermes_api_key_env}' (must be an env var name)"
            )
        ws_port = args.ws_port or store.config.ws_port
        mcp_port = args.mcp_port or store.config.mcp_port
        serve_kwargs: dict[str, object] = {
            "chat_idle_timeout": args.chat_idle_timeout,
            "chat_wall_timeout": args.chat_wall_timeout,
        }
        if args.allow_legacy_shared_token:
            serve_kwargs["strict_agent_tokens"] = False
        elif args.strict_agent_tokens:
            serve_kwargs["strict_agent_tokens"] = True
        if args.hermes_transport != DEFAULT_HERMES_TRANSPORT:
            serve_kwargs["hermes_transport"] = args.hermes_transport
        if args.hermes_api_url != DEFAULT_HERMES_API_URL:
            serve_kwargs["hermes_api_url"] = args.hermes_api_url
        if args.hermes_api_key_env:
            serve_kwargs["hermes_api_key_env"] = args.hermes_api_key_env
        if args.allow_remote_hermes_api:
            serve_kwargs["allow_remote_hermes_api"] = True
        try:
            asyncio.run(_run_servers(store, ws_port, mcp_port, **serve_kwargs))
        except OSError as exc:
            import errno as _errno
            if exc.errno in {_errno.EADDRINUSE, 10048}:
                busy_port = getattr(exc, "_cthru_port", ws_port)
                print(f"C-Thru Hub is already running (port {busy_port} is in use).", file=sys.stderr)
                if sys.platform.startswith("linux"):
                    print(
                        "Check it with `cthru status`, or run `systemctl --user stop c-thru-pane` first.",
                        file=sys.stderr,
                    )
                else:
                    print("Check it with `cthru status` or stop the existing Hub first.", file=sys.stderr)
                return 1
            raise
        return 0
    if args.command == "pair":
        return _cmd_pair(store, args)
    if args.command == "devices":
        return _cmd_devices(store)
    if args.command == "revoke":
        return _cmd_revoke(store, args.device_id, mcp_port=args.mcp_port)
    if args.command == "log":
        return _cmd_log(store, args.lines, args.agent)
    if args.command == "status":
        return _cmd_status(store, mcp_port=args.mcp_port)
    if args.command == "mcp-token":
        return _cmd_mcp_token(
            store,
            agent=args.agent,
            rotate=args.rotate,
            revoke=args.revoke,
            list_tokens=args.list_tokens,
        )
    if args.command == "stdio":
        asyncio.run(run_stdio_bridge(agent=args.agent, device_id=args.device, mcp_port=args.mcp_port))
        return 0
    if args.command == "agents":
        return _cmd_agents(store, as_json=args.as_json)
    if args.command == "wire":
        return _cmd_wire(store, args)
    if args.command == "config-snippets":
        return _cmd_config_snippets(store, agent_id=args.agent)
    if args.command == "install-service":
        return _cmd_install_service(args)
    if args.command == "doctor":
        return _cmd_doctor(store, args)
    if args.command == "update":
        return _cmd_update(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
