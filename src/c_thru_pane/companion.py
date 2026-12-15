"""Outbound desktop helper for launching locally installed browsers."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import aiohttp
from yarl import URL

from .config import _write_private_json, default_config_dir
from .protocol import BROWSER_NAMES
from .security import validate_device_id

logger = logging.getLogger(__name__)
# Browser names are protocol values. All paths, switches and app names originate here.
_MAC = {"chrome": "Google Chrome", "vivaldi": "Vivaldi", "brave": "Brave Browser",
        "edge": "Microsoft Edge", "chromium": "Chromium"}
_WINDOWS = {"chrome": "Google/Chrome/Application/chrome.exe", "vivaldi": "Vivaldi/Application/vivaldi.exe",
            "brave": "BraveSoftware/Brave-Browser/Application/brave.exe",
            "edge": "Microsoft/Edge/Application/msedge.exe", "chromium": "Chromium/Application/chrome.exe"}
_LINUX = {"chrome": ("google-chrome", "google-chrome-stable"), "vivaldi": ("vivaldi", "vivaldi-stable"),
          "brave": ("brave-browser", "brave-browser-stable"), "edge": ("microsoft-edge", "microsoft-edge-stable"),
          "chromium": ("chromium", "chromium-browser")}


def detect_browsers() -> dict[str, list[str]]:
    system = platform.system()
    found = {}
    for name in BROWSER_NAMES:
        if system == "Darwin":
            app = _MAC[name]
            if any((root / f"{app}.app").is_dir() for root in (Path("/Applications"), Path.home() / "Applications")):
                found[name] = ["/usr/bin/open", "-g", "-a", app]
        elif system == "Windows":
            for base in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
                if base in os.environ:
                    exe = Path(os.environ[base]) / _WINDOWS[name]
                    if exe.is_absolute() and exe.is_file():
                        found[name] = [str(exe)]
                        break
        elif system == "Linux":
            for exe in _LINUX[name]:
                path = shutil.which(exe)
                if path:
                    found[name] = [str(Path(path).resolve())]
                    break
    return found


def validate_hub_url(value: str) -> str:
    url = URL(value)
    if (not url.host or url.user is not None or url.password is not None or url.query_string
            or url.fragment or url.path not in ("/", "/companion")):
        raise ValueError("Specify a Hub WebSocket URL ending in /companion without embedded credentials.")
    if url.scheme != "wss" and not (url.scheme == "ws" and url.host in ("127.0.0.1", "::1", "localhost")):
        raise ValueError("Hub connections require wss:// or a loopback ws:// URL.")
    return str(url.with_path("/companion"))


@dataclass
class CompanionSettings:
    hub_url: str
    companion_id: str
    token: str
    browser: str = ""
    mode: str = "ask"
    profile: str = ""

    def __post_init__(self):
        self.hub_url = validate_hub_url(self.hub_url)
        validate_device_id(self.companion_id)
        if not isinstance(self.token, str) or not self.token.startswith("ctc_"):
            raise ValueError("Specify a paired companion token.")
        if self.mode not in ("auto", "ask") or self.browser not in ("", *BROWSER_NAMES):
            raise ValueError("Invalid companion mode or browser.")
        if self.profile and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,63}", self.profile):
            raise ValueError("Invalid local browser profile name.")

    @classmethod
    def load(cls, **overrides):
        path = default_config_dir() / "companion.json"
        if path.is_symlink():
            raise ValueError("Refusing a symlinked companion.json.")
        settings = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        settings.update({key: value for key, value in overrides.items() if value is not None})
        return cls(**settings)

    def save(self):
        _write_private_json(default_config_dir() / "companion.json", asdict(self))


def confirm_launch(browser: str) -> bool:
    """Ask on the graphical login session. Missing UI or prompt timeout means denial."""
    message = f"Allow C-Thru Pane to open {_MAC[browser]}?"
    system = platform.system()
    if system == "Darwin":
        cmd = ["/usr/bin/osascript", "-e", f'display dialog "{message}" buttons {{"Deny","Allow"}} '
               'default button "Deny" cancel button "Deny"']
    elif system == "Windows":
        cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
               "Add-Type -AssemblyName PresentationFramework; "
               f"if ([System.Windows.MessageBox]::Show('{message}','C-Thru Pane','YesNo','Question','No') -ne 'Yes') "
               "{ exit 1 }"]
    else:
        cmd = ["zenity", "--question", "--default-cancel", "--text", message]
    try:
        return subprocess.run(cmd, timeout=45, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class DesktopLauncher:
    def __init__(self, settings: CompanionSettings, *, confirm=None):
        self.settings = settings
        self.confirm = confirm or confirm_launch
        self.browsers = detect_browsers()
        self.last_launch = -float("inf")

    async def wake(self, frame: dict) -> str:
        if (frame.get("type") != "wake" or set(frame) - {"type", "request_id", "browser", "agent_id"}
                or not isinstance(frame.get("browser"), str)):
            return "error"
        name = frame["browser"] or self.settings.browser or next(iter(self.browsers), "")
        if name not in BROWSER_NAMES or name not in self.browsers:
            return "error"
        if time.monotonic() - self.last_launch < 10:
            return "denied"
        if self.settings.mode == "ask" and not await asyncio.to_thread(self.confirm, name):
            return "denied"
        argv = self.browsers[name].copy()
        if self.settings.profile:
            if platform.system() == "Darwin":
                argv.append("--args")
            argv.append(f"--profile-directory={self.settings.profile}")
        try:
            subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return "error"
        self.last_launch = time.monotonic()
        return "accepted"


async def _serve_wakes(ws, launcher):
    async def respond(frame):
        status = await launcher.wake(frame)
        await ws.send_json({"type": "wake_ack", "request_id": frame["request_id"], "status": status})

    # Keep receiving heartbeat frames while a native confirmation dialog is open.
    active = None
    try:
        async for msg in ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                break
            frame = msg.json()
            if not isinstance(frame, dict) or frame.get("type") != "wake" or not isinstance(frame.get("request_id"), str):
                continue
            if active and not active.done():
                await ws.send_json({"type": "wake_ack", "request_id": frame["request_id"], "status": "denied"})
                continue
            if active:
                await active
            active = asyncio.create_task(respond(frame))
    finally:
        if active:
            active.cancel()
            await asyncio.gather(active, return_exceptions=True)


async def run_companion(settings: CompanionSettings):
    launcher = DesktopLauncher(settings)
    delay = 1

    async def reject_redirect(*_):
        raise aiohttp.ClientConnectionError("Companion endpoint redirected")

    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(reject_redirect)
    async with aiohttp.ClientSession(trace_configs=[trace]) as session:
        while True:
            try:
                async with session.ws_connect(settings.hub_url, heartbeat=25) as ws:
                    await ws.send_json({"type": "auth", "companion_id": settings.companion_id,
                                        "token": settings.token, "browsers": list(launcher.browsers),
                                        "mode": settings.mode, "platform": platform.system()})
                    reply = await ws.receive_json(timeout=10)
                    if not isinstance(reply, dict) or reply.get("type") != "auth_ok":
                        if isinstance(reply, dict) and reply.get("type") == "auth_error":
                            logger.error(
                                "Companion authentication rejected (%s); stopping retries.",
                                reply.get("error") or "revoked/invalid token",
                            )
                            return
                        raise ValueError("Authentication rejected")
                    delay = 1
                    await _serve_wakes(ws, launcher)
            except (aiohttp.ClientError, OSError, TimeoutError, ValueError, TypeError) as exc:
                logger.warning("Companion connection ended (%s), retry in %ds", type(exc).__name__, delay)
            await asyncio.sleep(delay)
            delay = min(30, delay * 2)


def install_companion_startup(*, dry_run=False) -> str:
    argv = [sys.executable, "-m", "c_thru_pane.cli", "companion", "run"]
    system = platform.system()
    if system == "Windows":
        key = r"Software\Microsoft\Windows\CurrentVersion\Run"
        command = subprocess.list2cmdline(argv)
        if not dry_run:
            import winreg
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
                winreg.SetValueEx(handle, "C-Thru Pane Companion", 0, winreg.REG_SZ, command)
        return f"HKCU\\{key}  C-Thru Pane Companion = {command}"
    if system == "Darwin":
        path = Path.home() / "Library/LaunchAgents/com.cthrupane.companion.plist"
        content = plistlib.dumps({"Label": "com.cthrupane.companion", "ProgramArguments": argv,
                                  "LimitLoadToSessionType": "Aqua", "RunAtLoad": True}).decode()
    elif system == "Linux":
        path = Path.home() / ".config/systemd/user/c-thru-companion.service"
        executable = sys.executable.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        content = (f'[Unit]\nDescription=C-Thru Pane desktop companion\nPartOf=graphical-session.target\n'
                   f'[Service]\nExecStart="{executable}" -m c_thru_pane.cli companion run\n'
                   '[Install]\nWantedBy=graphical-session.target\n')
    else:
        raise ValueError(f"Unsupported login startup platform {system}")
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if system == "Linux":
            subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
            subprocess.run(["systemctl", "--user", "enable", path.name], check=True)
    return f"{path}\n{content}"
