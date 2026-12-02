"""Secure configuration and device/token persistence (0700 dir, 0600 files, file-locked, auto-reloading)."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

from .security import generate_token, hash_token, normalize_agent_id, validate_device_id, verify_token


def default_config_dir() -> Path:
    env_dir = os.environ.get("CTHRU_HOME")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "c-thru-pane"


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _write_private_text(path: Path, text: str) -> None:
    _ensure_private_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _write_private_json(path: Path, payload: dict) -> None:
    _write_private_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


@dataclass
class DeviceRecord:
    device_id: str
    token_hash: str
    created_at: float
    allow_chat: bool = True
    allow_mcp: bool = True
    revoked: bool = False
    label: str = ""
    last_seen: float = 0.0


@dataclass
class BridgeConfig:
    ws_host: str = "127.0.0.1"
    ws_port: int = 8765
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8766
    mcp_token_hash: str = ""
    admin_token_hash: str = ""
    require_mcp_auth: bool = True
    extra_blocked_domains: list[str] = field(default_factory=list)
    devices: dict[str, DeviceRecord] = field(default_factory=dict)


class ConfigStore:
    """Manages ~/.config/c-thru-pane/state.json with strict perms, flock, and live reload."""

    def __init__(self, config_dir: Path | None = None):
        self.config_dir = config_dir or default_config_dir()
        self.state_path = self.config_dir / "state.json"
        self.lock_path = self.config_dir / "state.lock"
        self.mcp_token_path = self.config_dir / "mcp.token"
        self.admin_token_path = self.config_dir / "admin.token"
        self.workspaces_dir = self.config_dir / "workspaces"
        self.runtime_dir = self.config_dir / "runtime"
        self._state_sig: tuple[int, int] | None = None
        self._last_seen_mem: dict[str, float] = {}
        self.config = self._load_unlocked()

    @contextmanager
    def _locked(self, *, exclusive: bool = True) -> Iterator[None]:
        _ensure_private_dir(self.config_dir)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _file_sig(self) -> tuple[int, int] | None:
        try:
            st = self.state_path.stat()
            return (st.st_mtime_ns, st.st_ino)
        except FileNotFoundError:
            return None

    def _load_unlocked(self) -> BridgeConfig:
        sig = self._file_sig()
        self._state_sig = sig
        if sig is None:
            return BridgeConfig()
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        devices: dict[str, DeviceRecord] = {}
        for dev_id, d in raw.get("devices", {}).items():
            rec = DeviceRecord(**d)
            if dev_id in self._last_seen_mem and self._last_seen_mem[dev_id] > rec.last_seen:
                rec.last_seen = self._last_seen_mem[dev_id]
            devices[dev_id] = rec
        return BridgeConfig(
            ws_host=raw.get("ws_host", "127.0.0.1"),
            ws_port=int(raw.get("ws_port", 8765)),
            mcp_host=raw.get("mcp_host", "127.0.0.1"),
            mcp_port=int(raw.get("mcp_port", 8766)),
            mcp_token_hash=raw.get("mcp_token_hash", ""),
            admin_token_hash=raw.get("admin_token_hash", ""),
            require_mcp_auth=bool(raw.get("require_mcp_auth", True)),
            extra_blocked_domains=list(raw.get("extra_blocked_domains", [])),
            devices=devices,
        )

    def reload_if_changed(self) -> None:
        """Reload state.json if modified externally (e.g. live `cthru pair` or `mcp-token --rotate`)."""
        sig = self._file_sig()
        if sig != self._state_sig:
            with self._locked(exclusive=False):
                self.config = self._load_unlocked()

    def _save_unlocked(self) -> None:
        payload = {
            "ws_host": self.config.ws_host,
            "ws_port": self.config.ws_port,
            "mcp_host": self.config.mcp_host,
            "mcp_port": self.config.mcp_port,
            "mcp_token_hash": self.config.mcp_token_hash,
            "admin_token_hash": self.config.admin_token_hash,
            "require_mcp_auth": self.config.require_mcp_auth,
            "extra_blocked_domains": self.config.extra_blocked_domains,
            "devices": {k: asdict(v) for k, v in self.config.devices.items()},
        }
        _write_private_json(self.state_path, payload)
        self._state_sig = self._file_sig()

    def save(self) -> None:
        with self._locked(exclusive=True):
            self._save_unlocked()

    def ensure_mcp_token(self, *, rotate: bool = False) -> str | None:
        """Ensure a local MCP token exists. Returns plaintext token only when newly created/rotated."""
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            if self.config.mcp_token_hash and not rotate and self.mcp_token_path.exists():
                return None
            token = generate_token("ctmcp")
            self.config.mcp_token_hash = hash_token(token)
            self._save_unlocked()
            _write_private_text(self.mcp_token_path, token + "\n")
            return token

    def ensure_admin_token(self, *, rotate: bool = False) -> str | None:
        """Ensure a separate local CLI admin token exists for /internal/* endpoints."""
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            if self.config.admin_token_hash and not rotate and self.admin_token_path.exists():
                return None
            token = generate_token("ctadm")
            self.config.admin_token_hash = hash_token(token)
            self._save_unlocked()
            _write_private_text(self.admin_token_path, token + "\n")
            return token

    def read_local_mcp_token(self) -> str | None:
        if not self.mcp_token_path.exists():
            return None
        return self.mcp_token_path.read_text(encoding="utf-8").strip() or None

    def read_local_admin_token(self) -> str | None:
        if not self.admin_token_path.exists():
            return None
        return self.admin_token_path.read_text(encoding="utf-8").strip() or None

    def verify_mcp_token(self, token: str | None) -> bool:
        self.reload_if_changed()
        if not self.config.require_mcp_auth:
            return True
        return verify_token(token, self.config.mcp_token_hash)

    def verify_admin_token(self, token: str | None) -> bool:
        """Admin /internal/* endpoints ALWAYS require admin_token_hash (never bypassed by require_mcp_auth)."""
        self.reload_if_changed()
        if not self.config.admin_token_hash:
            return False
        return verify_token(token, self.config.admin_token_hash)

    def pair_device(
        self,
        device_id: str,
        *,
        label: str = "",
        allow_chat: bool = True,
        allow_mcp: bool = True,
    ) -> tuple[DeviceRecord, str]:
        """Create or rotate a device token; returns (DeviceRecord, plaintext_token_once)."""
        clean_id = validate_device_id(device_id)
        token = generate_token("ctdev")
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            rec = DeviceRecord(
                device_id=clean_id,
                token_hash=hash_token(token),
                created_at=time.time(),
                allow_chat=allow_chat,
                allow_mcp=allow_mcp,
                revoked=False,
                label=label or clean_id,
            )
            self.config.devices[clean_id] = rec
            self._save_unlocked()
        return rec, token

    def verify_device(self, device_id: str, token: str) -> DeviceRecord | None:
        """Verify device token against fresh disk state WITHOUT rewriting state.json (zero SD wear / zero clobber)."""
        self.reload_if_changed()
        rec = self.config.devices.get(device_id)
        if not rec or rec.revoked:
            return None
        if not verify_token(token, rec.token_hash):
            return None
        now = time.time()
        rec.last_seen = now
        self._last_seen_mem[device_id] = now
        return rec

    def revoke_device(self, device_id: str) -> bool:
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            rec = self.config.devices.get(device_id)
            if not rec:
                return False
            rec.revoked = True
            rec.token_hash = ""
            self._save_unlocked()
            return True

    def ensure_workspace(self, device_id: str, agent_id: str | None = None) -> Path:
        """Create an isolated 0700 workspace directory safely for any valid device_id (even 64 chars)."""
        clean_dev = validate_device_id(device_id)
        if agent_id is not None:
            clean_agent = normalize_agent_id(agent_id)
            raw_name = f"{clean_dev}_{clean_agent}"
        else:
            raw_name = clean_dev
        if len(raw_name) > 64:
            digest = hashlib.sha256(raw_name.encode("utf-8")).hexdigest()[:12]
            folder_name = f"{raw_name[:51]}_{digest}"
        else:
            folder_name = raw_name
        _ensure_private_dir(self.workspaces_dir)
        ws = (self.workspaces_dir / folder_name).resolve()
        if not ws.is_relative_to(self.workspaces_dir.resolve()):
            raise ValueError("Workspace path escaped workspaces_dir")
        _ensure_private_dir(ws)
        return ws

    def ensure_runtime_dir(self) -> Path:
        """Private 0700 directory outside agent workspaces for transient scoped MCP configs."""
        _ensure_private_dir(self.runtime_dir)
        return self.runtime_dir
