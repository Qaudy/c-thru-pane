"""Secure configuration and device/token persistence (0700 dir, 0600 files, file-locked, auto-reloading)."""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

from .security import generate_token, hash_token, normalize_agent_id, validate_device_id, verify_token

LAST_SEEN_WRITE_INTERVAL = 60.0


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


def _ensure_workspace_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("Workspace directory cannot be a symlink")
    _ensure_private_dir(path)


def _write_private_text(path: Path, text: str) -> None:
    _ensure_private_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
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
        self.config = self._load_unlocked()

    @contextmanager
    def _locked(self, *, exclusive: bool = True) -> Iterator[None]:
        _ensure_private_dir(self.config_dir)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            elif msvcrt is not None:
                # Windows msvcrt.locking requires at least 1 byte at offset 0
                os.lseek(fd, 0, os.SEEK_SET)
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                    os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                elif msvcrt is not None:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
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
        """Verify a device against fresh disk state and record authenticated activity."""
        self.reload_if_changed()
        rec = self.config.devices.get(device_id)
        if not rec or rec.revoked:
            return None
        if not verify_token(token, rec.token_hash):
            return None
        return self.record_device_seen(rec)

    def record_device_seen(self, record: DeviceRecord) -> DeviceRecord | None:
        """Persist activity at most once per interval for the current pairing."""
        now = time.time()
        self.reload_if_changed()
        rec = self.config.devices.get(record.device_id)
        if rec is None or rec.revoked or rec.token_hash != record.token_hash:
            return None
        if rec.last_seen and now - rec.last_seen < LAST_SEEN_WRITE_INTERVAL:
            return rec
        with self._locked():
            self.config = self._load_unlocked()
            rec = self.config.devices.get(record.device_id)
            if rec is None or rec.revoked or rec.token_hash != record.token_hash:
                return None
            if not rec.last_seen or now - rec.last_seen >= LAST_SEEN_WRITE_INTERVAL:
                rec.last_seen = now
                self._save_unlocked()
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
        """Create a private device directory with a separate workspace per agent."""
        clean_dev = validate_device_id(device_id)
        clean_agent = normalize_agent_id(agent_id) if agent_id is not None else None
        with self._locked():
            _ensure_workspace_dir(self.workspaces_dir)
            device_dir = self.workspaces_dir / clean_dev
            if device_dir.is_symlink():
                raise ValueError("Workspace directory cannot be a symlink")
            layout_dir = self.workspaces_dir / ".layout"
            _ensure_workspace_dir(layout_dir)
            marker = layout_dir / clean_dev
            if marker.is_symlink():
                raise ValueError("Workspace marker cannot be a symlink")
            if device_dir.exists() and not marker.is_file():
                # An old flat workspace can have the same name as a device.
                # Preserve it without lending any of its contents to the new pairing.
                archive = self.workspaces_dir / ".legacy"
                _ensure_workspace_dir(archive)
                destination = archive / clean_dev
                suffix = 1
                while destination.exists() or destination.is_symlink():
                    destination = archive / f"{clean_dev}.{suffix}"
                    suffix += 1
                device_dir.rename(destination)
            _ensure_workspace_dir(device_dir)
            if not marker.is_file():
                marker.touch(mode=0o600, exist_ok=False)
            if clean_agent is None:
                return device_dir.resolve()
            workspace = device_dir / clean_agent
            _ensure_workspace_dir(workspace)
            return workspace.resolve()

    def ensure_runtime_dir(self) -> Path:
        """Private 0700 directory outside agent workspaces for transient scoped MCP configs."""
        _ensure_private_dir(self.runtime_dir)
        return self.runtime_dir
