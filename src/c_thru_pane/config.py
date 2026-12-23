"""Secure configuration and device/token persistence (0700 dir, 0600 files, file-locked, auto-reloading)."""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import secrets
import shutil
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, fields
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Iterable, Iterator

from .security import generate_token, hash_token, normalize_agent_id, validate_device_id, validate_session_id, verify_token

logger = logging.getLogger("c_thru_pane.config")

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

LAST_SEEN_WRITE_INTERVAL = 60.0
CHAT_HISTORY_SCOPES = frozenset({"device", "shared"})
MAX_CHAT_HISTORY_PER_AGENT = 80
MAX_CHAT_TEXT_CHARS = 16_000
PAST_CHAT_DAYS = 30
MAX_PAST_CHATS = 200  # per list
PAST_CHAT_ID_RE = re.compile(r"[0-9]{10}-[0-9a-f]{8}")  # when it was filed away, then a random part


def normalize_chat_scope(scope: str | None) -> str:
    val = str(scope or "device").strip().lower()
    if val not in CHAT_HISTORY_SCOPES:
        raise ValueError(f"Invalid chat history scope '{scope}'. Use 'device' or 'shared'.")
    return val


def _sanitize_chat_entry(raw: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    role = str(raw.get("role") or "assistant").strip().lower()
    if role not in {"user", "assistant", "error"}:
        role = "assistant"
    text = str(raw.get("text") or "")[:MAX_CHAT_TEXT_CHARS]
    out: dict = {"role": role, "text": text}
    tools = raw.get("tools")
    if isinstance(tools, list):
        clean_tools = [str(t)[:120] for t in tools if isinstance(t, str) and t.strip()][:60]
        if clean_tools:
            out["tools"] = clean_tools
    picked = raw.get("picked")
    if isinstance(picked, dict):
        tag = str(picked.get("tag") or "")[:32]
        label = str(picked.get("label") or "")[:120]
        if tag or label:
            out["picked"] = {"tag": tag, "label": label}
    source = raw.get("source")
    if isinstance(source, str) and source.strip():
        out["source"] = source.strip()[:32]
    return out


def default_config_dir() -> Path:
    env_dir = os.environ.get("CTHRU_HOME")
    if env_dir:
        return Path(env_dir).expanduser()
    primary = Path.home() / ".cthru"
    if primary.exists():
        return primary
    xdg = os.environ.get("XDG_CONFIG_HOME")
    legacy = (Path(xdg).expanduser() if xdg else Path.home() / ".config") / "c-thru-pane"
    if legacy.exists():
        return legacy
    return primary


def _ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"Private directory cannot be a symlink: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Private directory cannot be a symlink: {path}")
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _ensure_workspace_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("Workspace directory cannot be a symlink")
    _ensure_private_dir(path)


# Sites that mostly show text written by other people: trusting the site would mean trusting strangers.
UNTRUSTABLE_SITES = (
    "bsky.app", "discord.com", "facebook.com", "github.com", "gitlab.com", "instagram.com", "linkedin.com", "mail.google.com", "mail.proton.me",
    "mail.yahoo.com", "messenger.com", "news.ycombinator.com", "outlook.com", "outlook.live.com",
    "outlook.office.com", "outlook.office365.com", "pinterest.com", "quora.com", "reddit.com", "slack.com",
    "stackexchange.com", "stackoverflow.com", "t.me", "teams.microsoft.com", "telegram.org", "threads.net",
    "tiktok.com", "tumblr.com", "twitter.com", "web.whatsapp.com", "whatsapp.com", "x.com", "youtube.com",
)
LOCAL_FILE_SITE = "a local file"


def can_trust_site(domain: str) -> bool:
    return domain != LOCAL_FILE_SITE and not any(domain == s or domain.endswith(f".{s}") for s in UNTRUSTABLE_SITES)


def _write_private_text(path: Path, text: str) -> None:
    _ensure_private_dir(path.parent)
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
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
    chat_history_scope: str = "device"


@dataclass
class CompanionRecord:
    companion_id: str
    token_hash: str
    device_id: str
    label: str
    created_at: float
    last_seen: float = 0.0
    revoked: bool = False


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
    agent_tokens: dict[str, str] = field(default_factory=dict)
    companions: dict[str, CompanionRecord] = field(default_factory=dict)


class ConfigStore:
    """Manages ~/.cthru/state.json (with legacy ~/.config/c-thru-pane fallback), strict perms, flock, and live reload."""

    def __init__(self, config_dir: Path | None = None):
        self.config_dir = config_dir or default_config_dir()
        self.state_path = self.config_dir / "state.json"
        self.lock_path = self.config_dir / "state.lock"
        self.mcp_token_path = self.config_dir / "mcp.token"
        self.admin_token_path = self.config_dir / "admin.token"
        self.agent_tokens_dir = self.config_dir / "agent_tokens"
        self.workspaces_dir = self.config_dir / "workspaces"
        self.chats_dir = self.config_dir / "chats"
        self.runtime_dir = self.config_dir / "runtime"
        self._state_sig: tuple[int, int] | None = None
        self.config_unreadable: bool = False
        self._unknown_top_fields: dict[str, Any] = {}
        self._unknown_device_fields: dict[str, dict[str, Any]] = {}
        self._unknown_companion_fields: dict[str, dict[str, Any]] = {}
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
        if sig is None:
            self._state_sig = None
            self.config_unreadable = False
            self._unknown_top_fields = {}
            self._unknown_device_fields = {}
            self._unknown_companion_fields = {}
            return BridgeConfig()
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("state.json top-level value must be a JSON object")

        known_top = {
            "ws_host", "ws_port", "mcp_host", "mcp_port", "mcp_token_hash",
            "admin_token_hash", "require_mcp_auth", "extra_blocked_domains",
            "devices", "companions", "agent_tokens",
        }
        device_fields = {f.name for f in fields(DeviceRecord)}
        companion_fields = {f.name for f in fields(CompanionRecord)}

        unknown_top = {k: v for k, v in raw.items() if k not in known_top}
        unknown_dev: dict[str, dict[str, Any]] = {}
        unknown_comp: dict[str, dict[str, Any]] = {}

        devices: dict[str, DeviceRecord] = {}
        raw_devices = raw.get("devices", {})
        if not isinstance(raw_devices, dict):
            raise ValueError("state.json 'devices' must be a JSON object")
        for dev_id, d in raw_devices.items():
            if not isinstance(d, dict):
                raise ValueError(f"state.json device '{dev_id}' must be a JSON object")
            known_d = {k: v for k, v in d.items() if k in device_fields}
            extra_d = {k: v for k, v in d.items() if k not in device_fields}
            if extra_d:
                unknown_dev[dev_id] = extra_d
            devices[dev_id] = DeviceRecord(**known_d)

        companions: dict[str, CompanionRecord] = {}
        raw_companions = raw.get("companions", {})
        if not isinstance(raw_companions, dict):
            raise ValueError("state.json 'companions' must be a JSON object")
        for cid, v in raw_companions.items():
            if not isinstance(v, dict):
                raise ValueError(f"state.json companion '{cid}' must be a JSON object")
            known_c = {k: val for k, val in v.items() if k in companion_fields}
            extra_c = {k: val for k, val in v.items() if k not in companion_fields}
            if extra_c:
                unknown_comp[cid] = extra_c
            companions[cid] = CompanionRecord(**known_c)

        raw_agent_tokens = raw.get("agent_tokens", {})
        agent_tokens: dict[str, str] = {}
        if isinstance(raw_agent_tokens, dict):
            for k, v in raw_agent_tokens.items():
                if isinstance(k, str) and isinstance(v, str) and k and v:
                    agent_tokens[k] = v

        cfg = BridgeConfig(
            ws_host=raw.get("ws_host", "127.0.0.1"),
            ws_port=int(raw.get("ws_port", 8765)),
            mcp_host=raw.get("mcp_host", "127.0.0.1"),
            mcp_port=int(raw.get("mcp_port", 8766)),
            mcp_token_hash=raw.get("mcp_token_hash", ""),
            admin_token_hash=raw.get("admin_token_hash", ""),
            require_mcp_auth=bool(raw.get("require_mcp_auth", True)),
            extra_blocked_domains=list(raw.get("extra_blocked_domains", [])),
            devices=devices,
            companions=companions,
            agent_tokens=agent_tokens,
        )
        # Commit signature, parsed snapshot, and unknown fields together only after validation succeeds.
        self._state_sig = sig
        self.config_unreadable = False
        self._unknown_top_fields = unknown_top
        self._unknown_device_fields = unknown_dev
        self._unknown_companion_fields = unknown_comp
        return cfg

    def reload_if_changed(self) -> None:
        """Reload state.json if modified externally. Fails auth/dispatch closed if state.json is malformed."""
        sig = self._file_sig()
        if sig != self._state_sig or self.config_unreadable:
            try:
                with self._locked(exclusive=False):
                    self.config = self._load_unlocked()
            except (json.JSONDecodeError, OSError, TypeError, ValueError) as exc:
                self.config_unreadable = True
                logger.error("Failed to reload %s (%s); failing auth closed until fixed", self.state_path, exc)

    def _save_unlocked(self) -> None:
        if self.config_unreadable:
            raise ValueError(f"Refusing to overwrite unreadable {self.state_path}")
        devices_out: dict[str, dict[str, Any]] = {}
        for k, v in self.config.devices.items():
            entry = dict(self._unknown_device_fields.get(k, {}))
            entry.update(asdict(v))
            devices_out[k] = entry
        companions_out: dict[str, dict[str, Any]] = {}
        for k, v in self.config.companions.items():
            entry = dict(self._unknown_companion_fields.get(k, {}))
            entry.update(asdict(v))
            companions_out[k] = entry
        payload: dict[str, Any] = dict(self._unknown_top_fields)
        payload.update(
            {
                "ws_host": self.config.ws_host,
                "ws_port": self.config.ws_port,
                "mcp_host": self.config.mcp_host,
                "mcp_port": self.config.mcp_port,
                "mcp_token_hash": self.config.mcp_token_hash,
                "admin_token_hash": self.config.admin_token_hash,
                "require_mcp_auth": self.config.require_mcp_auth,
                "extra_blocked_domains": self.config.extra_blocked_domains,
                "companions": companions_out,
                "devices": devices_out,
                "agent_tokens": dict(self.config.agent_tokens),
            }
        )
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
        if self.config_unreadable:
            return False
        if isinstance(token, str) and token.startswith("ctc_"):
            return False
        if not self.config.require_mcp_auth:
            return True
        return verify_token(token, self.config.mcp_token_hash)

    def verify_admin_token(self, token: str | None) -> bool:
        """Admin /internal/* endpoints ALWAYS require admin_token_hash (never bypassed by require_mcp_auth)."""
        self.reload_if_changed()
        if self.config_unreadable or not self.config.admin_token_hash:
            return False
        return verify_token(token, self.config.admin_token_hash)

    # --- Per-Agent Bound MCP Tokens ---

    def agent_token_path(self, agent_id: str) -> Path:
        clean_agent = normalize_agent_id(agent_id)
        return self.agent_tokens_dir / f"{clean_agent}.token"

    def ensure_agent_mcp_token(self, agent_id: str) -> tuple[str, bool]:
        """Ensure a per-agent bound MCP token (`ctmcp_...`) exists. Returns (token, created)."""
        clean_agent = normalize_agent_id(agent_id)
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            _ensure_private_dir(self.agent_tokens_dir)
            token_path = self.agent_tokens_dir / f"{clean_agent}.token"
            if token_path.is_symlink():
                raise ValueError(f"Refusing to use symlink token file: {token_path}")
            stored_hash = self.config.agent_tokens.get(clean_agent)
            if stored_hash and token_path.is_file():
                existing = token_path.read_text(encoding="utf-8").strip()
                if existing and verify_token(existing, stored_hash):
                    return existing, False
            token = generate_token("ctmcp")
            self.config.agent_tokens[clean_agent] = hash_token(token)
            self._save_unlocked()
            _write_private_text(token_path, token + "\n")
            return token, True

    def rotate_agent_mcp_token(self, agent_id: str) -> str:
        """Mint a fresh per-agent bound MCP token, replacing the hash in state.json and 0600 file."""
        clean_agent = normalize_agent_id(agent_id)
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            _ensure_private_dir(self.agent_tokens_dir)
            token_path = self.agent_tokens_dir / f"{clean_agent}.token"
            if token_path.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink: {token_path}")
            token = generate_token("ctmcp")
            self.config.agent_tokens[clean_agent] = hash_token(token)
            self._save_unlocked()
            _write_private_text(token_path, token + "\n")
            return token

    def revoke_agent_mcp_token(self, agent_id: str) -> bool:
        """Remove an agent's bound MCP token hash from state.json and delete its token file."""
        clean_agent = normalize_agent_id(agent_id)
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            removed_hash = self.config.agent_tokens.pop(clean_agent, None) is not None
            if removed_hash:
                self._save_unlocked()
            removed_file = False
            if not self.agent_tokens_dir.is_symlink():
                token_path = self.agent_tokens_dir / f"{clean_agent}.token"
                if token_path.exists() and not token_path.is_symlink():
                    token_path.unlink(missing_ok=True)
                    removed_file = True
            return removed_hash or removed_file

    def read_agent_mcp_token(self, agent_id: str) -> str | None:
        """Read an existing valid per-agent bound token without mutating disk."""
        clean_agent = normalize_agent_id(agent_id)
        self.reload_if_changed()
        stored_hash = self.config.agent_tokens.get(clean_agent)
        if not stored_hash or self.agent_tokens_dir.is_symlink():
            return None
        token_path = self.agent_tokens_dir / f"{clean_agent}.token"
        if token_path.is_symlink() or not token_path.is_file():
            return None
        tok = token_path.read_text(encoding="utf-8").strip()
        if tok and verify_token(tok, stored_hash):
            return tok
        return None

    def resolve_agent_mcp_token(self, token: str | None) -> str | None:
        """Constant-time hash lookup against state.json['agent_tokens']; returns bound agent_id or None."""
        if not token or not isinstance(token, str):
            return None
        self.reload_if_changed()
        if self.config_unreadable or not self.config.agent_tokens:
            return None
        digest = hash_token(token)
        matched_agent: str | None = None
        for agent_id, stored_hash in self.config.agent_tokens.items():
            if stored_hash and hmac.compare_digest(digest, stored_hash):
                matched_agent = agent_id
        return matched_agent

    def list_agent_mcp_tokens(self) -> list[str]:
        """Return sorted list of agent IDs that have bound MCP tokens."""
        self.reload_if_changed()
        return sorted(self.config.agent_tokens.keys())

    def pair_companion(self, companion_id: str, device_id: str, label: str = "") -> tuple[CompanionRecord, str]:
        companion_id = validate_device_id(companion_id)
        device_id = validate_device_id(device_id)
        token = generate_token("ctc")
        rec = CompanionRecord(companion_id, hash_token(token), device_id, label or companion_id, time.time())
        with self._locked():
            self.config = self._load_unlocked()
            self.config.companions[companion_id] = rec
            self._save_unlocked()
        return rec, token

    def verify_companion(self, companion_id: str, token: str) -> CompanionRecord | None:
        self.reload_if_changed()
        if self.config_unreadable:
            return None
        rec = self.config.companions.get(companion_id)
        if not rec or rec.revoked or not isinstance(token, str) or not token.startswith("ctc_"):
            return None
        if not verify_token(token, rec.token_hash):
            return None
        return self.record_companion_seen(rec)

    def list_companions(self) -> list[CompanionRecord]:
        self.reload_if_changed()
        return sorted(self.config.companions.values(), key=lambda rec: rec.companion_id)

    def revoke_companion(self, companion_id: str) -> bool:
        with self._locked():
            self.config = self._load_unlocked()
            rec = self.config.companions.get(companion_id)
            if rec is None:
                return False
            rec.revoked = True
            rec.token_hash = ""
            self._save_unlocked()
            return True

    def record_companion_seen(self, record: CompanionRecord) -> CompanionRecord | None:
        return self._record_seen("companions", record.companion_id, record)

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
        if self.config_unreadable:
            return None
        rec = self.config.devices.get(device_id)
        if not rec or rec.revoked:
            return None
        if not verify_token(token, rec.token_hash):
            return None
        return self.record_device_seen(rec)

    def record_device_seen(self, record: DeviceRecord) -> DeviceRecord | None:
        return self._record_seen("devices", record.device_id, record)

    def _record_seen(self, collection: str, key: str, record):
        """Persist activity at most once per interval for the current pairing."""
        now = time.time()
        self.reload_if_changed()
        if self.config_unreadable:
            return None
        rec = getattr(self.config, collection).get(key)
        if rec is None or rec.revoked or rec.token_hash != record.token_hash:
            return None
        if rec.last_seen and now - rec.last_seen < LAST_SEEN_WRITE_INTERVAL:
            return rec
        with self._locked():
            self.config = self._load_unlocked()
            rec = getattr(self.config, collection).get(key)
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
            rec.chat_history_scope = "device"
            self._save_unlocked()
            self._purge_device_chat_history_unlocked(device_id)
            return True

    def _purge_device_chat_history_unlocked(self, device_id: str) -> None:
        """Remove per-device chat history directory on revoke so re-paired devices start clean."""
        try:
            clean_dev = validate_device_id(device_id)
        except ValueError:
            return
        if self.chats_dir.is_symlink():
            return
        devices_dir = self.chats_dir / "devices"
        if devices_dir.is_symlink():
            return
        dev_dir = devices_dir / clean_dev
        if not dev_dir.is_symlink() and dev_dir.is_dir():
            try:
                shutil.rmtree(dev_dir)
            except OSError:
                pass
        sessions_dir = self.chats_dir / "sessions"
        if not sessions_dir.is_symlink():
            sess_file = sessions_dir / f"{clean_dev}.json"
            try:
                if sess_file.exists() and not sess_file.is_symlink():
                    sess_file.unlink()
            except OSError:
                pass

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

    # --- Hub-Persisted Chat History (per-device or shared across opted-in devices) ---

    def get_device_chat_scope(self, device_id: str) -> str:
        self.reload_if_changed()
        rec = self.config.devices.get(device_id)
        if not rec:
            return "device"
        scope = getattr(rec, "chat_history_scope", "device")
        return scope if scope in CHAT_HISTORY_SCOPES else "device"

    def set_device_chat_scope(self, device_id: str, scope: str) -> str:
        clean_scope = normalize_chat_scope(scope)
        with self._locked(exclusive=True):
            self.config = self._load_unlocked()
            rec = self.config.devices.get(device_id)
            if not rec or rec.revoked:
                raise ValueError(f"Unknown or revoked device '{device_id}'")
            if not rec.allow_chat:
                raise ValueError(f"Chat is disabled for device '{device_id}'")
            rec.chat_history_scope = clean_scope
            self._save_unlocked()
        return clean_scope

    def _ensure_chat_scope_dir(self, device_id: str, scope: str) -> Path:
        _ensure_private_dir(self.chats_dir)
        if scope == "shared":
            shared_dir = self.chats_dir / "shared"
            _ensure_private_dir(shared_dir)
            return shared_dir
        clean_dev = validate_device_id(device_id)
        devices_dir = self.chats_dir / "devices"
        _ensure_private_dir(devices_dir)
        dev_dir = devices_dir / clean_dev
        _ensure_private_dir(dev_dir)
        return dev_dir

    def _chat_scope_dir(self, device_id: str, scope: str) -> Path:
        if scope == "shared":
            return self.chats_dir / "shared"
        clean_dev = validate_device_id(device_id)
        return self.chats_dir / "devices" / clean_dev

    def _chat_thread_path(self, device_id: str, agent_id: str, scope: str) -> Path:
        clean_agent = normalize_agent_id(agent_id)
        return self._chat_scope_dir(device_id, scope) / f"{clean_agent}.json"

    def load_chat_history(self, device_id: str, *, scope: str | None = None) -> dict[str, list[dict]]:
        self.reload_if_changed()
        rec = self.config.devices.get(device_id)
        if rec is not None and not rec.allow_chat:
            return {}
        eff_scope = normalize_chat_scope(scope) if scope is not None else self.get_device_chat_scope(device_id)
        scope_dir = self._chat_scope_dir(device_id, eff_scope)
        out: dict[str, list[dict]] = {}
        with self._locked(exclusive=False):
            if self.chats_dir.is_symlink():
                return out
            if eff_scope == "device" and (self.chats_dir / "devices").is_symlink():
                return out
            if not scope_dir.is_dir() or scope_dir.is_symlink():
                return out
            for path in sorted(scope_dir.glob("*.json")):
                if path.is_symlink() or not path.is_file():
                    continue
                try:
                    aid = normalize_agent_id(path.stem)
                    raw = json.loads(path.read_text(encoding="utf-8"))
                except (ValueError, OSError, json.JSONDecodeError):
                    continue
                raw_entries = raw.get("entries") if isinstance(raw, dict) else raw
                if not isinstance(raw_entries, list):
                    continue
                clean = [
                    e
                    for item in raw_entries[-MAX_CHAT_HISTORY_PER_AGENT:]
                    if (e := _sanitize_chat_entry(item)) is not None
                ]
                if clean:
                    out[aid] = clean
        return out

    def append_chat_entries(
        self,
        device_id: str,
        agent_id: str,
        entries: list[dict],
        *,
        scope: str | None = None,
    ) -> list[dict]:
        eff_scope = normalize_chat_scope(scope) if scope is not None else self.get_device_chat_scope(device_id)
        clean_new = [e for item in entries if (e := _sanitize_chat_entry(item)) is not None]
        if not clean_new:
            return []
        clean_agent = normalize_agent_id(agent_id)
        with self._locked(exclusive=True):
            scope_dir = self._ensure_chat_scope_dir(device_id, eff_scope)
            path = scope_dir / f"{clean_agent}.json"
            existing: list[dict] = []
            if path.is_file() and not path.is_symlink():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    raw_entries = raw.get("entries") if isinstance(raw, dict) else raw
                    if isinstance(raw_entries, list):
                        existing = [
                            e
                            for item in raw_entries
                            if (e := _sanitize_chat_entry(item)) is not None
                        ]
                except (OSError, json.JSONDecodeError):
                    existing = []
            merged = (existing + clean_new)[-MAX_CHAT_HISTORY_PER_AGENT:]
            _write_private_json(
                path,
                {
                    "scope": eff_scope,
                    "agent_id": clean_agent,
                    "updated_at": time.time(),
                    "entries": merged,
                },
            )
        return merged

    def clear_chat_history(
        self,
        device_id: str,
        agent_id: str,
        *,
        scope: str | None = None,
    ) -> None:
        eff_scope = normalize_chat_scope(scope) if scope is not None else self.get_device_chat_scope(device_id)
        path = self._chat_thread_path(device_id, agent_id, eff_scope)
        with self._locked(exclusive=True):
            try:
                if path.exists() and not path.is_symlink():
                    path.unlink()
            except OSError:
                pass

    # --- Past chats: New chat files the old one away here, and it can be reopened for PAST_CHAT_DAYS ---

    def _past_chats(self, folder: Path) -> list[Path]:
        """Saved chats in one folder, newest first. Skips anything C-Thru did not write."""
        if self.chats_dir.is_symlink() or folder.parent.is_symlink() or folder.is_symlink() or not folder.is_dir():
            return []
        return sorted(
            (p for p in folder.glob("*.json") if PAST_CHAT_ID_RE.fullmatch(p.stem) and p.is_file() and not p.is_symlink()),
            reverse=True,
        )

    def _prune_past_chats_unlocked(self) -> None:
        oldest = time.time() - PAST_CHAT_DAYS * 86_400
        for folder in [self.chats_dir / "shared" / "past", *(self.chats_dir / "devices").glob("*/past")]:
            for i, path in enumerate(self._past_chats(folder)):
                if i >= MAX_PAST_CHATS or int(path.stem[:10]) < oldest:
                    path.unlink(missing_ok=True)

    def prune_past_chats(self) -> None:
        with self._locked(exclusive=True):
            self._prune_past_chats_unlocked()

    @staticmethod
    def _read_chat_file(path: Path) -> dict[str, Any] | None:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            return None
        raw["entries"] = [e for item in raw["entries"] if (e := _sanitize_chat_entry(item)) is not None]
        return raw

    def archive_chat(self, device_id: str, agent_id: str, *, scope: str) -> str | None:
        """Move the current chat to past chats, with its session and the sites it involved. Returns its id."""
        agent = normalize_agent_id(agent_id)
        session_id = self.get_chat_session_id(device_id, agent)
        with self._locked(exclusive=True):
            path = self._ensure_chat_scope_dir(device_id, scope) / f"{agent}.json"
            chat = None if path.is_symlink() else self._read_chat_file(path)
            if not chat or not chat["entries"]:
                return None
            # A shared transcript can hold text that came through any device's chat with this agent.
            seen = self._read_map(self._chat_sites_path, "chats")
            keys = [k for k in seen if k.endswith(f"/{agent}")] if scope == "shared" else [f"{device_id}/{agent}"]
            past_id = f"{int(time.time()):010d}-{secrets.token_hex(4)}"
            _write_private_json(
                path.parent / "past" / f"{past_id}.json",
                {
                    "agent_id": agent,
                    "updated_at": chat.get("updated_at"),
                    "entries": chat["entries"],
                    "sites": sorted({site for k in keys for site in seen.get(k, [])}),
                    "session_id": session_id,
                    "session_device": device_id,
                },
            )
            path.unlink(missing_ok=True)
            self._prune_past_chats_unlocked()
        return past_id

    def list_past_chats(self, device_id: str, query: str = "", *, scope: str) -> list[dict[str, Any]]:
        """Title, agent and time of each past chat, newest first; with a query, only matches and where they match."""
        needle = " ".join(query.lower().split())[:100]
        found = []
        with self._locked(exclusive=True):
            self._prune_past_chats_unlocked()
            for path in self._past_chats(self._chat_scope_dir(device_id, scope) / "past"):
                chat = self._read_chat_file(path)
                if not chat or not chat["entries"]:
                    continue
                texts = [" ".join(e["text"].split()) for e in chat["entries"]]
                asked = (t for e, t in zip(chat["entries"], texts, strict=True) if e["role"] == "user" and t)
                title = next(asked, "") or next(filter(None, texts), "Untitled chat")
                at = chat.get("updated_at")
                item = {
                    "id": path.stem,
                    "agent_id": str(chat.get("agent_id")),
                    "title": title[:120],
                    "at": at if isinstance(at, (int, float)) else int(path.stem[:10]),
                }
                if needle:
                    hit = next(((t, i) for t in texts if (i := t.lower().find(needle)) >= 0), None)
                    if hit is None:
                        continue
                    text, i = hit
                    if needle not in item["title"].lower():
                        start = max(0, i - 30)
                        item["snippet"] = ("…" if start else "") + text[start : i + 90]
                found.append(item)
        return sorted(found, key=lambda c: c["at"], reverse=True)

    def _past_chat_path(self, device_id: str, past_id: Any, scope: str) -> Path:
        if not isinstance(past_id, str) or not PAST_CHAT_ID_RE.fullmatch(past_id):
            raise ValueError("Invalid past chat.")
        path = self._chat_scope_dir(device_id, scope) / "past" / f"{past_id}.json"
        if path not in self._past_chats(path.parent):
            raise ValueError("That chat is no longer saved.")
        return path

    def read_past_chat(self, device_id: str, past_id: Any, *, scope: str) -> dict[str, Any]:
        with self._locked(exclusive=False):
            chat = self._read_chat_file(self._past_chat_path(device_id, past_id, scope))
        if not chat:
            raise ValueError("That chat could not be read.")
        chat["agent_id"] = normalize_agent_id(chat.get("agent_id"))
        return chat

    def restore_past_chat(self, device_id: str, past_id: Any, chat: dict[str, Any], *, scope: str) -> None:
        """Make a past chat the current one again. The caller has filed the current one away first."""
        with self._locked(exclusive=True):
            past = self._past_chat_path(device_id, past_id, scope)
            _write_private_json(
                self._ensure_chat_scope_dir(device_id, scope) / f"{chat['agent_id']}.json",
                {
                    "scope": scope,
                    "agent_id": chat["agent_id"],
                    "updated_at": chat.get("updated_at"),
                    "entries": chat["entries"],
                    "reopened": True,  # gone after the next message, which rewrites this file
                },
            )
            past.unlink(missing_ok=True)

    def chat_just_reopened(self, device_id: str, agent_id: str, *, scope: str) -> bool:
        with self._locked(exclusive=False):
            path = self._chat_thread_path(device_id, agent_id, scope)
            chat = None if path.is_symlink() else self._read_chat_file(path)
        return bool(chat and chat.get("reopened") is True)

    def delete_past_chats(self, device_id: str, *, scope: str) -> None:
        with self._locked(exclusive=True):
            for path in self._past_chats(self._chat_scope_dir(device_id, scope) / "past"):
                path.unlink(missing_ok=True)

    # --- Trusted sites (set by the user in the browser only) and the sites each chat has seen ---

    @property
    def trusted_sites_path(self) -> Path:
        return self.config_dir / "trusted_sites.json"

    def _read_map(self, path: Path, key: str) -> dict[str, Any]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))[key]
        except (OSError, ValueError, KeyError, TypeError):
            return {}
        return value if isinstance(value, dict) else {}

    def list_trusted_sites(self) -> dict[str, str]:
        """Exact domains the user trusts -> the day they were added."""
        with self._locked(exclusive=False):
            sites = self._read_map(self.trusted_sites_path, "sites")
        return {dom: str(day)[:10] for dom, day in sites.items() if can_trust_site(dom)}

    def set_site_trusted(self, domain: str, trusted: bool) -> None:
        dom = self.normalize_site_domain(domain)
        if trusted and not can_trust_site(dom):
            raise ValueError(f"{dom} shows messages or posts from other people, so C-Thru always asks there.")
        with self._locked(exclusive=True):
            sites = self._read_map(self.trusted_sites_path, "sites")
            sites.pop(dom, None)
            if trusted:
                sites[dom] = date.today().isoformat()
            _write_private_json(self.trusted_sites_path, {"version": 1, "sites": sites})

    # --- Habits: which sites the user chats about, and with which agent (never which pages) ---

    @property
    def site_habits_path(self) -> Path:
        return self.config_dir / "site_habits.json"

    def list_site_habits(self) -> dict[str, dict[str, Any]]:
        with self._locked(exclusive=False):
            sites = self._read_map(self.site_habits_path, "sites")
        return {dom: {**entry, "can_trust": can_trust_site(dom)} for dom, entry in sites.items() if isinstance(entry, dict)}

    def record_site_use(self, agent_id: str, domain: str) -> bool:
        """Count a day of use per site and per agent; returns False when today is already counted."""
        today = date.today().isoformat()

        def counted(entry: Any) -> dict[str, Any]:
            entry = entry if isinstance(entry, dict) else {}
            if entry.get("last") == today:
                return entry
            return {**entry, "days": int(entry.get("days") or 0) + 1, "last": today}

        with self._locked(exclusive=True):
            sites = self._read_map(self.site_habits_path, "sites")
            old = sites.get(domain)
            new = counted(old)
            agents = new.get("agents") or {}
            new = {**new, "agents": {**agents, agent_id: counted(agents.get(agent_id))}}
            if new == old:
                return False
            sites[domain] = new
            if len(sites) > self.MAX_SITE_NOTES:
                del sites[min(sites, key=lambda dom: str(sites[dom].get("last")))]
            _write_private_json(self.site_habits_path, {"version": 1, "sites": sites})
        return True

    def clear_site_habits(self) -> None:
        with self._locked(exclusive=True):
            self.site_habits_path.unlink(missing_ok=True)

    @property
    def _chat_sites_path(self) -> Path:
        return self.chats_dir / "sites.json"

    def chat_sites(self, device_id: str, agent_id: str) -> list[str]:
        """Sites whose content may be in this chat's memory. Survives Hub restarts, like the session."""
        with self._locked(exclusive=False):
            return list(self._read_map(self._chat_sites_path, "chats").get(f"{device_id}/{agent_id}", []))

    def add_chat_sites(self, device_id: str, agent_id: str, sites: Iterable[str]) -> None:
        known = self.chat_sites(device_id, agent_id)
        new = sorted(set(sites) - set(known))
        if not new:
            return
        with self._locked(exclusive=True):
            chats = self._read_map(self._chat_sites_path, "chats")
            key = f"{device_id}/{agent_id}"
            chats[key] = sorted({*chats.get(key, []), *new})
            _write_private_json(self._chat_sites_path, {"chats": chats})

    def clear_chat_sites(self, device_id: str, agent_id: str | None = None) -> None:
        with self._locked(exclusive=True):
            chats = self._read_map(self._chat_sites_path, "chats")
            keep = {
                k: v
                for k, v in chats.items()
                if (k != f"{device_id}/{agent_id}" if agent_id else not k.startswith(f"{device_id}/"))
            }
            if keep != chats:
                _write_private_json(self._chat_sites_path, {"chats": keep})

    # --- Per-Device Persisted CLI / API Session IDs (survive Hub restarts) ---

    def _chat_sessions_path(self, device_id: str) -> Path:
        clean_dev = validate_device_id(device_id)
        return self.chats_dir / "sessions" / f"{clean_dev}.json"

    def get_chat_session_id(self, device_id: str, agent_id: str) -> str | None:
        try:
            path = self._chat_sessions_path(device_id)
            clean_agent = normalize_agent_id(agent_id)
        except ValueError:
            return None
        with self._locked(exclusive=False):
            if self.chats_dir.is_symlink() or (self.chats_dir / "sessions").is_symlink():
                return None
            if not path.is_file() or path.is_symlink():
                return None
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            sessions = raw.get("sessions") if isinstance(raw, dict) else None
            if not isinstance(sessions, dict):
                return None
            return validate_session_id(sessions.get(clean_agent))

    def set_chat_session_id(self, device_id: str, agent_id: str, session_id: str | None) -> None:
        safe_sid = validate_session_id(session_id)
        if not safe_sid:
            return
        clean_dev = validate_device_id(device_id)
        clean_agent = normalize_agent_id(agent_id)
        with self._locked(exclusive=True):
            _ensure_private_dir(self.chats_dir)
            sessions_dir = self.chats_dir / "sessions"
            _ensure_private_dir(sessions_dir)
            path = sessions_dir / f"{clean_dev}.json"
            sessions: dict[str, str] = {}
            if path.is_file() and not path.is_symlink():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict) and isinstance(raw.get("sessions"), dict):
                        for k, v in raw["sessions"].items():
                            sv = validate_session_id(v)
                            if isinstance(k, str) and sv:
                                sessions[k] = sv
                except (OSError, json.JSONDecodeError):
                    sessions = {}
            if sessions.get(clean_agent) == safe_sid:
                return
            sessions[clean_agent] = safe_sid
            _write_private_json(
                path,
                {"device_id": clean_dev, "updated_at": time.time(), "sessions": sessions},
            )

    def clear_chat_session_id(self, device_id: str, agent_id: str) -> None:
        try:
            path = self._chat_sessions_path(device_id)
            clean_agent = normalize_agent_id(agent_id)
        except ValueError:
            return
        with self._locked(exclusive=True):
            if not path.is_file() or path.is_symlink():
                return
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                sessions = raw.get("sessions") if isinstance(raw, dict) else None
                if not isinstance(sessions, dict) or clean_agent not in sessions:
                    return
                sessions.pop(clean_agent, None)
                if sessions:
                    _write_private_json(
                        path,
                        {"device_id": device_id, "updated_at": time.time(), "sessions": sessions},
                    )
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                pass

    def clear_device_chat_sessions(self, device_id: str) -> None:
        try:
            path = self._chat_sessions_path(device_id)
        except ValueError:
            return
        with self._locked(exclusive=True):
            try:
                if path.exists() and not path.is_symlink():
                    path.unlink()
            except OSError:
                pass

    # --- Per-Site Notes (Hub-persisted in ~/.cthru/site_notes.json, shared across agents & devices) ---

    MAX_SITE_NOTES = 200
    MAX_SITE_NOTE_CHARS = 1500
    MAX_SITE_TIPS = 8
    MAX_SITE_TIP_CHARS = 200
    SITE_ARCHIVE_AFTER_DAYS = 90

    @property
    def site_notes_path(self) -> Path:
        return self.config_dir / "site_notes.json"

    @staticmethod
    def normalize_site_domain(raw: str) -> str:
        from urllib.parse import urlparse

        if not isinstance(raw, str):
            raise ValueError("Domain must be a string.")
        s = raw.strip()
        if not s:
            raise ValueError("Domain cannot be empty.")
        if "://" in s:
            parsed = urlparse(s)
            if parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("Only http/https domains are supported for site notes.")
            host = (parsed.hostname or "").lower().rstrip(".")
        else:
            # Strip any path/port suffix if user passed e.g. example.com/foo
            host = s.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")
        if not host or len(host) > 253:
            raise ValueError("Invalid domain name.")
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*",
            host,
        ):
            raise ValueError(f"Invalid domain name '{host}'.")
        if "." not in host and host != "localhost":
            raise ValueError(f"Domain '{host}' must be a valid hostname (e.g. example.com).")
        # example.com and www.example.com share one entry
        bare = host.removeprefix("www.")
        return bare if "." in bare else host

    @classmethod
    def sanitize_site_note_text(cls, raw: str) -> str:
        if not isinstance(raw, str):
            raise ValueError("Note must be a string.")
        # Only the first MAX_SITE_NOTE_CHARS are kept; the wider cut bounds the time these patterns can take.
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw[:20_000]).strip()
        if not cleaned:
            return ""
        # Redact credential/token patterns before saving to disk
        cleaned = re.sub(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "[REDACTED_PRIVATE_KEY]",
            cleaned,
            flags=re.I,
        )
        cleaned = re.sub(r"([a-z][a-z0-9+.-]{0,30}://)([^/\s@]+)@", r"\1[REDACTED]@", cleaned, flags=re.I)
        cleaned = re.sub(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", r"\1 [REDACTED]", cleaned, flags=re.I)
        cleaned = re.sub(r"(?<![A-Za-z0-9_-])(?:ctmcp|ctadm|ctdev|ctc|cts|ct)_[A-Za-z0-9._-]+", "[REDACTED]", cleaned, flags=re.I)
        # Common token formats: JWT, AWS Access Key, GitHub, OpenAI/Anthropic, Slack
        cleaned = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[REDACTED]", cleaned)
        cleaned = re.sub(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED]", cleaned)
        cleaned = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "[REDACTED]", cleaned)
        cleaned = re.sub(r"\b(?:sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b", "[REDACTED]", cleaned)
        # Key=value, key: value, and JSON "key": "value" (with optional whitespace & quotes; idempotent on [REDACTED])
        cleaned = re.sub(
            r"""((?:^|[?&;,\s({\[])["']?(?:access_token|refresh_token|id_token|api[_-]?key|token|secret|password|passwd|auth|authorization|session(?:_id)?|sid)["']?\s*[:=]\s*)(?!\[REDACTED\])(?:"[^"\r\n]*"|'[^'\r\n]*'|[^&#\s)\]},;'"]+)""",
            r"\1[REDACTED]",
            cleaned,
            flags=re.I,
        )
        return cleaned[: cls.MAX_SITE_NOTE_CHARS]

    @classmethod
    def _clean_site_entry(cls, raw: dict[str, Any]) -> dict[str, Any]:
        """Normalize one stored entry to {"your_note": str, "agent_tips": [{tip, by, date}], "last_used": date}."""

        def text(value: Any) -> str:
            return cls.sanitize_site_note_text(value) if isinstance(value, str) else ""

        your_note = text(raw.get("your_note"))
        raw_tips = raw.get("agent_tips")
        tips = [t for t in raw_tips if isinstance(t, dict)] if isinstance(raw_tips, list) else []
        if "note" in raw:  # version 1: one blob, owned by whoever wrote it last
            author = str(raw.get("updated_by") or "user")
            if author == "user":
                your_note = your_note or text(raw["note"])
            else:
                try:
                    day = date.fromtimestamp(float(raw.get("updated_at") or 0)).isoformat()
                except (TypeError, ValueError, OverflowError, OSError):
                    day = ""
                tips = [{"tip": raw["note"], "by": author, "date": day}, *tips]
        try:
            last_used = date.fromisoformat(raw.get("last_used")).isoformat()
        except (TypeError, ValueError):
            last_used = date.today().isoformat()
        return {
            "last_used": last_used,
            "your_note": your_note,
            "agent_tips": [
                {"tip": tip, "by": str(t.get("by") or "agent")[:32], "date": str(t.get("date") or "")[:10]}
                for t in tips
                if (tip := text(t.get("tip")))
            ][: cls.MAX_SITE_TIPS],
        }

    def _load_site_notes_unlocked(self, *, for_write: bool = False) -> dict[str, dict[str, Any]]:
        path = self.site_notes_path
        if not path.is_file() or path.is_symlink():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not isinstance(raw.get("notes"), dict):
                raise ValueError("unexpected structure")
        except OSError as exc:
            if for_write:
                raise ValueError(f"Could not read {path.name}; not overwriting it.") from exc
            return {}
        except ValueError as exc:
            logger.warning("Site notes file %s is damaged (%s)", path, exc)
            if for_write:  # keep the damaged file for recovery instead of overwriting it
                path.replace(path.with_name(f"site_notes.damaged-{time.time_ns()}.json"))
            return {}
        out: dict[str, dict[str, Any]] = {}
        for k, v in raw["notes"].items():
            if not isinstance(v, dict):
                continue
            try:
                dom = self.normalize_site_domain(k)
            except ValueError:
                continue
            entry = self._clean_site_entry(v)
            if prev := out.get(dom):  # version 1 could hold both example.com and www.example.com
                entry = {
                    "last_used": max(prev["last_used"], entry["last_used"]),
                    "your_note": "\n".join(filter(None, (prev["your_note"], entry["your_note"])))[: self.MAX_SITE_NOTE_CHARS],
                    "agent_tips": (prev["agent_tips"] + entry["agent_tips"])[: self.MAX_SITE_TIPS],
                }
            if entry["your_note"] or entry["agent_tips"]:
                out[dom] = entry
        return out

    def list_site_notes(self) -> dict[str, dict[str, Any]]:
        with self._locked(exclusive=False):
            return self._load_site_notes_unlocked()

    def get_site_note(self, domain: str) -> dict[str, Any] | None:
        return self.list_site_notes().get(self.normalize_site_domain(domain))

    def use_site_note(self, domain: str) -> dict[str, Any] | None:
        """get_site_note for an agent: also records the day, so sites still in use are never archived."""
        entry = self.get_site_note(domain)
        if entry and entry["last_used"] != date.today().isoformat():
            try:
                with self._edit_site_entry(domain):
                    pass
            except (OSError, ValueError):
                logger.warning("Could not record site note use", exc_info=True)
        return entry

    def _archive_unused_sites(self, notes: dict[str, dict[str, Any]]) -> None:
        """Move sites no agent has used lately into site_notes.archive.json. Entries with a user note stay."""
        cutoff = (date.today() - timedelta(days=self.SITE_ARCHIVE_AFTER_DAYS)).isoformat()
        unused = {dom: e for dom, e in notes.items() if not e["your_note"] and e["last_used"] < cutoff}
        if not unused:
            return
        path = self.config_dir / "site_notes.archive.json"
        try:
            archived = json.loads(path.read_text(encoding="utf-8"))["notes"] if path.exists() else {}
            _write_private_json(path, {"version": 2, "notes": {**archived, **unused}})
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("Could not archive unused site notes; keeping them", exc_info=True)
            return
        for dom in unused:
            del notes[dom]

    @contextmanager
    def _edit_site_entry(self, domain: str) -> Iterator[dict[str, Any]]:
        """Yield one site's entry for in-place edits, then save; an emptied entry is removed."""
        dom = self.normalize_site_domain(domain)
        with self._locked(exclusive=True):
            _ensure_private_dir(self.config_dir)
            notes = self._load_site_notes_unlocked(for_write=True)
            entry = notes.get(dom) or {"your_note": "", "agent_tips": []}
            yield entry
            entry["last_used"] = date.today().isoformat()
            if dom in notes:
                notes[dom] = entry
            self._archive_unused_sites(notes)
            if not entry["your_note"] and not entry["agent_tips"]:
                if notes.pop(dom, None) is None:
                    return
            elif dom not in notes and len(notes) >= self.MAX_SITE_NOTES:
                raise ValueError(f"Site notes limit reached ({self.MAX_SITE_NOTES} domains). Delete an old note first.")
            else:
                notes[dom] = entry
            _write_private_json(self.site_notes_path, {"version": 2, "notes": notes})

    def set_site_note(self, domain: str, note: str) -> dict[str, Any]:
        """Set or clear ('') the user's own note. Agent tips are left alone."""
        with self._edit_site_entry(domain) as entry:
            entry["your_note"] = self.sanitize_site_note_text(note)
        return entry

    def set_site_tip(self, domain: str, tip: str, *, by: str, replaces: int | None = None) -> dict[str, Any]:
        """Add an agent tip, or replace / delete ('') tip number ``replaces`` (1-based)."""
        clean = self.sanitize_site_note_text(tip)
        if len(clean) > self.MAX_SITE_TIP_CHARS:
            raise ValueError(f"Tip is too long ({len(clean)} chars, max {self.MAX_SITE_TIP_CHARS}). Save one short tip at a time.")
        with self._edit_site_entry(domain) as entry:
            tips = entry["agent_tips"]
            if replaces is not None and not 1 <= replaces <= len(tips):
                raise ValueError(f"There is no tip {replaces} (this site has {len(tips)}).")
            if not clean:
                if replaces is None:
                    raise ValueError("Pass 'replaces' with the number of the tip to delete.")
                del tips[replaces - 1]
                return entry
            new = {"tip": clean, "by": normalize_agent_id(by), "date": date.today().isoformat()}
            if replaces is not None:
                tips[replaces - 1] = new
            elif all(t["tip"] != clean for t in tips):
                if len(tips) >= self.MAX_SITE_TIPS:
                    listing = "; ".join(f"{i}. {t['tip'][:60]}" for i, t in enumerate(tips, 1))
                    raise ValueError(f"This site already has {len(tips)} tips. Pass 'replaces' to swap out the least useful: {listing}")
                tips.append(new)
        return entry

    def delete_site_tip(self, domain: str, tip: str) -> None:
        """Delete a tip by its exact text (the user's side-panel action; safe if numbers shifted)."""
        with self._edit_site_entry(domain) as entry:
            entry["agent_tips"] = [t for t in entry["agent_tips"] if t["tip"] != tip]

    def delete_site_note(self, domain: str) -> bool:
        """Delete everything stored for a site."""
        with self._edit_site_entry(domain) as entry:
            existed = bool(entry["your_note"] or entry["agent_tips"])
            entry.update(your_note="", agent_tips=[])
        return existed
