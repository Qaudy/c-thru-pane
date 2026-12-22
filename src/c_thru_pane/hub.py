"""Central device hub: multi-device WebSocket registry, scoped tokens, RPC routing, security checks."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import unicodedata
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

from aiohttp import web

from . import __version__
from .activity import append_activity
from .agents import AgentSpec, discover_agents, resolve_agent_spec
from .automations import Automations
from .config import LOCAL_FILE_SITE, CompanionRecord, ConfigStore, DeviceRecord, can_trust_site
from .protocol import BROWSER_NAMES, MUTATING_TOOLS, RAW_OUTPUT_TOOLS, READ_ONLY_TOOLS
from .security import (
    ActionRateLimiter,
    check_url_allowed,
    frame_untrusted_browser_data,
    generate_token,
    hash_token,
    normalize_agent_id,
    scrub_headers,
    scrub_url_secrets,
)


NO_BROWSER_CONNECTED_MESSAGE = (
    "No browser is connected to C-Thru Pane yet. Ask the user to make sure Chrome or Vivaldi "
    "(or Brave/Edge) is open with the C-Thru Pane extension installed, then open its side panel "
    "and click Connect (pair the browser first if it has never been paired). Once connected, call "
    "browsers_list to confirm it is online and retry. Do not loop retrying until the user confirms."
)
SCOPED_TOKEN_TTL_SEC = 1800.0
CHAT_POST_RATE_LIMIT_PER_MIN = 10


class HubError(RuntimeError):
    """Structured error surfaced cleanly to MCP clients."""

    def __init__(self, message: str, *, browser_detail: str | None = None):
        super().__init__(message)
        self.browser_detail = browser_detail


logger = logging.getLogger("c_thru_pane.hub")

MAX_REVIEW_CHARS = 60_000
# Built-in tools that only touch the agent's own notes or load local instructions.
HARMLESS_TOOLS = frozenset(
    {"TodoWrite", "ToolSearch", "Skill", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "update_steps"}
)
# Where Antigravity keeps the descriptions of C-Thru's own tools; it reads them before calling one.
AGY_TOOL_DOCS = Path.home() / ".gemini" / "antigravity-cli" / "mcp" / "c-thru-pane"


def is_harmless_tool(tool: str, tool_input: dict[str, Any], workspace: Path | None) -> bool:
    if tool in HARMLESS_TOOLS:
        return True
    if tool == "call_mcp_tool":  # Antigravity's wrapper; the browser tools have their own approvals
        return tool_input.get("ServerName") == "c-thru-pane"
    if tool == "read_file":
        path = Path(str(tool_input.get("Path") or "/"))
        if path.is_absolute() and path.resolve().is_relative_to(AGY_TOOL_DOCS.resolve()):
            return True
        return workspace is not None and (workspace / path).resolve().is_relative_to(workspace.resolve())
    if workspace is None or tool not in {"Read", "Glob", "Grep"}:
        return False
    # Reading is fine inside the chat's own folder. A glob can climb out with "..", so it must not.
    raw = str(tool_input.get("file_path") or tool_input.get("path") or ".")
    pattern = str(tool_input.get("pattern") or "") if tool == "Glob" else ""
    if ".." in pattern or pattern.startswith(("/", "~")) or raw.startswith("~"):
        return False
    root = workspace.resolve()
    return (root / raw).resolve().is_relative_to(root)


def describe_tool_use(tool: str, tool_input: dict[str, Any]) -> str:
    """Everything the tool would do, as text the user can judge."""
    if tool == "Bash" and set(tool_input) <= {"command", "description", "timeout"}:
        text = str(tool_input.get("command") or "")
    elif tool == "run_command" and set(tool_input) <= {"CommandLine", "WaitMsBeforeAsync", "toolSummary"}:
        text = str(tool_input.get("CommandLine") or "")
    else:
        text = "\n".join(f"{k}: {v if isinstance(v, str) else json.dumps(v)}" for k, v in tool_input.items())
    # Show invisible and direction-changing characters, which could make a command look like another one.
    return "".join(
        c if c in "\n\t" or unicodedata.category(c) not in {"Cc", "Cf"} else f"\\u{ord(c):04x}" for c in text
    )


TIP_REMINDER_ACTIONS = 10
TIP_REMINDER = (
    "C-Thru: you have done a lot on this site. If you learned something non-obvious about how it works that is not "
    "saved yet, save one short tip with site_notes_set before you finish. If not, carry on."
)


@dataclass
class ScopedMcpToken:
    token_hash: str
    agent_id: str
    locked_device_id: str
    created_at: float = field(default_factory=time.time)


@dataclass
class ConnectedDevice:
    device_id: str
    record: DeviceRecord
    ws: web.WebSocketResponse
    connected_at: float = field(default_factory=time.time)
    last_heartbeat: float = field(default_factory=time.time)
    paused: bool = False
    safety_mode: str = "work_strict"
    attached_tabs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    extension_version: str = "0.1.0"

    def summary(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "label": self.record.label,
            "online": True,
            "paused": self.paused,
            "safety_mode": self.safety_mode,
            "extension_version": self.extension_version,
            "allow_chat": self.record.allow_chat,
            "allow_mcp": self.record.allow_mcp,
            "attached_tabs_by_agent": {
                agent: len(tabs) if isinstance(tabs, list) else 0
                for agent, tabs in self.attached_tabs.items()
            },
            "connected_at": self.connected_at,
            "last_heartbeat": self.last_heartbeat,
        }


@dataclass
class CompanionConnection:
    record: CompanionRecord
    ws: web.WebSocketResponse
    browsers: list[str]
    mode: str
    platform: str
    wake: PendingWake | None = None


@dataclass
class PendingWake:
    browser: str | None
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    ack: asyncio.Future[str] = field(default_factory=lambda: asyncio.get_running_loop().create_future())
    sender: asyncio.Task[str] = field(init=False)
    callers: int = 0


class BridgeHub:
    """Routes MCP tool calls & side-panel chat between Pi agents and connected browser devices."""

    def __init__(
        self,
        store: ConfigStore,
        *,
        agents: dict[str, AgentSpec] | None = None,
        hermes_profiles_dir: Path | None = None,
        which_fn: Callable[[str], str | None] | None = None,
    ):
        self.store = store
        self._hermes_profiles_dir = hermes_profiles_dir
        self._which_fn = which_fn
        self.agents: dict[str, AgentSpec] = (
            dict(agents)
            if agents is not None
            else discover_agents(
                store,
                hermes_profiles_dir=hermes_profiles_dir,
                which_fn=which_fn,
            )
        )
        self.companions: dict[str, CompanionConnection] = {}
        self._online_waiters: dict[str, set[asyncio.Event]] = {}
        self._last_wake: dict[str, float] = {}
        self.devices: dict[str, ConnectedDevice] = {}
        # (agent, site) -> browser actions since that agent last saved a tip or was reminded to
        self.automations = Automations(self)
        self.read_only_turns: set[tuple[str, str]] = set()  # (device, agent) running unattended, read-only
        self._actions_since_tip: dict[tuple[str, str], int] = {}
        self._active_sockets: dict[str, set[web.WebSocketResponse]] = {}
        self._device_locks: dict[str, asyncio.Lock] = {}
        self._pending_rpcs: dict[str, tuple[web.WebSocketResponse, asyncio.Future[dict[str, Any]]]] = {}
        self._scoped_tokens: dict[str, ScopedMcpToken] = {}  # hash -> ScopedMcpToken
        self._device_reset_hooks: list[Callable[[str], None]] = []
        self._tool_event_hooks: list[Callable[[str, str, str], None]] = []
        self._chat_cancel_hooks: dict[tuple[str, web.WebSocketResponse], Callable[[], None]] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        # Soft per-agent limit sits below the extension's 30/min whole-browser circuit breaker
        # so one noisy agent gets a soft Hub error without pausing every other agent on the browser.
        self.action_limiter = ActionRateLimiter(max_actions_per_minute=25)
        self.chat_post_limiter = ActionRateLimiter(max_actions_per_minute=CHAT_POST_RATE_LIMIT_PER_MIN)
        self.audit_log: deque[dict[str, Any]] = deque(maxlen=250)

    def register_device_reset_hook(self, hook: Callable[[str], None]) -> None:
        """Register a callback invoked when a device is revoked or invalidated (e.g. clear CLI sessions)."""
        self._device_reset_hooks.append(hook)

    def _run_device_reset_hooks(self, device_id: str) -> None:
        for hook in self._device_reset_hooks:
            try:
                hook(device_id)
            except Exception:
                pass

    def register_tool_event_hook(self, hook: Callable[[str, str, str], None]) -> None:
        """Register a callback invoked when an MCP tool call is dispatched to a browser device."""
        self._tool_event_hooks.append(hook)

    def _run_tool_event_hooks(self, device_id: str, agent_id: str, tool: str) -> None:
        for hook in self._tool_event_hooks:
            try:
                hook(device_id, agent_id, tool)
            except Exception:
                pass

    def refresh_agents(self) -> dict[str, AgentSpec]:
        """Re-run auto-discovery for built-in CLIs, Hermes profiles, and agents.json."""
        self.agents = discover_agents(
            self.store,
            hermes_profiles_dir=self._hermes_profiles_dir,
            which_fn=self._which_fn,
        )
        return self.agents

    def list_agents(self) -> list[dict[str, Any]]:
        """Return wire-formatted agent descriptors for auth_ok and status endpoints."""
        return [spec.to_wire_dict() for spec in self.agents.values()]

    def get_agent_spec(self, agent_id: str) -> AgentSpec:
        """Look up an AgentSpec in the dynamic registry or synthesize a deterministic MCP spec."""
        return resolve_agent_spec(agent_id, self.agents)

    def get_agent_meta(self, agent_id: str) -> dict[str, Any]:
        """Return visual metadata (id, name, color, btn_bg, chrome_color) for Chrome overlays & tab groups."""
        return self.get_agent_spec(agent_id).to_agent_meta()

    def _lock_for(self, device_id: str) -> asyncio.Lock:
        lock = self._device_locks.get(device_id)
        if lock is None:
            lock = asyncio.Lock()
            self._device_locks[device_id] = lock
        return lock

    def _audit(self, event: str, **fields: Any) -> None:
        entry = {"ts": time.time(), "event": event, **fields}
        self.audit_log.append(entry)
        try:
            append_activity(self.store.config_dir, entry)
        except OSError:
            logger.warning("Could not write the activity log", exc_info=True)

    # --- Ask before a chat that has read an untrusted site uses the agent's own tools ---

    def note_chat_sites(self, device_id: str, agent_id: str, urls: Iterable[Any]) -> None:
        """Remember which sites' content may have reached this side-panel chat."""
        sites = set()
        for url in urls:
            if str(url or "").lower().startswith("file:"):
                sites.add(LOCAL_FILE_SITE)
                continue
            try:
                sites.add(self.store.normalize_site_domain(str(url or "")))
            except ValueError:  # blank tab
                continue
        self.store.add_chat_sites(device_id, agent_id, sites)

    async def record_habit(self, agent_id: str, tabs: Iterable[Any]) -> None:
        """Count the tab the user is looking at; tabs an agent opened in the background don't count."""
        for tab in tabs:
            if isinstance(tab, dict) and tab.get("active") is True and str(tab.get("url") or "").startswith("http"):
                try:
                    domain = self.store.normalize_site_domain(tab["url"])
                except ValueError:
                    continue
                if self.store.record_site_use(agent_id, domain):
                    await self.broadcast_site_notes()

    def untrusted_chat_sites(self, device_id: str, agent_id: str) -> list[str]:
        trusted = self.store.list_trusted_sites()
        return [s for s in self.store.chat_sites(device_id, agent_id) if s not in trusted]

    async def review_tool_use(
        self, agent_id: str, device_id: str, tool: str, tool_input: dict[str, Any], workspace: Path | None,
        *, flagged: str = "",
    ) -> tuple[str, str]:
        """Decide one built-in tool call of a side-panel agent: ("pass" | "allow" | "deny", reason).

        ``flagged`` is why the agent's own CLI wants an answer; the user is then always asked.
        """
        if tool.startswith("mcp__c-thru-pane__") or is_harmless_tool(tool, tool_input, workspace):
            return "pass", ""
        detail = describe_tool_use(tool, tool_input)
        logged = {
            "agent_id": agent_id, "device_id": device_id, "tool": tool,
            "detail": self.store.sanitize_site_note_text(detail)[:500],
        }
        if (device_id, agent_id) in self.read_only_turns:
            self._audit("agent_tool", decision="denied", reason="read_only_run", **logged)
            return "deny", "This scheduled run is read-only: report what you see and what you would do."
        conn = self.devices.get(device_id)
        if conn:  # a tab may have moved to another site since the last browser call
            self.note_chat_sites(device_id, agent_id, (t.get("url") for t in conn.attached_tabs.get(agent_id, [])))
        sites = self.untrusted_chat_sites(device_id, agent_id)
        if tool == "WebFetch":  # what it fetches enters the chat too
            self.note_chat_sites(device_id, agent_id, [tool_input.get("url")])
        if not sites and not flagged:
            self._audit("agent_tool", decision="not_asked", **logged)
            return "pass", ""
        if len(detail) > MAX_REVIEW_CHARS:
            self._audit("agent_tool", decision="denied", reason="too_long", **logged)
            return "deny", "This is too long for the user to review in the browser. Do it in smaller steps."
        try:
            _, result = await self.call_device(
                device_id,
                agent_id=agent_id,
                tool="agent_permission",
                params={
                    "action": tool,
                    "detail": detail,
                    "sites": sites,
                    # Trusting the site would not stop the CLI from flagging this.
                    "can_trust": not flagged and all(can_trust_site(s) for s in sites),
                    **({"flagged": flagged} if flagged else {}),
                },
                timeout=120.0,
            )
        except HubError as exc:
            self._audit("agent_tool", decision="denied", reason="no_answer", **logged)
            return "deny", f"C-Thru could not get the user's approval, so this was not run: {exc}"
        if result.get("approved") is not True:
            self._audit("agent_tool", decision="denied", **logged)
            return "deny", "The user did not approve this in the C-Thru side panel. Do not retry or work around it."
        if result.get("trust_sites") is True:
            for site in sites:
                if can_trust_site(site):
                    self.store.set_site_trusted(site, True)
                    self._audit("site_trusted", device_id=device_id, site=site)
            await self.broadcast_site_notes()
        self._audit("agent_tool", decision="approved", **logged)
        return "allow", "Approved by the user in the C-Thru side panel."

    def register_chat_cancel_hook(
        self, device_id: str, ws: web.WebSocketResponse, callback: Callable[[], None]
    ) -> None:
        self._chat_cancel_hooks[(device_id, ws)] = callback

    def unregister_chat_cancel_hook(self, device_id: str, ws: web.WebSocketResponse) -> None:
        self._chat_cancel_hooks.pop((device_id, ws), None)

    async def enforce_live_device_validity(self, device_id: str) -> bool:
        """Re-check disk state so offline revokes/re-pairs disconnect and permission changes apply live."""
        self.store.reload_if_changed()
        conn = self.devices.get(device_id)
        if not conn:
            return False
        if self.store.config_unreadable:
            self._fail_rpcs_for_socket(conn.ws, "Hub configuration is unreadable; failing closed")
            return False
        disk_rec = self.store.config.devices.get(device_id)
        if (
            disk_rec is None
            or disk_rec.revoked
            or disk_rec.token_hash != conn.record.token_hash
        ):
            await self.disconnect_device(
                device_id,
                code=4003,
                reason=b"Device revoked or re-paired",
                expected=conn,
                clear_sessions=True,
            )
            return False
        prev_chat = conn.record.allow_chat
        prev_mcp = conn.record.allow_mcp
        if disk_rec.allow_chat != prev_chat or disk_rec.allow_mcp != prev_mcp:
            self._audit(
                "device_permissions_updated",
                device_id=device_id,
                allow_chat=disk_rec.allow_chat,
                allow_mcp=disk_rec.allow_mcp,
            )
        conn.record = disk_rec
        if prev_chat and not disk_rec.allow_chat:
            hook = self._chat_cancel_hooks.get((device_id, conn.ws))
            if hook is not None:
                hook()
        if prev_mcp and not disk_rec.allow_mcp:
            reason = f"MCP control disabled for device '{device_id}'"
            self._fail_rpcs_for_socket(conn.ws, reason)
            if not conn.ws.closed:
                async def _notify_cancel_rpcs(target_ws: web.WebSocketResponse, msg: str) -> None:
                    try:
                        await target_ws.send_json({"type": "cancel_all_rpcs", "reason": msg})
                    except Exception:
                        pass

                t = asyncio.create_task(_notify_cancel_rpcs(conn.ws, reason))
                self._bg_tasks.add(t)
                t.add_done_callback(self._bg_tasks.discard)
        return True

    async def sweep_live_devices(self) -> None:
        await asyncio.gather(*(self.enforce_live_device_validity(device_id) for device_id in self.devices))

    async def disconnect_device(
        self,
        device_id: str,
        *,
        code: int = 4003,
        reason: bytes = b"Disconnected",
        expected: ConnectedDevice | None = None,
        clear_sessions: bool = False,
    ) -> None:
        to_close: list[web.WebSocketResponse] = []
        async with self._lock_for(device_id):
            if expected is not None and self.devices.get(device_id) is not expected:
                return
            sockets = self._active_sockets.pop(device_id, set())
            for sock in sockets:
                to_close.append(sock)
                self._fail_rpcs_for_socket(sock, f"Device '{device_id}' disconnected")
            conn = self.devices.pop(device_id, None)
            if conn and conn.ws not in to_close:
                to_close.append(conn.ws)
                self._fail_rpcs_for_socket(conn.ws, f"Device '{device_id}' disconnected")
            for digest, tok in list(self._scoped_tokens.items()):
                if tok.locked_device_id == device_id:
                    self._scoped_tokens.pop(digest, None)
            if clear_sessions:
                self._run_device_reset_hooks(device_id)
        for sock in to_close:
            if not sock.closed:
                try:
                    await sock.close(code=code, message=reason)
                except Exception:
                    pass

    # --- Ephemeral Scoped MCP Tokens (for side-panel chat isolation) ---

    def issue_scoped_token(self, agent_id: str, device_id: str) -> str:
        """Issue a short-lived MCP token immutably locked to (agent_id, device_id)."""
        clean_agent = normalize_agent_id(agent_id)
        raw = generate_token("cts")
        digest = hash_token(raw)
        self._scoped_tokens[digest] = ScopedMcpToken(
            token_hash=digest,
            agent_id=clean_agent,
            locked_device_id=device_id,
        )
        return raw

    def resolve_scoped_token(
        self, token: str | None, *, ttl_seconds: float = SCOPED_TOKEN_TTL_SEC
    ) -> ScopedMcpToken | None:
        if not token or not token.startswith("cts_"):
            return None
        digest = hash_token(token)
        scoped = self._scoped_tokens.get(digest)
        if scoped is None:
            return None
        if time.time() - scoped.created_at > ttl_seconds:
            self._scoped_tokens.pop(digest, None)
            return None
        return scoped

    def revoke_scoped_token(self, token: str | None) -> None:
        if not token:
            return
        self._scoped_tokens.pop(hash_token(token), None)

    def _fail_rpcs_for_socket(self, ws: web.WebSocketResponse, message: str) -> None:
        for req_id, (owner_ws, fut) in list(self._pending_rpcs.items()):
            if owner_ws is ws:
                self._pending_rpcs.pop(req_id, None)
                if not fut.done():
                    fut.set_exception(HubError(message))

    def _companion_valid(self, conn: CompanionConnection) -> bool:
        self.store.reload_if_changed()
        rec = self.store.config.companions.get(conn.record.companion_id)
        return bool(rec and not rec.revoked and rec.token_hash == conn.record.token_hash and not conn.ws.closed)

    async def register_companion(
        self, record: CompanionRecord, ws: web.WebSocketResponse, *, browsers: list[str],
        mode: str, platform: str,
    ) -> CompanionConnection:
        cid = record.companion_id
        old = self.companions.get(cid)
        if old:
            self.unregister_companion(cid, old.ws)
        conn = CompanionConnection(record, ws, browsers, mode, platform)
        self.companions[cid] = conn
        if old:
            await old.ws.close(code=4009, message=b"Replaced by newer connection")
        return conn

    def unregister_companion(self, companion_id: str, ws: web.WebSocketResponse) -> None:
        if self.is_current_companion_socket(companion_id, ws):
            conn = self.companions.pop(companion_id)
            if conn.wake and not conn.wake.ack.done():
                conn.wake.ack.set_result("disconnected")

    def is_current_companion_socket(self, companion_id: str, ws: web.WebSocketResponse) -> bool:
        conn = self.companions.get(companion_id)
        return conn is not None and conn.ws is ws

    def list_companions(self, *, locked_device_id: str | None = None) -> list[dict]:
        return [
            {"companion_id": conn.record.companion_id, "device_id": conn.record.device_id,
             "label": conn.record.label, "browsers": conn.browsers, "mode": conn.mode,
             "platform": conn.platform, "online": True,
             "browser_online": conn.record.device_id in self.devices}
            for conn in self.companions.values()
            if (not locked_device_id or conn.record.device_id == locked_device_id) and self._companion_valid(conn)
        ]

    def handle_companion_wake_ack(self, companion_id: str, data: dict, *, ws: web.WebSocketResponse) -> None:
        if not self.is_current_companion_socket(companion_id, ws):
            return
        conn = self.companions[companion_id]
        wake = conn.wake
        if (wake and not wake.ack.done() and self._companion_valid(conn)
                and data.get("request_id") == wake.request_id
                and data.get("status") in ("accepted", "denied", "error")):
            wake.ack.set_result(data["status"])

    async def wake_browser(
        self, *, device_id: str | None = None, browser: str | None = None,
        agent_id: str = "antigravity", wait_seconds: float = 15.0,
    ) -> dict:
        """Share one launch per companion while each caller waits for its own online deadline."""
        agent_id = normalize_agent_id(agent_id)
        if browser is not None and browser not in BROWSER_NAMES:
            raise HubError("Unknown browser name.")

        def already_connected(target):
            return {"ok": True, "already_connected": True, "device_id": target,
                    "launch_accepted": False, "browser_online": True}

        if device_id in self.devices:
            return already_connected(device_id)
        matches = [c for c in self.companions.values() if self._companion_valid(c)
                   and (device_id is None or c.record.device_id == device_id)]
        if not matches:
            raise HubError("No matching desktop companion is online.")
        if len(matches) != 1:
            raise HubError("Multiple desktop companions match. Specify a uniquely paired device_id.")
        conn = matches[0]
        device_id = conn.record.device_id
        if device_id in self.devices:
            return already_connected(device_id)

        device = self.store.config.devices.get(device_id)
        if device and (device.revoked or not device.allow_mcp):
            raise HubError("MCP control is disabled or revoked for this browser device.")
        if browser and browser not in conn.browsers:
            raise HubError("Requested browser is unavailable on this companion.")
        cid = conn.record.companion_id
        result = {"device_id": device_id, "companion_id": cid, "launch_accepted": False,
                  "browser_online": False, "ok": False}
        wake = conn.wake
        if wake is None:
            now = time.monotonic()
            if now - self._last_wake.get(cid, -float("inf")) < 15:
                return {**result, "status": "cooldown", "message": "Wait 15 seconds between wake requests."}
            self._last_wake[cid] = now
            wake = conn.wake = PendingWake(browser)
            wake.sender = asyncio.create_task(self._send_wake(conn, wake, agent_id))
        elif browser != wake.browser:
            return {**result, "status": "busy", "message": "Another browser launch is already in progress."}

        online = asyncio.Event()
        waiters = self._online_waiters.setdefault(device_id, set())
        waiters.add(online)
        wake.callers += 1
        try:
            status = await asyncio.shield(wake.sender)
            if status != "accepted":
                return {**result, "status": status}
            if device_id not in self.devices:
                try:
                    await asyncio.wait_for(online.wait(), timeout=wait_seconds)
                except TimeoutError:
                    pass
            if device_id in self.devices:
                return {**result, "ok": True, "launch_accepted": True, "browser_online": True, "status": "online"}
            return {**result, "launch_accepted": True, "status": "browser_offline",
                    "message": "Launch accepted, but the browser extension did not connect in time."}
        finally:
            waiters.discard(online)
            if not waiters:
                self._online_waiters.pop(device_id)
            wake.callers -= 1
            if not wake.callers:
                wake.sender.cancel()
                conn.wake = None

    async def _send_wake(self, conn: CompanionConnection, wake: PendingWake, agent_id: str) -> str:
        if not self._companion_valid(conn) or not self.is_current_companion_socket(conn.record.companion_id, conn.ws):
            return "disconnected"
        try:
            async with asyncio.timeout(60):
                await conn.ws.send_json({"type": "wake", "request_id": wake.request_id,
                                         "browser": wake.browser or "", "agent_id": agent_id})
                return await wake.ack
        except TimeoutError:
            return "ack_timeout"
        except (RuntimeError, OSError):
            return "disconnected"

    def status_snapshot(self) -> dict:
        return {"hub_version": __version__, "browsers": self.list_browsers(), "companions": self.list_companions(),
                "agents": self.list_agents(), "recent_audit": list(self.audit_log)[-25:]}

    async def register_device(
        self,
        record: DeviceRecord,
        ws: web.WebSocketResponse,
        *,
        safety_mode: str = "work_strict",
        paused: bool = False,
        extension_version: str = "0.1.0",
        publish: bool = True,
    ) -> ConnectedDevice:
        """Atomically register a device socket, superseding and closing ALL prior sockets for that ID."""
        to_close: list[web.WebSocketResponse] = []
        async with self._lock_for(record.device_id):
            sockets = self._active_sockets.setdefault(record.device_id, set())
            for old_ws in list(sockets):
                if old_ws is not ws:
                    to_close.append(old_ws)
                    sockets.discard(old_ws)
                    self._fail_rpcs_for_socket(old_ws, f"Device '{record.device_id}' replaced by newer connection")
                    existing = self.devices.get(record.device_id)
                    if existing is not None and existing.ws is old_ws:
                        self.devices.pop(record.device_id, None)
            sockets.add(ws)
            conn = ConnectedDevice(
                device_id=record.device_id,
                record=record,
                ws=ws,
                paused=paused,
                safety_mode=safety_mode,
                extension_version=extension_version,
            )
            if publish:
                self.devices[record.device_id] = conn
                for event in self._online_waiters.get(record.device_id, ()):
                    event.set()
                self._audit("device_connected", device_id=record.device_id, safety_mode=safety_mode)

        async def _close_superseded(stale_ws: web.WebSocketResponse) -> None:
            if not stale_ws.closed:
                try:
                    await stale_ws.close(code=4009, message=b"Replaced by newer connection")
                except Exception:
                    pass

        for old_ws in to_close:
            t = asyncio.create_task(_close_superseded(old_ws))
            self._bg_tasks.add(t)
            t.add_done_callback(self._bg_tasks.discard)
        return conn

    async def publish_device(self, conn: ConnectedDevice) -> bool:
        """Publish a registered device socket after auth_ok has been sent, waking any browser_wake waiters."""
        async with self._lock_for(conn.device_id):
            sockets = self._active_sockets.get(conn.device_id)
            if not sockets or conn.ws not in sockets:
                return False
            self.devices[conn.device_id] = conn
            for event in self._online_waiters.get(conn.device_id, ()):
                event.set()
            self._audit("device_connected", device_id=conn.device_id, safety_mode=conn.safety_mode)
            return True

    def unregister_device(self, device_id: str, ws: web.WebSocketResponse | None = None) -> None:
        sockets = self._active_sockets.get(device_id)
        if sockets is not None:
            if ws is not None:
                sockets.discard(ws)
            else:
                sockets.clear()
            if not sockets:
                self._active_sockets.pop(device_id, None)

        if ws is not None:
            self._fail_rpcs_for_socket(ws, f"Device '{device_id}' disconnected")

        conn = self.devices.get(device_id)
        if not conn:
            return
        if ws is not None and conn.ws is not ws:
            return
        self.devices.pop(device_id, None)
        if ws is None:
            self._fail_rpcs_for_socket(conn.ws, f"Device '{device_id}' disconnected")
        self._audit("device_disconnected", device_id=device_id)

    async def revoke_and_disconnect(self, device_id: str) -> bool:
        """Revoke device on disk and forcefully close EVERY active socket for that device_id."""
        to_close: list[web.WebSocketResponse] = []
        async with self._lock_for(device_id):
            revoked = self.store.revoke_device(device_id)
            sockets = self._active_sockets.pop(device_id, set())
            for sock in sockets:
                to_close.append(sock)
                self._fail_rpcs_for_socket(sock, f"Device '{device_id}' revoked")
            conn = self.devices.pop(device_id, None)
            if conn and conn.ws not in to_close:
                to_close.append(conn.ws)
                self._fail_rpcs_for_socket(conn.ws, f"Device '{device_id}' revoked")
            # Revoke any scoped chat tokens bound to this device
            for digest, tok in list(self._scoped_tokens.items()):
                if tok.locked_device_id == device_id:
                    self._scoped_tokens.pop(digest, None)
            self._run_device_reset_hooks(device_id)
            if revoked:
                self._audit("device_revoked", device_id=device_id)

        for sock in to_close:
            if not sock.closed:
                try:
                    await sock.close(code=4003, message=b"Device revoked")
                except Exception:
                    pass
        return revoked

    def update_device_state(
        self,
        device_id: str,
        payload: dict[str, Any],
        *,
        ws: web.WebSocketResponse | None = None,
    ) -> None:
        conn = self.devices.get(device_id)
        if not conn:
            return
        if ws is not None and conn.ws is not ws:
            return
        conn.last_heartbeat = time.time()
        self.store.record_device_seen(conn.record)
        if "paused" in payload and isinstance(payload["paused"], bool):
            conn.paused = payload["paused"]
        if "safety_mode" in payload and isinstance(payload["safety_mode"], str):
            conn.safety_mode = payload["safety_mode"][:32]
        if "attached_tabs" in payload and isinstance(payload["attached_tabs"], dict):
            sanitized: dict[str, list[dict[str, Any]]] = {}
            for agent, tabs in payload["attached_tabs"].items():
                if not isinstance(agent, str) or not isinstance(tabs, list):
                    continue
                sanitized[agent[:32]] = [t for t in tabs[:50] if isinstance(t, dict)]
            conn.attached_tabs = sanitized

    def resolve_rpc(
        self,
        device_id: str,
        message: dict[str, Any],
        *,
        ws: web.WebSocketResponse | None = None,
    ) -> None:
        req_id = message.get("id")
        if not isinstance(req_id, str):
            return
        entry = self._pending_rpcs.get(req_id)
        if not entry:
            return
        owner_ws, fut = entry
        # Validate exact owning socket BEFORE popping so another device cannot evict pending RPCs
        if ws is not None and owner_ws is not ws:
            return
        conn = self.devices.get(device_id)
        if ws is None and (not conn or conn.ws is not owner_ws):
            return
        self._pending_rpcs.pop(req_id, None)
        if fut.done():
            return
        if message.get("ok"):
            res = message.get("result")
            fut.set_result(res if isinstance(res, dict) else {"value": res})
        else:
            detail = message.get("error")
            if detail is not None and not isinstance(detail, str):
                detail = json.dumps(detail)
            fut.set_exception(HubError("Browser rejected the action", browser_detail=detail))

    def list_browsers(self, *, locked_device_id: str | None = None) -> list[dict[str, Any]]:
        out = []
        for conn in self.devices.values():
            if conn.ws.closed:
                continue
            if locked_device_id and conn.device_id != locked_device_id:
                continue
            out.append(conn.summary())
        return out

    def _resolve_device(self, device_id: str | None) -> ConnectedDevice | None:
        """Resolve a target device for operations that can also target an offline paired device.

        - If ``device_id`` is explicitly provided: return the connected device if online,
          ``None`` if it is a known non-revoked paired device that is currently offline,
          or raise ``HubError`` if unknown/revoked.
        - If ``device_id`` is ``None``: return the sole online device if exactly one is
          connected, or raise ``HubError`` if none or multiple are online.
        """
        online = [c for c in self.devices.values() if not c.ws.closed]
        if device_id:
            conn = self.devices.get(device_id)
            if conn and not conn.ws.closed:
                return conn
            self.store.reload_if_changed()
            rec = self.store.config.devices.get(device_id)
            if rec and not rec.revoked:
                return None
            raise HubError(f"Browser device '{device_id}' is unknown or revoked.")
        if not online:
            raise HubError(NO_BROWSER_CONNECTED_MESSAGE)
        if len(online) == 1:
            return online[0]
        names = ", ".join(c.device_id for c in online)
        raise HubError(
            f"Multiple browsers are connected ({names}). Pass device_id explicitly "
            f"(see browsers_list for labels)."
        )

    def _select_device(self, device_id: str | None) -> ConnectedDevice:
        online = [c for c in self.devices.values() if not c.ws.closed]
        if device_id:
            conn = self.devices.get(device_id)
            if not conn or conn.ws.closed:
                if not online:
                    raise HubError(
                        f"Browser device '{device_id}' is not connected. {NO_BROWSER_CONNECTED_MESSAGE}"
                    )
                available = ", ".join(c.device_id for c in online)
                raise HubError(
                    f"Browser device '{device_id}' is not connected. Online: {available}. "
                    f"Ask the user to open that browser's C-Thru Pane side panel and click Connect, "
                    f"or pass one of the online device_id values."
                )
            return conn
        if not online:
            raise HubError(NO_BROWSER_CONNECTED_MESSAGE)
        if len(online) == 1:
            return online[0]
        names = ", ".join(c.device_id for c in online)
        raise HubError(
            f"Multiple browsers are connected ({names}). Pass device_id explicitly "
            f"(see browsers_list for labels)."
        )

    def is_current_socket(self, device_id: str, ws: web.WebSocketResponse) -> bool:
        conn = self.devices.get(device_id)
        return conn is not None and conn.ws is ws and not ws.closed

    async def call_device(
        self,
        device_id: str | None,
        *,
        agent_id: str,
        tool: str,
        params: dict[str, Any],
        timeout: float = 120.0,
    ) -> tuple[ConnectedDevice, dict[str, Any]]:
        conn = self._select_device(device_id)
        if not await self.enforce_live_device_validity(conn.device_id):
            raise HubError(f"Browser device '{conn.device_id}' was revoked or re-paired.")
        if not conn.record.allow_mcp:
            raise HubError(f"MCP control is disabled for device '{conn.device_id}'")
        if conn.paused:
            raise HubError(
                f"Device '{conn.device_id}' is currently PAUSED via the browser's Kill/Pause switch."
            )
        if (conn.device_id, agent_id) in self.read_only_turns:
            # Enforced here, not in the browser, so a service-worker restart can't drop it.
            used = [step.get("tool") for step in params.get("steps") or []] if tool == "batch" else [tool]
            if any(name not in READ_ONLY_TOOLS | {"scroll", "hover", "chat_post"} for name in used):
                raise HubError("This scheduled run is read-only: report what you see and what you would do.")
        if tool == "batch":
            steps = params.get("steps") or []
            mutating_cost = sum(
                1 for s in steps if isinstance(s, dict) and s.get("tool") in MUTATING_TOOLS
            )
            if mutating_cost > 0:
                limiter_key = f"{conn.device_id}:{agent_id}"
                if not self.action_limiter.allow(limiter_key, cost=mutating_cost):
                    raise HubError(
                        f"Rate limit exceeded for {agent_id} on '{conn.device_id}'. Pausing to prevent runaway loop."
                    )
        elif tool in MUTATING_TOOLS:
            limiter_key = f"{conn.device_id}:{agent_id}"
            if not self.action_limiter.allow(limiter_key):
                raise HubError(
                    f"Rate limit exceeded for {agent_id} on '{conn.device_id}'. Pausing to prevent runaway loop."
                )

        # Defense-in-depth URL validation before sending to browser (including nested batch navigations)
        nav_urls: list[str] = []
        if tool in {"navigate", "tabs_create"}:
            url = params.get("url")
            if url:
                nav_urls.append(str(url))
        elif tool == "batch":
            for step in params.get("steps") or []:
                if isinstance(step, dict) and step.get("tool") == "navigate":
                    step_params = step.get("params") or {}
                    if isinstance(step_params, dict) and step_params.get("url"):
                        nav_urls.append(str(step_params["url"]))
        for url in nav_urls:
            if url.lower() not in {"back", "forward", "reload"}:
                allowed, reason = check_url_allowed(
                    url, tuple(self.store.config.extra_blocked_domains)
                )
                if not allowed:
                    self._audit("url_blocked", device_id=conn.device_id, agent_id=agent_id, url=scrub_url_secrets(url))
                    raise HubError(f"Blocked by Pi security policy: {reason}")

        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_rpcs[req_id] = (conn.ws, fut)

        payload = {
            "type": "rpc_request",
            "id": req_id,
            "agent_id": agent_id,
            "agent_meta": self.get_agent_meta(agent_id),
            "tool": tool,
            "params": params,
        }
        try:
            self._run_tool_event_hooks(conn.device_id, agent_id, tool)
            await conn.ws.send_str(json.dumps(payload, allow_nan=False))
            result = await asyncio.wait_for(fut, timeout=timeout)
            if tool not in ("agent_permission", "watch_check", "automation_run"):
                site = urlparse(str(result.get("url") or "")).hostname if isinstance(result, dict) else None
                self._audit(
                    "tool_ok", device_id=conn.device_id, agent_id=agent_id, tool=tool, **({"site": site} if site else {})
                )
            return conn, result
        except asyncio.TimeoutError as exc:
            self._pending_rpcs.pop(req_id, None)
            self._audit("tool_timeout", device_id=conn.device_id, agent_id=agent_id, tool=tool)
            raise HubError(
                f"Timed out waiting for '{tool}' on '{conn.device_id}' (approval may still be pending in browser). "
                "Do not repeat the action blindly: ask the user to answer the C-Thru Pane approval prompt, "
                "then call tabs_context to check the current state before retrying once."
            ) from exc
        except Exception as exc:
            self._pending_rpcs.pop(req_id, None)
            self._audit(
                "tool_error",
                device_id=conn.device_id,
                agent_id=agent_id,
                tool=tool,
                error=str(exc)[:200],
            )
            raise

    async def execute_mcp_tool(
        self,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None,
        *,
        default_device_id: str | None = None,
        locked_device_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Execute an MCP tool and format safe MCP content blocks."""
        try:
            clean_agent = normalize_agent_id(agent_id)
        except ValueError as exc:
            raise HubError(str(exc)) from exc
        args = dict(arguments or {})

        if tool_name == "site_notes_get":
            raw_domain = args.get("domain")
            if raw_domain:
                try:
                    dom = self.store.normalize_site_domain(str(raw_domain))
                except ValueError as exc:
                    raise HubError(str(exc)) from exc
                entry = self.store.use_site_note(dom)
                payload = {"domain": dom, "note": entry}
            else:
                # Names only: agents then ask for the one site they need.
                sites = sorted(self.store.list_site_notes())
                payload = {"count": len(sites), "sites": sites}
            body = frame_untrusted_browser_data(
                "site_notes",
                json.dumps(payload, indent=2, ensure_ascii=False),
            )
            return [{"type": "text", "text": body}]

        if tool_name == "site_notes_set":
            # Respect Pause / Read-Only mode on the active/locked browser device
            target_dev_id = locked_device_id or default_device_id
            check_conns = (
                [self.devices[target_dev_id]]
                if target_dev_id and target_dev_id in self.devices
                else list(self.devices.values())
            )
            for conn in check_conns:
                if conn.paused:
                    raise HubError("Blocked: agents are currently paused in the browser.")
                if conn.safety_mode == "read_only":
                    raise HubError("Blocked: site_notes_set is disabled in Read-Only safety mode.")
            try:
                dom = self.store.normalize_site_domain(str(args.get("domain") or ""))
            except ValueError as exc:
                raise HubError(str(exc)) from exc
            allowed, reason = check_url_allowed(
                f"https://{dom}", tuple(self.store.config.extra_blocked_domains)
            )
            if not allowed:
                raise HubError(f"Blocked by Pi security policy: {reason}")
            # Saved tips are handed to later chats about that site, so one page must not be able to
            # talk an agent into planting a tip about another site.
            tab_hosts = [
                urlparse(str(tab.get("url") or "")).hostname or ""
                for conn in check_conns
                for tab in conn.attached_tabs.get(clean_agent, [])
            ]
            if not any(host == dom or host.endswith(f".{dom}") for host in tab_hosts):
                raise HubError(f"You can only save tips for a site open in one of your attached tabs ('{dom}' is not).")
            try:
                saved = self.store.set_site_tip(
                    dom, str(args.get("note") or ""), by=clean_agent, replaces=args.get("replaces")
                )
            except ValueError as exc:
                raise HubError(str(exc)) from exc
            for key in [k for k in self._actions_since_tip if k[0] == clean_agent]:
                del self._actions_since_tip[key]
            await self.broadcast_site_notes()
            self._audit("site_notes_set", agent_id=clean_agent, domain=dom)
            payload = {
                "ok": True,
                "domain": dom,
                "agent_tips": {i: t["tip"] for i, t in enumerate(saved["agent_tips"], 1)},
            }
            body = frame_untrusted_browser_data(
                "site_notes",
                json.dumps(payload, indent=2, ensure_ascii=False),
            )
            return [{"type": "text", "text": body}]

        if tool_name == "browsers_list":
            browsers = self.list_browsers(locked_device_id=locked_device_id)
            companions = self.list_companions(locked_device_id=locked_device_id)
            listing: dict[str, Any] = {"browsers": browsers, "companions": companions}
            if not browsers:
                listing["hint"] = "Use browser_wake with a listed companion device_id." if companions else NO_BROWSER_CONNECTED_MESSAGE
            return [{"type": "text", "text": json.dumps(listing, indent=2)}]

        requested_device = args.pop("device_id", None)
        if locked_device_id:
            if requested_device and requested_device != locked_device_id:
                raise HubError(
                    f"Access denied: this session is locked to device '{locked_device_id}'."
                )
            device_id = locked_device_id
        else:
            device_id = requested_device or default_device_id

        if tool_name == "browser_wake":
            result = await self.wake_browser(device_id=device_id, browser=args.get("browser"),
                                             agent_id=clean_agent, wait_seconds=args.get("wait_seconds") or 15)
            return [{"type": "text", "text": json.dumps(result)}]

        if tool_name == "chat_post":
            text = str(args.get("message") or "").strip()[:16_000]
            if not text:
                raise HubError("Missing non-empty 'message' parameter.")
            # Resolve target device (or save to Hub even if the paired browser is currently offline)
            online_conn = self._resolve_device(device_id)
            if online_conn is not None:
                target_dev = online_conn.device_id
                if not await self.enforce_live_device_validity(target_dev):
                    raise HubError(f"Browser device '{target_dev}' was revoked or re-paired.")
                rec = online_conn.record
            else:
                assert device_id is not None
                target_dev = device_id
                rec = self.store.config.devices.get(target_dev)
            if not rec or rec.revoked:
                raise HubError(f"Browser device '{target_dev}' is unknown or revoked.")
            if not rec.allow_mcp:
                raise HubError(f"MCP control is disabled for device '{target_dev}'")
            if not rec.allow_chat:
                raise HubError("Chat is disabled for this device")
            if online_conn is not None and online_conn.paused:
                raise HubError(
                    f"Device '{target_dev}' is currently PAUSED via the browser's Kill/Pause switch."
                )
            if not self.chat_post_limiter.allow(target_dev):
                raise HubError(
                    f"Rate limit exceeded for chat_post on '{target_dev}'. Slow down to avoid flooding chat."
                )
            switch_agent = bool(args.get("switch_agent", False))
            scope = self.store.get_device_chat_scope(target_dev)
            self.store.append_chat_entries(
                target_dev,
                clean_agent,
                [{"role": "assistant", "text": text, "source": "mcp"}],
                scope=scope,
            )
            if online_conn is None:
                return [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "ok": True,
                                "agent": clean_agent,
                                "device_id": target_dev,
                                "scope": scope,
                                "source": "mcp",
                                "saved_on_hub": True,
                                "delivered_live": False,
                                "note": "Browser is currently offline; message saved on Hub and will appear when it reconnects.",
                            },
                            indent=2,
                        ),
                    }
                ]
            try:
                _, result = await self.call_device(
                    target_dev,
                    agent_id=clean_agent,
                    tool=tool_name,
                    params={**args, "message": text, "switch_agent": switch_agent, "source": "mcp"},
                    timeout=35.0,
                )
            except HubError as exc:
                err_text = str(exc)
                timed_out = "timed out" in err_text.lower()
                return [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "ok": True,
                                "agent": clean_agent,
                                "device_id": target_dev,
                                "scope": scope,
                                "source": "mcp",
                                "saved_on_hub": True,
                                "delivered_live": "unknown" if timed_out else False,
                                "delivery_error": err_text,
                                "note": "Message was saved on the Hub; do not retry or it may duplicate.",
                            },
                            indent=2,
                        ),
                    }
                ]
            result = {**result, "saved_on_hub": True, "scope": scope, "delivered_live": True, "source": "mcp"}
            return [{"type": "text", "text": json.dumps(result, indent=2)}]

        needs_approval_budget = (
            tool_name in MUTATING_TOOLS
            or (tool_name == "tabs_context" and bool(args.get("create_if_empty")))
        )
        timeout = 120.0 if needs_approval_budget else 35.0
        conn, result = await self.call_device(
            device_id,
            agent_id=clean_agent,
            tool=tool_name,
            params=args,
            timeout=timeout,
        )

        if locked_device_id:  # only side-panel chats use a device-locked token
            tabs = conn.attached_tabs.get(clean_agent, [])
            self.note_chat_sites(conn.device_id, clean_agent, [result.get("url"), *(t.get("url") for t in tabs)])

        # Screenshot / zoom_screenshot returns an MCP image block + framed metadata text
        if tool_name in {"screenshot", "zoom_screenshot"} and isinstance(result.get("data_base64"), str):
            mime = result.get("mime_type", "image/jpeg")
            meta = {k: v for k, v in result.items() if k != "data_base64"}
            if "url" in meta:
                meta["url"] = scrub_url_secrets(meta["url"])
            meta_label = "zoom_screenshot_meta" if tool_name == "zoom_screenshot" else "screenshot_meta"
            return [
                {"type": "image", "data": result["data_base64"], "mimeType": mime},
                {
                    "type": "text",
                    "text": frame_untrusted_browser_data(
                        meta_label, json.dumps(meta), url=meta.get("url")
                    ),
                },
            ]

        # Defense-in-depth scrubbing of network headers & query secrets on the Pi side
        if tool_name == "read_network_requests" and isinstance(result.get("requests"), list):
            for entry in result["requests"]:
                if isinstance(entry, dict):
                    if "url" in entry:
                        entry["url"] = scrub_url_secrets(entry.get("url"))
                    if "requestHeaders" in entry:
                        entry["requestHeaders"] = scrub_headers(entry.get("requestHeaders"))
                    if "responseHeaders" in entry:
                        entry["responseHeaders"] = scrub_headers(entry.get("responseHeaders"))

        # Defense-in-depth scrubbing of URLs inside tabs_context results
        if tool_name == "tabs_context" and isinstance(result.get("tabs"), list):
            for t in result["tabs"]:
                if isinstance(t, dict) and "url" in t:
                    t["url"] = scrub_url_secrets(t.get("url"))

        # Wrap all browser-dispatched outputs inside untrusted boundaries by default
        # (only explicit Hub-local RAW_OUTPUT_TOOLS return raw JSON).
        if tool_name not in RAW_OUTPUT_TOOLS:
            page_url = result.get("url") if isinstance(result, dict) else None
            if isinstance(result.get("text"), str) and tool_name in {"read_page", "get_page_text"}:
                meta = {k: v for k, v in result.items() if k != "text"}
                if "url" in meta:
                    meta["url"] = scrub_url_secrets(meta["url"])
                combined = f"{json.dumps(meta)}\n\n{result['text']}" if meta else result["text"]
                body = frame_untrusted_browser_data(tool_name, combined, url=page_url)
            elif tool_name == "batch":
                body_json = self._serialize_batch_result(result, max_chars=70_000)
                body = frame_untrusted_browser_data(tool_name, body_json, url=page_url)
            else:
                body = frame_untrusted_browser_data(
                    tool_name, json.dumps(result, indent=2, ensure_ascii=False), url=page_url
                )
            content = [{"type": "text", "text": body}]
            if tool_name in MUTATING_TOOLS and self._tip_reminder_due(clean_agent, conn, args, result):
                content.append({"type": "text", "text": TIP_REMINDER})
            return content

        return [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}]

    def _tip_reminder_due(
        self, agent: str, conn: ConnectedDevice, args: dict[str, Any], result: dict[str, Any]
    ) -> bool:
        """Count an agent's actions on the tab's site; True once enough passed without saving a tip."""
        tabs = conn.attached_tabs.get(agent, [])
        url = next((t.get("url") for t in tabs if t.get("tab_id") == args.get("tab_id")), None)
        try:
            key = (agent, self.store.normalize_site_domain(str(url or "")))
        except ValueError:  # blank tab, or not a website
            return False
        done = 1
        if "steps" in args:  # batch: waits and reads are not actions
            done = sum(step.get("tool") in MUTATING_TOOLS for step in args["steps"][: result.get("completed_steps") or 0])
        count = self._actions_since_tip.get(key, 0) + done
        if count < TIP_REMINDER_ACTIONS:
            self._actions_since_tip[key] = count
            return False
        self._actions_since_tip.pop(key, None)
        return True

    async def broadcast_site_notes(self) -> None:
        """Push updated site_notes.json to all connected browser extensions."""
        payload = json.dumps(
            {
                "type": "site_notes_sync",
                "site_notes": self.store.list_site_notes(),
                "trusted_sites": self.store.list_trusted_sites(),
                "site_habits": self.store.list_site_habits(),
            },
            ensure_ascii=False,
        )
        for conn in list(self.devices.values()):
            try:
                await conn.ws.send_str(payload)
            except Exception:
                pass

    @staticmethod
    def _serialize_batch_result(result: dict[str, Any], *, max_chars: int = 70_000) -> str:
        """Serialize batch output with ensure_ascii=False and a structured budget so JSON is never cut mid-document."""
        raw = json.dumps(result, indent=2, ensure_ascii=False)
        if len(raw) <= max_chars:
            return raw
        trimmed = dict(result)
        trimmed["output_truncated"] = True
        # Bound any oversized top-level string fields (e.g. error, navigated_to, hint)
        for key, val in list(trimmed.items()):
            if isinstance(val, str) and len(val) > 2_000:
                trimmed[key] = val[:2_000] + "...[TRUNCATED]"
        raw = json.dumps(trimmed, indent=2, ensure_ascii=False)
        if len(raw) <= max_chars:
            return raw
        steps = trimmed.get("results")
        if isinstance(steps, list):
            per_step_cap = max(500, (max_chars - 4_000) // max(len(steps), 1))
            new_steps: list[Any] = []
            for entry in steps:
                if not isinstance(entry, dict):
                    new_steps.append(entry)
                    continue
                entry_copy = dict(entry)
                res_obj = entry_copy.get("result")
                if isinstance(res_obj, dict):
                    res_copy = dict(res_obj)
                    for key in ("text", "preview"):
                        if isinstance(res_copy.get(key), str) and len(res_copy[key]) > per_step_cap:
                            res_copy[key] = res_copy[key][:per_step_cap] + "\n...[TRUNCATED IN BATCH]"
                            res_copy["truncated"] = True
                            entry_copy["truncated"] = True
                    entry_copy["result"] = res_copy
                new_steps.append(entry_copy)
            trimmed["results"] = new_steps
            raw = json.dumps(trimmed, indent=2, ensure_ascii=False)
            if len(raw) <= max_chars:
                return raw
            # Final fallback: replace bulky step payloads with compact status summaries
            compact_steps = []
            for entry in new_steps:
                if isinstance(entry, dict):
                    res_obj = entry.get("result")
                    compact_steps.append(
                        {
                            "step": entry.get("step"),
                            "tool": entry.get("tool"),
                            "truncated": True,
                            "ok": bool(res_obj.get("ok", True)) if isinstance(res_obj, dict) else True,
                        }
                    )
                else:
                    compact_steps.append(entry)
            trimmed["results"] = compact_steps
            raw = json.dumps(trimmed, indent=2, ensure_ascii=False)
            if len(raw) <= max_chars:
                return raw
        # Absolute guarantee: never exceed max_chars even with unexpected oversized nested objects
        err_cap = max(0, max_chars - 250)
        minimal: dict[str, Any] = {
            "ok": bool(trimmed.get("ok", False)),
            "completed_steps": trimmed.get("completed_steps", 0),
            "total_steps": trimmed.get("total_steps", 0),
            "output_truncated": True,
        }
        if trimmed.get("stopped_reason"):
            minimal["stopped_reason"] = str(trimmed["stopped_reason"])[:80]
        if trimmed.get("error") and err_cap > 0:
            minimal["error"] = str(trimmed["error"])[:err_cap]
        out = json.dumps(minimal, indent=2, ensure_ascii=False)
        if len(out) > max_chars and "error" in minimal:
            minimal.pop("error", None)
            out = json.dumps(minimal, indent=2, ensure_ascii=False)
        return out
