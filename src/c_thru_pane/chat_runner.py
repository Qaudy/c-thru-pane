"""Security-hardened side-panel chat adapters for agy, codex, claude, and hermes on the Pi.

Security guarantees:
- Strict allowlist of the 4 agent adapters (no arbitrary command execution).
- Always uses asyncio.create_subprocess_exec (shell=False, no shell interpolation).
- Validates CLI session IDs against flag injection.
- Issues ephemeral scoped MCP tokens locked to (agent_id, device_id) and revokes on exit.
- Writes Claude's transient mcp.json outside agent cwd with O_NOFOLLOW + 0600 and deletes on exit.
- Concurrent stderr drain + 8 MiB stdout line limit prevents deadlocks & oversized-line crashes.
- Process-group termination (SIGTERM -> SIGKILL) cleans up stubborn child processes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import aiohttp
from aiohttp import web

from .agents import ADAPTER_BINARIES, CHAT_ADAPTERS, VALID_TRANSPORTS, AgentSpec, discover_agents, resolve_agent_spec
from .automations import task_instructions
from .config import ConfigStore, _write_private_json
from .hub import BridgeHub
from .security import (
    LOOPBACK_HOSTS,
    frame_untrusted_browser_data,
    normalize_agent_id,
    scrub_url_secrets,
    validate_hermes_api_url,
    validate_model_name,
    validate_profile_name,
    validate_session_id,
)

logger = logging.getLogger("c_thru_pane.chat")

SUBPROC_LINE_LIMIT = 8 * 1024 * 1024  # 8 MiB
MAX_STDERR_BYTES = 32 * 1024
DEFAULT_CHAT_IDLE_TIMEOUT = 180.0
DEFAULT_CHAT_WALL_TIMEOUT = 900.0
DEFAULT_HERMES_TRANSPORT = "cli"
DEFAULT_HERMES_API_URL = "http://127.0.0.1:8642"
DEFAULT_HERMES_API_MODEL = "hermes-agent"
_FALLBACK_TO_CLI = object()

BINARY_NAMES: dict[str, str] = dict(ADAPTER_BINARIES)


def uses_stdin_prompt(adapter: str) -> bool:
    """True when the CLI adapter reads the prompt from stdin rather than argv."""
    return adapter.strip().lower() in ("antigravity", "claude", "codex", "hermes")


def _read_dotenv_key(env_path: Path, key: str) -> str | None:
    """Safely read a single KEY=VALUE entry from a local .env file (refusing symlinks)."""
    try:
        if env_path.is_symlink() or not env_path.is_file():
            return None
        prefix = f"{key}="
        for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if not line.startswith(prefix):
                continue
            val = line[len(prefix):].strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if val:
                return val
    except OSError:
        return None
    return None


def _resolve_hermes_local_api_key(
    endpoint_url: str,
    profile: str | None = None,
    *,
    hermes_home: Path | None = None,
) -> str | None:
    """Auto-discover API_SERVER_KEY from ~/.hermes/ ONLY when targeting a loopback URL."""
    host = (urlparse(endpoint_url).hostname or "").strip().lower()
    if host not in LOOPBACK_HOSTS:
        return None
    base = hermes_home if hermes_home is not None else Path.home() / ".hermes"
    if profile:
        try:
            safe_profile = validate_profile_name(profile)
        except ValueError:
            safe_profile = None
        if safe_profile:
            key = _read_dotenv_key(base / "profiles" / safe_profile / ".env", "API_SERVER_KEY")
            if key:
                return key
    key = _read_dotenv_key(base / ".env", "API_SERVER_KEY")
    if key:
        return key
    return os.environ.get("API_SERVER_KEY") or None


def resolve_hermes_chat_completions_url(base_url: str, profile: str | None = None) -> str:
    """Resolve the OpenAI-compatible Hermes Gateway `/chat/completions` URL for a base URL and optional profile."""
    clean = base_url.strip().rstrip("/")
    if clean.endswith("/chat/completions"):
        return clean
    parsed = urlparse(clean)
    if "/p/" in parsed.path:
        if clean.endswith("/v1"):
            return f"{clean}/chat/completions"
        return f"{clean}/v1/chat/completions"
    if profile:
        safe_profile = validate_profile_name(profile)
        base = clean[:-3] if clean.endswith("/v1") else clean
        return f"{base}/p/{safe_profile}/v1/chat/completions"
    if clean.endswith("/v1"):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def resolve_agent_binary(agent_or_adapter: str) -> str | None:
    """Resolve an allowlisted adapter CLI binary from ~/.local/bin or PATH (never arbitrary paths)."""
    clean = normalize_agent_id(agent_or_adapter)
    binary = BINARY_NAMES.get(clean)
    if not binary:
        return None
    local_candidate = Path.home() / ".local" / "bin" / binary
    if local_candidate.exists() and os.access(local_candidate, os.X_OK):
        return str(local_candidate)
    return shutil.which(binary)


WINDOWS_SHIM_SUFFIXES = (".cmd", ".bat")
# Characters cmd.exe interprets outside double quotes. Arguments containing whitespace are
# always double-quoted by subprocess.list2cmdline, so these are only dangerous in bare args.
_CMD_BARE_METACHARS = frozenset("&|<>^()")


def is_windows_cmd_shim(binary: str, *, os_name: str | None = None) -> bool:
    """True when running on Windows and ``binary`` is a .cmd/.bat shim (e.g. npm's claude.cmd)."""
    return (os_name or os.name) == "nt" and binary.lower().endswith(WINDOWS_SHIM_SUFFIXES)


def _sanitize_cmd_shim_arg(arg: str) -> str:
    """Make one argument survive cmd.exe re-parsing without changing its quoting state.

    cmd.exe cannot carry newlines at all (it stops at the first one), toggles its quote
    state on every ``"`` (list2cmdline's ``\\"`` escape does not apply to cmd), expands
    ``%VAR%`` even inside quotes, and expands ``!VAR!`` when delayed expansion is on.
    Those characters are rewritten to inert look-alikes so the prompt still reads
    naturally to the agent; nothing else is touched.

    Only ASCII space and tab trigger double-quoting in ``subprocess.list2cmdline`` —
    Unicode whitespace such as NBSP (``\\u00a0``) does NOT, so bare-metachar checks
    must test ASCII space/tab only.
    """
    out = arg.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ⏎ ")
    out = out.replace('"', "”").replace("%", "％").replace("!", "！")
    if out and not any(ch in (" ", "\t") for ch in out) and _CMD_BARE_METACHARS.intersection(out):
        raise ValueError(
            "Refusing to pass an unquoted argument containing cmd.exe metacharacters "
            "through a .cmd/.bat shim."
        )
    return out


def wrap_windows_cmd_shim(
    argv: list[str],
    *,
    os_name: str | None = None,
    comspec: str | None = None,
) -> list[str]:
    """Route Windows .cmd/.bat CLI shims through ``cmd.exe /d /v:off /s /c`` as an argv list.

    CreateProcess cannot execute batch files directly; npm-installed CLIs (claude.cmd,
    codex.cmd) need cmd.exe. The result is still an argv list for create_subprocess_exec
    (shell=False) — never an interpolated shell string. POSIX argv and native .exe
    binaries are returned unchanged.
    """
    if not argv or not is_windows_cmd_shim(argv[0], os_name=os_name):
        return list(argv)
    binary = argv[0]
    if any(ch.isspace() or ch in _CMD_BARE_METACHARS or ch in '"%!' for ch in binary):
        raise ValueError(
            f"Cannot safely launch '{binary}' through cmd.exe because its path contains spaces "
            "or shell metacharacters. Install the CLI to a path without spaces, or install its "
            "native .exe build."
        )
    shell = comspec or os.environ.get("COMSPEC") or "cmd.exe"
    return [shell, "/d", "/v:off", "/s", "/c", binary, *(_sanitize_cmd_shim_arg(a) for a in argv[1:])]


def build_prompt_with_context(
    user_message: str,
    *,
    device_id: str,
    attached_tabs: list[dict[str, Any]] | None = None,
    picked_element: dict[str, Any] | None = None,
    site_notes: tuple[str, str] | None = None,
    handoff: tuple[str, str] | None = None,
    earlier: str = "",
) -> str:
    """Attach safe browser context (device, opted-in tabs, optional picked element) to the user's message."""
    lines = [
        f"[C-Thru Context: device_id={device_id}]",
        "You are chatting in the C-Thru browser side panel. Only call c-thru-pane browser MCP tools when the "
        "user's request actually needs browser inspection or interaction — not for casual chat or greetings. "
        "Your attached tabs are listed below, so you don't need tabs_context to find them (call it only to "
        "refresh, or with create_if_empty=true to open a tab when none are attached). Use batch for two or more "
        "predictable steps, prefer read_page/find_elements over screenshots, and if an approval prompt times "
        "out, tell the user instead of retrying.",
    ]
    valid_tabs = [t for t in (attached_tabs or []) if isinstance(t, dict)] if isinstance(attached_tabs, list) else []
    if valid_tabs:
        tab_summary = "\n".join(
            f"- tab_id={t.get('tab_id')} | {str(t.get('title', ''))[:100]} | {scrub_url_secrets(str(t.get('url', '')))[:200]}"
            for t in valid_tabs[:20]
        )
        lines.append(frame_untrusted_browser_data("attached_tabs", tab_summary))
    else:
        lines.append("No tabs are currently attached to your tab group.")
    if site_notes:
        domain, notes = site_notes
        # Saying "none" saves the agent a site_notes_get round-trip.
        lines.append(
            f"Saved tips for {domain}:\n{frame_untrusted_browser_data('site_notes', notes)}"
            if notes
            else f"No saved tips for {domain} yet."
        )

    if earlier:
        lines.append("You may not remember the start of this chat. Its earlier messages, for context:")
        lines.append(frame_untrusted_browser_data("earlier_chat", earlier))

    if handoff:
        source, reply = handoff
        lines.append(f"The user handed this task to you from {source}. The request below is the brief they approved.")
        if reply:
            lines.append(f"{source}'s last reply, for context:")
            lines.append(frame_untrusted_browser_data("handoff", reply))

    if isinstance(picked_element, dict) and isinstance(picked_element.get("element"), dict):
        el = picked_element["element"]
        picked_json = json.dumps(
            {
                "tab_id": picked_element.get("tabId"),
                "tab_url": scrub_url_secrets(str(picked_element.get("tabUrl") or "")),
                "ref": el.get("ref"),
                "tag": el.get("tag"),
                "id": el.get("id"),
                "role": el.get("role"),
                "text": el.get("text"),
                "rect": el.get("rect"),
            },
            indent=2,
        )
        lines.append("The user pointed at this page element:")
        lines.append(frame_untrusted_browser_data("picked_element", picked_json))

    lines.append("")
    lines.append("User request:")
    lines.append(user_message)
    return "\n".join(lines)


HANDOFF_REPLY_CHARS = 4_000
EARLIER_CHAT_CHARS = 12_000
# How Claude, Codex, Antigravity and Hermes say that they no longer have a conversation.
SESSION_GONE_RE = re.compile(
    r"no conversation found|no rollout found|(?:conversation|session)\b.{0,80}\bnot found", re.IGNORECASE
)


def earlier_chat_text(entries: list[dict[str, Any]]) -> str:
    """The end of a saved chat, for an agent whose own app no longer remembers it."""
    lines = [
        f"{'User' if e.get('role') == 'user' else 'You'}: {str(e['text'])[:HANDOFF_REPLY_CHARS]}"
        for e in entries
        if e.get("text")
    ]
    return "\n\n".join(lines)[-EARLIER_CHAT_CHARS:]
PAGE_SNAPSHOT_TIMEOUT = 2.5
PAGE_SNAPSHOT_MAX_CHARS = 12_000


def add_page_snapshot(prompt: str, snapshot: str) -> str:
    return prompt.replace("\nUser request:\n", f"\n{snapshot}\n\nUser request:\n", 1) if snapshot else prompt


def pick_snapshot_tab(attached_tabs: Any) -> int | None:
    """The agent's active attached tab (else its first) that is neither blocked nor blank."""
    if not isinstance(attached_tabs, list):
        return None
    usable = [
        t for t in attached_tabs
        if isinstance(t, dict)
        and isinstance(t.get("tab_id"), int)
        and not t.get("blocked")
        and not str(t.get("url") or "").startswith(("about:", "chrome://newtab", "edge://newtab"))
        and str(t.get("url") or "")
    ]
    usable.sort(key=lambda t: not t.get("active"))
    return usable[0]["tab_id"] if usable else None


def active_site_notes(store: ConfigStore, attached_tabs: Any) -> tuple[str, str] | None:
    """(domain, saved notes or "") for the active tab's site only; None when no website is attached."""
    tab_id = pick_snapshot_tab(attached_tabs)
    if tab_id is None:
        return None
    url = next(str(t["url"]) for t in attached_tabs if isinstance(t, dict) and t.get("tab_id") == tab_id)
    try:
        domain = store.normalize_site_domain(url)
        entry = store.use_site_note(domain)
    except (OSError, ValueError):  # not a website, or notes unavailable: the turn just goes without
        return None
    if not entry:
        return domain, ""
    lines = [f"From the user: {entry['your_note']}"] if entry["your_note"] else []
    lines += [f"{i}. {t['tip']} ({t['by']}, {t['date']})" for i, t in enumerate(entry["agent_tips"], 1)]
    return domain, "\n".join(lines)


def _permission_hook_handler(*args: str) -> dict[str, Any]:
    script = Path(__file__).with_name("permission_hook.py")
    command = " ".join([f'"{Path(sys.executable).as_posix()}" -I "{script.as_posix()}"', *args])
    return {"type": "command", "command": command, "timeout": 150}


def write_antigravity_hooks(workspace: Path) -> Path:
    """Run permission_hook.py before every Antigravity tool. Rewritten each turn, as the agent can edit its folder."""
    folder = workspace / ".agents"
    if folder.is_symlink():
        folder.unlink()
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / "hooks.json"
    group = {"matcher": "*", "hooks": [_permission_hook_handler("antigravity")]}
    _write_private_json(path, {"c-thru-pane": {"PreToolUse": [group]}})
    return path


def write_permission_hook_settings(runtime_dir: Path) -> Path:
    """Claude settings that run permission_hook.py before every tool except C-Thru's own (no secrets inside)."""
    hook = _permission_hook_handler()
    path = runtime_dir / "claude-hooks.json"
    _write_private_json(
        path, {"hooks": {"PreToolUse": [{"matcher": "^(?!mcp__c-thru-pane__).*", "hooks": [hook]}]}}
    )
    return path


def write_scoped_mcp_config(
    runtime_dir: Path,
    *,
    agent_id: str,
    device_id: str,
    mcp_port: int,
    mcp_token: str | None,
) -> Path:
    """Write a transient 0600 MCP JSON config with O_NOFOLLOW outside the agent's writable cwd."""
    runtime_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(runtime_dir, 0o700)
    except OSError:
        pass
    mcp_path = runtime_dir / f"mcp_{uuid.uuid4().hex}.json"
    headers = {}
    if mcp_token:
        headers["Authorization"] = f"Bearer {mcp_token}"
    payload = {
        "mcpServers": {
            "c-thru-pane": {
                "type": "http",
                "url": f"http://127.0.0.1:{mcp_port}/mcp?agent={agent_id}&device={device_id}",
                "headers": headers,
            }
        }
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(mcp_path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
    except Exception:
        try:
            mcp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return mcp_path


def build_agent_argv(
    agent_id: str,
    binary: str,
    prompt: str,
    *,
    mcp_config_path: Path | None = None,
    session_id: str | None = None,
    adapter: str | None = None,
    profile: str | None = None,
    model: str | None = None,
    hook_settings: Path | None = None,
    read_only: bool = False,
) -> list[str]:
    """Construct a safe argv list (never a shell string) with validated session IDs, models & Hermes profiles."""
    eff_adapter = (adapter or normalize_agent_id(agent_id)).strip().lower()
    if eff_adapter not in CHAT_ADAPTERS:
        raise ValueError(f"Unsupported chat adapter '{eff_adapter}' for agent '{agent_id}'")
    safe_sid = validate_session_id(session_id)
    safe_model = validate_model_name(model)

    if eff_adapter == "claude":
        argv = [
            binary,
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            # Token-level stream_event deltas; without it the panel waits for each whole message.
            "--include-partial-messages",
            "--allowedTools",
            "mcp__c-thru-pane__*",
        ]
        if safe_model:
            argv.extend(["--model", safe_model])
        if mcp_config_path is not None:
            argv.extend(["--strict-mcp-config", "--mcp-config", str(mcp_config_path)])
        if hook_settings is not None:
            argv.extend(["--settings", str(hook_settings)])
        if safe_sid:
            argv.extend(["--resume", safe_sid])
        return argv

    if eff_adapter == "antigravity":
        # Scoped session-only allow-rule for C-Thru MCP tools (mirrors Claude's --allowedTools);
        # headless mode auto-denies external MCP mutating tools without this, while C-Thru's
        # own extension policy still enforces browser approvals and Work Strict rules.
        # Pass the prompt over stdin (`--input-format stream-json`) so it never appears in argv /
        # `/proc/<pid>/cmdline` and never hits Windows command-line length limits.
        settings_arg = (
            str(mcp_config_path)
            if mcp_config_path is not None
            else '{"permissions":{"allow":["mcp(c-thru-pane/*)"]}}'
        )
        argv = [
            binary,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--settings",
            settings_arg,
            # A shared agy server would run the permission hook without this turn's token.
            "--no-server",
        ]
        if safe_model:
            argv.extend(["--model", safe_model])
        if safe_sid:
            argv.extend(["--conversation", safe_sid])
        return argv

    if eff_adapter == "codex":
        model_flags = ["--model", safe_model] if safe_model else []
        if read_only:
            model_flags += ["--sandbox", "read-only"]
        # Hub workspaces are not git repos; without this codex refuses to start.
        # Pass `-` so codex reads the prompt from stdin (avoids Windows ~8 KB .cmd
        # arg limits, Linux E2BIG on long pastes, and exposing prompts in argv).
        if safe_sid:
            return [binary, "exec", *model_flags, "resume", safe_sid, "--json", "--skip-git-repo-check", "-"]
        return [binary, "exec", *model_flags, "--json", "--skip-git-repo-check", "-"]

    if eff_adapter == "hermes":
        argv = [binary]
        if profile:
            safe_profile = validate_profile_name(profile)
            argv.extend(["-p", safe_profile])
        argv.extend(["chat", "--format", "stream-json", "--source", "cli", "--oneshot"])
        if safe_model:
            argv.extend(["--model", safe_model])
        if safe_sid:
            argv.extend(["--resume", safe_sid])
        argv.extend(["--query-file", "-"])
        return argv

    raise ValueError(f"Unsupported agent '{agent_id}'")


def parse_stream_line(agent_id: str, line: str) -> dict[str, Any]:
    """Extract normalized {delta, tool, session_id} fields from one CLI stdout line."""
    stripped = line.strip()
    if not stripped:
        return {}
    if not stripped.startswith("{"):
        return {"delta": line}

    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return {"delta": line}
    if not isinstance(obj, dict):
        return {}

    out: dict[str, Any] = {}
    sid = validate_session_id(
        obj.get("session_id") or obj.get("conversation_id") or obj.get("thread_id")
    )
    if sid:
        out["session_id"] = sid

    # Antigravity (agy) stream-json: {"event": "init"|"step_update"|"result", ...}
    agy_event = obj.get("event") if isinstance(obj.get("event"), str) else None
    if agy_event == "step_update":
        step = obj.get("step_update")
        if isinstance(step, dict):
            sid = validate_session_id(step.get("conversation_id"))
            if sid:
                out["session_id"] = sid
            stype = step.get("step_type")
            if stype == "agent_response" and isinstance(step.get("text_delta"), str) and step["text_delta"]:
                out["delta"] = step["text_delta"]
            elif stype == "tool" and step.get("state") == "ACTIVE" and isinstance(step.get("tool_name"), str):
                out["tool"] = step["tool_name"]
        return out
    if agy_event == "result" and isinstance(obj.get("result"), dict):
        res = obj["result"]
        sid = validate_session_id(res.get("conversation_id"))
        if sid:
            out["session_id"] = sid
        if isinstance(res.get("response"), str) and res["response"]:
            out["final_text"] = res["response"]
        return out
    if agy_event == "init":
        return out

    ev_type = obj.get("type")

    # Hermes stream-json shapes: system/init, text, tool_use, tool_result, result
    if ev_type == "text" and isinstance(obj.get("text"), str):
        out["delta"] = obj["text"]
        return out

    if ev_type == "tool_use" and isinstance(obj.get("name"), str):
        out["tool"] = obj["name"]
        return out

    if ev_type in {"system", "tool_result"}:
        return out

    if ev_type == "stream_event":
        inner = obj.get("event") or {}
        delta = inner.get("delta") if isinstance(inner, dict) else None
        if isinstance(delta, dict) and isinstance(delta.get("text"), str):
            out["delta"] = delta["text"]
        return out

    if ev_type == "assistant":
        msg = obj.get("message") or {}
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, list):
            texts = []
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "text" and isinstance(block.get("text"), str):
                    texts.append(block["text"])
                elif block.get("type") == "tool_use" and isinstance(block.get("name"), str):
                    out["tool"] = block["name"]
            if texts:
                out["full_text"] = "".join(texts)
        return out

    if ev_type == "result":
        final = obj.get("result") if isinstance(obj.get("result"), str) else obj.get("text")
        if isinstance(final, str) and final:
            out["final_text"] = final
        return out

    if ev_type == "item.completed":
        item = obj.get("item") or {}
        if isinstance(item, dict):
            itype = item.get("type")
            if itype in {"agent_message", "message"} and isinstance(item.get("text"), str):
                out["delta"] = item["text"]
            elif itype in {"mcp_tool_call", "command_execution"}:
                name = item.get("tool") or item.get("name") or itype
                out["tool"] = str(name)
        return out

    if ev_type == "thread.started":
        tid = validate_session_id(obj.get("thread_id"))
        if tid:
            out["session_id"] = tid
        return out

    if isinstance(obj.get("delta"), str):
        out["delta"] = obj["delta"]
    elif isinstance(obj.get("text"), str):
        out["delta"] = obj["text"]
    return out


def _windows_spawn_kwargs(*, os_name: str | None = None, new_group: bool = True) -> dict[str, Any]:
    """Build platform-appropriate subprocess spawn kwargs (suppresses flashing console windows on Windows)."""
    eff_os = os_name if os_name is not None else os.name
    if eff_os == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        if new_group:
            flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        return {"creationflags": flags} if flags else {}
    return {"start_new_session": True} if new_group else {}


async def _terminate_process_group(proc: asyncio.subprocess.Process, grace: float = 2.0) -> None:
    """Terminate subprocess (and its process group on POSIX) with graceful -> hard escalation."""
    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        else:
            # The group can outlive its leader, even after both output pipes close.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + grace
            while loop.time() < deadline:
                await asyncio.sleep(0.05)
                try:
                    os.killpg(proc.pid, 0)
                except (ProcessLookupError, PermissionError):
                    break
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
    elif proc.returncode is None:
        killed_tree = False
        if sys.platform == "win32":
            try:
                killer = await asyncio.create_subprocess_exec(
                    "taskkill",
                    "/T",
                    "/F",
                    "/PID",
                    str(proc.pid),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    **_windows_spawn_kwargs(os_name="nt", new_group=False),
                )
                rc = await asyncio.wait_for(killer.wait(), timeout=grace)
                killed_tree = rc == 0
            except (OSError, asyncio.TimeoutError):
                killed_tree = False
        if not killed_tree and proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=grace)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass

    # asyncio's subprocess wait can depend on pipe EOF. Close our read ends so
    # an inherited descriptor or a paused reader cannot delay reaping the leader.
    for stream in (proc.stdout, proc.stderr):
        if stream is not None and stream._transport is not None:
            stream._transport.close()
    await proc.wait()


async def _drain_stderr(stream: asyncio.StreamReader | None) -> str:
    """Concurrently drain stderr up to MAX_STDERR_BYTES to prevent pipe deadlocks."""
    if stream is None:
        return ""
    buf = bytearray()
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        if len(buf) < MAX_STDERR_BYTES:
            remaining = MAX_STDERR_BYTES - len(buf)
            buf.extend(chunk[:remaining])
    return buf.decode("utf-8", errors="replace").strip()


@dataclass
class _ChatTurn:
    request_id: str
    task: asyncio.Task[None]
    ws: web.WebSocketResponse | None = None
    via_api: bool = False
    cancel_requested: bool = False
    finishing: bool = False
    spawn_task: asyncio.Task[asyncio.subprocess.Process] | None = None
    stderr_task: asyncio.Task[str] | None = None
    scoped_token: str | None = None
    mcp_cfg: Path | None = None
    api_tools: list[str] | None = None
    api_chunks: list[str] | None = None
    api_notes: list[str] | None = None


class AgentChatRunner:
    """Dispatches Side Panel chat turns to installed agent CLIs or the Persistent Hermes Gateway API."""

    def __init__(
        self,
        store: ConfigStore,
        hub: BridgeHub | None = None,
        *,
        mcp_port: int = 8766,
        idle_timeout: float = DEFAULT_CHAT_IDLE_TIMEOUT,
        wall_timeout: float = DEFAULT_CHAT_WALL_TIMEOUT,
        hermes_transport: str = DEFAULT_HERMES_TRANSPORT,
        hermes_api_url: str = DEFAULT_HERMES_API_URL,
        hermes_api_key_env: str | None = None,
        allow_remote_hermes_api: bool = False,
    ):
        if not all(math.isfinite(seconds) and seconds > 0 for seconds in (idle_timeout, wall_timeout)):
            raise ValueError("Chat timeouts must be finite and positive")
        clean_transport = hermes_transport.strip().lower()
        if clean_transport not in VALID_TRANSPORTS:
            raise ValueError(
                f"Invalid hermes_transport '{hermes_transport}' (expected one of {sorted(VALID_TRANSPORTS)})"
            )
        self.store = store
        self.hub = hub
        self.mcp_port = mcp_port
        self.idle_timeout = idle_timeout
        self.wall_timeout = wall_timeout
        self.hermes_transport = clean_transport
        self.hermes_api_url = hermes_api_url
        self.hermes_api_key_env = hermes_api_key_env
        self.allow_remote_hermes_api = allow_remote_hermes_api
        self._sessions: dict[tuple[str, str], str] = {}
        # Last site notes given to each CLI session, so a resumed chat is not sent the same ones every turn.
        self._sent_site_notes: dict[tuple[str, str], tuple[str, str] | None] = {}
        self._running: dict[tuple[str, str], _ChatTurn] = {}
        if hub is not None:
            hub.register_device_reset_hook(self.clear_device_sessions)
            hub.register_tool_event_hook(self.notify_mcp_tool)

    def notify_mcp_tool(self, device_id: str, agent_id: str, tool_name: str) -> None:
        """Forward live C-Thru MCP tool calls into active API-transport chat turns."""
        turn = self._running.get((device_id, agent_id))
        if turn is None or not turn.via_api or turn.finishing or turn.ws is None or turn.ws.closed:
            return
        if turn.api_chunks is not None and turn.api_notes is not None:
            pre_text = "".join(turn.api_chunks).strip()
            if pre_text:
                turn.api_notes.append(pre_text)
                turn.api_chunks.clear()
        if turn.api_tools is not None:
            turn.api_tools.append(tool_name)
        asyncio.create_task(
            self._send_event(turn.ws, turn.request_id, "tool", agent_id=agent_id, tool=tool_name)
        )

    def _resolve_hermes_transport(self, spec: AgentSpec) -> str:
        if spec.adapter != "hermes":
            return "cli"
        if "transport" in spec._explicit_fields or spec.transport != "cli":
            return spec.transport
        return self.hermes_transport

    async def _run_hermes_api_turn(
        self,
        *,
        spec: AgentSpec,
        device_id: str,
        agent_id: str,
        ws: web.WebSocketResponse,
        request_id: str,
        prompt: str,
        scope: str,
        skey: tuple[str, str],
        existing_sid: str | None,
        allow_fallback: bool,
        model: str | None = None,
    ) -> Any:
        raw_api_url = spec.api_url or self.hermes_api_url
        allow_remote = (
            spec.allow_remote_api
            if "allow_remote_api" in spec._explicit_fields
            else (spec.allow_remote_api or self.allow_remote_hermes_api)
        )
        try:
            validated_base = validate_hermes_api_url(raw_api_url, allow_remote=allow_remote)
            endpoint_url = resolve_hermes_chat_completions_url(validated_base, profile=spec.profile)
        except ValueError as exc:
            return str(exc)

        effective_key_env = spec.api_key_env or self.hermes_api_key_env
        api_key: str | None = os.environ.get(effective_key_env) if effective_key_env else None
        if not api_key:
            api_key = os.environ.get("CTHRU_HERMES_API_KEY")
        if not api_key:
            api_key = _resolve_hermes_local_api_key(endpoint_url, spec.profile)

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        safe_sid = validate_session_id(existing_sid)
        if safe_sid and api_key:  # Hermes refuses to continue a session without a key
            headers["X-Hermes-Session-Id"] = safe_sid

        body = {
            "model": validate_model_name(model) or spec.api_model or DEFAULT_HERMES_API_MODEL,
            "stream": True,
            "messages": [{"role": "user", "content": prompt}],
        }

        loop = asyncio.get_running_loop()
        assistant_chunks: list[str] = []
        assistant_notes: list[str] = []
        assistant_tools: list[str] = []
        streamed_any = False
        active_turn = self._running.get((device_id, agent_id))
        if active_turn is not None:
            active_turn.via_api = True
            active_turn.api_chunks = assistant_chunks
            active_turn.api_notes = assistant_notes
            active_turn.api_tools = assistant_tools

        def _persist_error(err_msg: str) -> str:
            combined = "".join(assistant_chunks)
            combined = f"{combined}\n\nError: {err_msg}" if combined else f"Error: {err_msg}"
            self.store.append_chat_entries(
                device_id,
                agent_id,
                [{"role": "assistant", "text": combined, "tools": assistant_tools}],
                scope=scope,
            )
            return err_msg

        response_started = False
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=min(self.idle_timeout, 15.0))
        try:
            async with asyncio.timeout(self.idle_timeout) as idle:
                async with aiohttp.ClientSession(timeout=timeout) as session:
                    async with session.post(
                        endpoint_url, json=body, headers=headers, allow_redirects=False
                    ) as resp:
                        idle.reschedule(loop.time() + self.idle_timeout)
                        if resp.status >= 300:
                            err_body = (await resp.text())[:500].strip()
                            if resp.status in (401, 404) and allow_fallback and not streamed_any:
                                logger.warning(
                                    "Hermes API endpoint %s returned HTTP %s; falling back to CLI for %s",
                                    endpoint_url,
                                    resp.status,
                                    agent_id,
                                )
                                return _FALLBACK_TO_CLI
                            err_msg = (
                                f"Hermes API returned HTTP {resp.status}: {err_body}"
                                if err_body
                                else f"Hermes API returned HTTP {resp.status}"
                            )
                            return _persist_error(err_msg)
                        response_started = True

                        resp_sid = validate_session_id(resp.headers.get("X-Hermes-Session-Id"))
                        captured_explicit_sid = bool(resp_sid)
                        if resp_sid:
                            self._record_session(device_id, agent_id, resp_sid)

                        while True:
                            raw_line = await resp.content.readline()
                            if not raw_line:
                                break
                            idle.reschedule(loop.time() + self.idle_timeout)
                            line = raw_line.decode("utf-8", errors="replace").strip()
                            if not line or line.startswith(":"):
                                continue
                            if not line.startswith("data:"):
                                continue
                            data_str = line[5:].strip()
                            if data_str == "[DONE]":
                                break
                            try:
                                chunk = json.loads(data_str)
                            except json.JSONDecodeError:
                                continue
                            if not isinstance(chunk, dict):
                                continue

                            if chunk.get("event") == "approval.request":
                                # The user gets 120s; that wait must not count as a silent agent.
                                idle.reschedule(loop.time() + self.idle_timeout + 130)
                                if not await self._answer_hermes_approval(
                                    session, endpoint_url, headers, device_id, agent_id, chunk
                                ):
                                    return _persist_error("Hermes did not accept your answer, so the command was not run.")
                                idle.reschedule(loop.time() + self.idle_timeout)
                                continue

                            chunk_sid = validate_session_id(chunk.get("session_id"))
                            if chunk_sid:
                                self._record_session(device_id, agent_id, chunk_sid)
                                captured_explicit_sid = True
                            elif not captured_explicit_sid:
                                fallback_sid = validate_session_id(chunk.get("id"))
                                if fallback_sid:
                                    self._record_session(device_id, agent_id, fallback_sid)

                            choices = chunk.get("choices")
                            if isinstance(choices, list) and choices:
                                first = choices[0]
                                if isinstance(first, dict):
                                    delta = first.get("delta")
                                    if isinstance(delta, dict):
                                        tool_calls = delta.get("tool_calls")
                                        if isinstance(tool_calls, list):
                                            for tc in tool_calls:
                                                if not isinstance(tc, dict):
                                                    continue
                                                fn = tc.get("function")
                                                if (
                                                    isinstance(fn, dict)
                                                    and isinstance(fn.get("name"), str)
                                                    and fn["name"].strip()
                                                ):
                                                    tool_name = fn["name"].strip()
                                                    streamed_any = True
                                                    assistant_tools.append(tool_name)
                                                    await self._send_event(ws, request_id, "tool", tool=tool_name)
                                        content = delta.get("content")
                                        if isinstance(content, str) and content:
                                            streamed_any = True
                                            assistant_chunks.append(content)
                                            await self._send_event(ws, request_id, "delta", text=content)
        except aiohttp.ClientConnectorError as exc:
            if allow_fallback and not response_started and not streamed_any:
                logger.warning(
                    "Hermes API at %s unreachable (%s); falling back to CLI transport",
                    endpoint_url,
                    exc,
                )
                return _FALLBACK_TO_CLI
            return _persist_error(f"Hermes API connection error: {exc}")
        except aiohttp.ServerDisconnectedError as exc:
            return _persist_error(
                f"Hermes API disconnected mid-turn (the turn may have already started and was not retried): {exc}"
            )
        except TimeoutError:
            if not idle.expired():
                raise
            return _persist_error("Chat turn timed out waiting for agent output or exit.")

        finally:
            if active_turn is not None:
                active_turn.via_api = False

        final_body = "".join(assistant_chunks).strip()
        if not final_body and assistant_notes:
            final_body = assistant_notes[-1]
        if final_body or assistant_tools:
            self.store.append_chat_entries(
                device_id,
                agent_id,
                [{"role": "assistant", "text": final_body, "tools": assistant_tools}],
                scope=scope,
            )
        return None

    async def _answer_hermes_approval(
        self,
        session: aiohttp.ClientSession,
        endpoint_url: str,
        headers: dict[str, str],
        device_id: str,
        agent_id: str,
        event: dict[str, Any],
    ) -> bool:
        """Hermes paused on a command it flagged as dangerous: ask the user in the panel and send back the answer."""
        flagged = str(event.get("description") or "it may be dangerous")[:300]
        command = str(event.get("command") or event.get("description") or "")
        choice = "deny"
        if self.hub is not None and command:
            decision, _ = await self.hub.review_tool_use(
                agent_id, device_id, "Bash", {"command": command}, None, flagged=flagged
            )
            choice = "once" if decision == "allow" else "deny"
        # Hermes identifies the question by these two and refuses any other shape.
        answer = {"choice": choice, **{k: event[k] for k in ("request_id", "execution_generation") if k in event}}
        run_id = quote(str(event.get("run_id") or ""), safe="")
        url = f"{endpoint_url.removesuffix('/chat/completions')}/runs/{run_id}/approval"
        async with session.post(url, json=answer, headers=headers, allow_redirects=False) as resp:
            if resp.status >= 300:
                logger.warning("Hermes did not accept the answer to its approval question: HTTP %s", resp.status)
            return resp.status < 300

    def _record_session(self, device_id: str, agent_id: str, session_id: str) -> None:
        self._sessions[(device_id, agent_id)] = session_id
        try:
            self.store.set_chat_session_id(device_id, agent_id, session_id)
        except Exception:
            logger.debug("Could not persist session_id for %s/%s", device_id, agent_id)

    def _get_session(self, device_id: str, agent_id: str) -> str | None:
        skey = (device_id, agent_id)
        cached = self._sessions.get(skey)
        if cached:
            return cached
        persisted = self.store.get_chat_session_id(device_id, agent_id)
        if persisted:
            self._sessions[skey] = persisted
        return persisted

    def clear_device_sessions(self, device_id: str) -> None:
        """Drop all cached and persisted CLI --resume session IDs for a device (e.g. on revoke/re-pair)."""
        for key in [k for k in self._sessions if k[0] == device_id]:
            self._sessions.pop(key, None)
        self.store.clear_device_chat_sessions(device_id)
        self.store.clear_chat_sites(device_id)

    def _forget_session(self, device_id: str, agent_id: str) -> None:
        self._sessions.pop((device_id, agent_id), None)
        self.store.clear_chat_session_id(device_id, agent_id)

    async def handle_chat_reset(self, device_id: str, agent_id: str, *, discard: bool = False) -> str | None:
        """Start a new chat. The old one moves to past chats unless discarded; returns its id there."""
        self.store.reload_if_changed()
        rec = self.store.config.devices.get(device_id)
        past_id = None
        if rec is None or rec.allow_chat:
            scope = self.store.get_device_chat_scope(device_id)
            if not discard:
                past_id = self.store.archive_chat(device_id, agent_id, scope=scope)
            self.store.clear_chat_history(device_id, agent_id, scope=scope)
        self._forget_session(device_id, agent_id)
        self.store.clear_chat_sites(device_id, agent_id)
        return past_id

    async def handle_past_chats(self, device_id: str, op: Any, data: dict[str, Any]) -> dict[str, Any]:
        scope = self.store.get_device_chat_scope(device_id)
        if op == "list":
            query = str(data.get("query") or "")
            return {"chats": await asyncio.to_thread(self.store.list_past_chats, device_id, query, scope=scope)}
        if op == "delete_all":
            self.store.delete_past_chats(device_id, scope=scope)
            return {}
        if op != "open":
            raise ValueError("Unknown past chats request.")
        past_id = data.get("past_id")
        chat = self.store.read_past_chat(device_id, past_id, scope=scope)
        agent_id = chat["agent_id"]
        if (device_id, agent_id) in self._running:
            name = self.hub.get_agent_spec(agent_id).name if self.hub is not None else agent_id
            raise ValueError(f"{name} is still working. Stop it first.")
        previous = await self.handle_chat_reset(device_id, agent_id)
        # Sites first: from here on the agent may see this chat's text.
        self.store.add_chat_sites(device_id, agent_id, [s for s in chat.get("sites") or [] if isinstance(s, str)])
        self.store.restore_past_chat(device_id, past_id, chat, scope=scope)
        if chat.get("session_device") == device_id and (sid := validate_session_id(chat.get("session_id"))):
            self._record_session(device_id, agent_id, sid)
        self._sent_site_notes.pop((device_id, agent_id), None)
        return {"agent_id": agent_id, "entries": chat["entries"], "previous": previous}

    async def handle_chat_cancel(
        self, device_id: str, session_id: str, *, agent_id: str | None = None
    ) -> None:
        target_agent: str | None = None
        if agent_id:
            try:
                target_agent = normalize_agent_id(agent_id)
            except ValueError:
                return
        req_id = (session_id or "").strip()
        if not target_agent and not req_id:
            # Never blindly cancel every agent on the device when neither agent_id nor request_id was given.
            return
        for (owner, aid), turn in self._running.items():
            if owner != device_id or turn.cancel_requested or turn.finishing:
                continue
            if target_agent and aid != target_agent:
                continue
            if req_id and turn.request_id != req_id:
                continue
            turn.cancel_requested = True
            turn.task.cancel()

    async def _send_event(
        self, ws: web.WebSocketResponse, request_id: str, event: str, **fields: Any
    ) -> None:
        if ws.closed:
            return
        await ws.send_str(
            json.dumps({"type": "chat_event", "request_id": request_id, "event": event, **fields})
        )

    async def _page_snapshot(self, device_id: str, agent_id: str, tab_id: int) -> str:
        """Framed read_page of one attached tab via the normal MCP path, or "" if it fails, is slow or is huge."""
        assert self.hub is not None
        try:
            blocks = await asyncio.wait_for(
                self.hub.execute_mcp_tool(agent_id, "read_page", {"tab_id": tab_id}, locked_device_id=device_id),
                PAGE_SNAPSHOT_TIMEOUT,
            )
        except Exception as exc:  # the turn just starts without it
            logger.debug("Page snapshot skipped for tab %s: %s", tab_id, exc)
            return ""
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        if not text or len(text) > PAGE_SNAPSHOT_MAX_CHARS:  # never cut inside the untrusted-data frame
            return ""
        return (
            f"Snapshot of tab_id={tab_id} (read_page, viewport) taken as this turn started. Its refs are valid: "
            "act on them directly, and read the page again only after it changes.\n" + text
        )

    async def handle_chat_send(
        self,
        device_id: str,
        ws: web.WebSocketResponse,
        payload: dict[str, Any],
    ) -> None:
        request_id = str(payload.get("request_id") or "").strip() or f"srv_{uuid.uuid4().hex[:8]}"
        try:
            agent_id = normalize_agent_id(payload.get("agent_id"))
        except ValueError as exc:
            await self._send_event(ws, request_id, "error", error=str(exc))
            return

        key = (device_id, agent_id)
        if key in self._running:
            await self._send_event(
                ws, request_id, "error", agent_id=agent_id,
                error=f"{agent_id} is already handling a request. Click Stop first.",
            )
            return

        task = asyncio.current_task()
        assert task is not None
        turn = self._running[key] = _ChatTurn(request_id, task, ws=ws)
        error = None
        cancelled = False
        automation = self.hub.automations.get(device_id, payload.get("automation_id")) if self.hub is not None else None
        if automation and automation["read_only"]:
            self.hub.read_only_turns.add(key)
        try:
            try:
                async with asyncio.timeout(self.wall_timeout) as wall:
                    error = await self._run_turn(device_id, agent_id, ws, payload, turn)
            except asyncio.CancelledError:
                cancelled = True
            except Exception as exc:
                if isinstance(exc, TimeoutError) and wall.expired():
                    error = "Chat turn exceeded its time limit."
                else:
                    logger.exception("Side-panel chat error for device=%s req=%s", device_id, request_id)
                    error = f"Chat runner error: {exc}"
            finally:
                cleanup = asyncio.create_task(self._cleanup_turn(turn))
                while not cleanup.done():
                    try:
                        await asyncio.shield(cleanup)
                    except asyncio.CancelledError:
                        cancelled = True
                cleanup.result()

            turn.finishing = True
            if cancelled and not turn.cancel_requested:
                raise asyncio.CancelledError
            if turn.cancel_requested:
                error = None
            event = "error" if error else "done"
            fields = {"error": error} if error else {}
            try:
                async with asyncio.timeout(min(self.idle_timeout, 5.0)):
                    await self._send_event(ws, request_id, event, agent_id=agent_id, **fields)
            except (TimeoutError, ConnectionError):
                pass
        finally:
            self._running.pop(key)
            if self.hub is not None:
                self.hub.read_only_turns.discard(key)
                if automation:
                    stopped = "Stopped before it finished" if cancelled or turn.cancel_requested else None
                    await self.hub.automations.finished(device_id, automation["id"], error or stopped)

    def _read_handoff(self, device_id: str, agent_id: str, raw: Any, scope: str) -> tuple[str, str] | None:
        """The agent this task came from and, if asked for, its last reply."""
        if not isinstance(raw, dict):
            return None
        try:
            source = normalize_agent_id(str(raw.get("from") or "-"))
        except ValueError:
            return None
        # What the first agent read may be in its reply or brief, so its untrusted sites come along.
        self.store.add_chat_sites(device_id, agent_id, self.store.chat_sites(device_id, source))
        reply = ""
        if raw.get("include_reply") is True:
            history = self.store.load_chat_history(device_id, scope=scope).get(source, [])
            reply = next((str(e.get("text")) for e in reversed(history) if e.get("role") == "assistant" and e.get("text")), "")
        name = self.hub.get_agent_spec(source).name if self.hub is not None else source
        return name, reply[:HANDOFF_REPLY_CHARS]

    async def _run_turn(
        self,
        device_id: str,
        agent_id: str,
        ws: web.WebSocketResponse,
        payload: dict[str, Any],
        turn: _ChatTurn,
        *,
        session_gone: bool = False,
    ) -> str | None:
        request_id = turn.request_id
        raw_message = str(payload.get("message") or "").strip()
        if not raw_message:
            return "Empty message"

        if self.hub is not None:
            spec = self.hub.get_agent_spec(agent_id)
        else:
            spec = resolve_agent_spec(agent_id, discover_agents(self.store))

        if spec.adapter not in CHAT_ADAPTERS:
            return (
                f"Agent '{spec.id}' uses the '{spec.adapter}' adapter and does not support "
                f"side-panel chat. Connect it over MCP instead (`cthru stdio --agent {spec.id}`)."
            )

        eff_transport = self._resolve_hermes_transport(spec)
        binary: str | None = None
        if eff_transport == "cli":
            binary = resolve_agent_binary(spec.adapter)
            if not binary:
                return f"CLI for '{spec.id}' ({BINARY_NAMES[spec.adapter]}) was not found on the Pi."

        scope = self.store.get_device_chat_scope(device_id)
        # Keep CLI --resume / API X-Hermes-Session-Id sessions strictly per-device even when transcript history is shared.
        skey = (device_id, agent_id)
        existing_sid = self._get_session(device_id, agent_id)
        site_notes = active_site_notes(self.store, payload.get("attached_tabs"))
        already_sent = bool(existing_sid) and self._sent_site_notes.get(skey) == site_notes
        self._sent_site_notes[skey] = site_notes
        handoff = self._read_handoff(device_id, agent_id, payload.get("handoff"), scope)
        untrusted: list[str] = []
        if self.hub is not None:
            tabs = payload.get("attached_tabs")
            tabs = tabs if isinstance(tabs, list) else []
            self.hub.note_chat_sites(device_id, agent_id, (t.get("url") for t in tabs if isinstance(t, dict)))
            untrusted = self.hub.untrusted_chat_sites(device_id, agent_id)
            await self.hub.record_habit(agent_id, tabs)
            self.hub._audit("chat_turn", device_id=device_id, agent_id=agent_id)
        earlier = ""
        # Hermes's API starts afresh without saying so when it no longer has a session, so it always gets the text.
        if session_gone or (
            self.store.chat_just_reopened(device_id, agent_id, scope=scope)
            and (not existing_sid or (spec.adapter == "hermes" and eff_transport != "cli"))
        ):
            saved = self.store.load_chat_history(device_id, scope=scope).get(agent_id, [])
            earlier = earlier_chat_text(saved[:-1] if session_gone else saved)  # the last one is this message
        unattended = self.hub is not None and skey in self.hub.read_only_turns
        read_only = spec.adapter == "codex" and (bool(untrusted) or unattended)
        automation = self.hub.automations.get(device_id, payload.get("automation_id")) if self.hub is not None else None
        prompt = build_prompt_with_context(
            raw_message,
            device_id=device_id,
            attached_tabs=payload.get("attached_tabs"),
            picked_element=payload.get("picked_element"),
            site_notes=None if already_sent else site_notes,
            handoff=handoff,
            earlier=earlier,
        )
        if automation and automation["kind"] == "task":
            prompt = f"[C-Thru: {task_instructions(automation, payload.get('task_values'))}]\n\n{prompt}"
        elif automation:
            note = f"This turn was started by the user's automation \"{automation['name']}\"; they may not be watching."
            if unattended:
                note += " It is read-only: don't click, type, navigate or change anything. Report what you find."
            if automation["kind"] == "watch":
                note += "\nThe watched text is now:\n" + frame_untrusted_browser_data("watch", automation.get("value", ""))
            prompt = f"[C-Thru: {note}]\n\n{prompt}"
        if read_only and untrusted:
            prompt = (
                f"[C-Thru: your shell is read-only in this chat because it involves {', '.join(untrusted)}, which the "
                "user has not trusted. If you need to change files or use the network, tell them they can add the site "
                "under Settings -> Sites You Use, or start a new chat without it.]\n\n" + prompt
            )

        picked_raw = payload.get("picked_element")
        picked_el = picked_raw.get("element") if isinstance(picked_raw, dict) else None
        user_record: dict[str, Any] = {"role": "user", "text": raw_message}
        if isinstance(picked_el, dict):
            user_record["picked"] = {
                "tag": str(picked_el.get("tag") or "")[:32],
                "label": str(picked_el.get("text") or picked_el.get("ref") or "")[:120],
            }
        if not session_gone:
            self.store.append_chat_entries(device_id, agent_id, [user_record], scope=scope)

        selected_model = validate_model_name(payload.get("model"))
        has_snapshot = False
        if spec.adapter == "hermes" and eff_transport in {"api", "auto"}:
            if self.hub is not None and (snapshot_tab := pick_snapshot_tab(payload.get("attached_tabs"))) is not None:
                has_snapshot = True
                prompt = add_page_snapshot(prompt, await self._page_snapshot(device_id, agent_id, snapshot_tab))
            api_result = await self._run_hermes_api_turn(
                spec=spec,
                device_id=device_id,
                agent_id=agent_id,
                ws=ws,
                request_id=request_id,
                prompt=prompt,
                scope=scope,
                skey=skey,
                existing_sid=existing_sid,
                allow_fallback=(eff_transport == "auto"),
                model=selected_model,
            )
            if api_result is not _FALLBACK_TO_CLI:
                return api_result

        if binary is None:
            binary = resolve_agent_binary(spec.adapter)
            if not binary:
                return f"CLI for '{spec.id}' ({BINARY_NAMES[spec.adapter]}) was not found on the Pi."

        workspace = self.store.ensure_workspace(device_id, agent_id)
        # Read the active tab while the CLI starts (~1s), so the model can act on refs in its first step
        # instead of spending round-trips discovering the page.
        snapshot_task: asyncio.Task[str] | None = None
        if self.hub is not None and not has_snapshot:
            snapshot_tab = pick_snapshot_tab(payload.get("attached_tabs"))
            if snapshot_tab is not None:
                snapshot_task = asyncio.create_task(self._page_snapshot(device_id, agent_id, snapshot_tab))
        if spec.adapter == "claude":
            if self.hub is not None:
                turn.scoped_token = self.hub.issue_scoped_token(agent_id, device_id)
            else:
                turn.scoped_token = self.store.read_local_mcp_token()
            turn.mcp_cfg = write_scoped_mcp_config(
                self.store.ensure_runtime_dir(),
                agent_id=agent_id,
                device_id=device_id,
                mcp_port=self.mcp_port,
                mcp_token=turn.scoped_token,
            )
        elif spec.adapter == "antigravity":
            # Write scoped session-only MCP allow-rule to a private 0600 file in runtime/
            # so Windows .cmd/.bat shims receive a clean file path without metacharacters.
            runtime_dir = self.store.ensure_runtime_dir()
            agy_cfg = runtime_dir / f"agy-settings-{secrets.token_hex(8)}.json"
            fd = os.open(str(agy_cfg), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump({"permissions": {"allow": ["mcp(c-thru-pane/*)"]}}, fh)
            except Exception:
                agy_cfg.unlink(missing_ok=True)
                raise
            turn.mcp_cfg = agy_cfg
            if self.hub is not None:
                write_antigravity_hooks(workspace)

        argv = build_agent_argv(
            agent_id,
            binary,
            prompt,
            mcp_config_path=turn.mcp_cfg,
            session_id=existing_sid,
            adapter=spec.adapter,
            profile=spec.profile,
            model=selected_model,
            hook_settings=(
                write_permission_hook_settings(self.store.ensure_runtime_dir())
                if spec.adapter == "claude" and self.hub is not None
                else None
            ),
            read_only=read_only,
        )
        try:
            argv = wrap_windows_cmd_shim(argv)
        except ValueError as exc:
            return str(exc)

        env = os.environ.copy()
        env["CTHRU_DEVICE"] = device_id
        env["CTHRU_AGENT"] = agent_id
        # Also pass scoped token via env so stdio_bridge / future adapters stay locked to this device
        if self.hub is not None and turn.scoped_token is None:
            turn.scoped_token = self.hub.issue_scoped_token(agent_id, device_id)
        if turn.scoped_token:
            env["CTHRU_SCOPED_TOKEN"] = turn.scoped_token
            env["CTHRU_PERMISSION_URL"] = f"http://127.0.0.1:{self.mcp_port}/internal/permission"
        if spec.adapter == "claude":
            # Load C-Thru's MCP tools up front: deferred tool search costs a model round-trip every turn.
            env.setdefault("ENABLE_TOOL_SEARCH", "false")

        spawn_kwargs = _windows_spawn_kwargs()

        use_stdin = uses_stdin_prompt(spec.adapter)
        turn.spawn_task = asyncio.create_task(asyncio.create_subprocess_exec(
            *argv,
            cwd=str(workspace),
            env=env,
            stdin=asyncio.subprocess.PIPE if use_stdin else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=SUBPROC_LINE_LIMIT,
            **spawn_kwargs,
        ))
        # Keep the spawn handle on cancellation so cleanup can reap a process
        # created before asyncio finishes setting up its pipes.
        proc = await asyncio.shield(turn.spawn_task)
        turn.stderr_task = asyncio.create_task(_drain_stderr(proc.stderr))
        loop = asyncio.get_running_loop()
        assistant_chunks: list[str] = []
        assistant_tools: list[str] = []
        try:
            async with asyncio.timeout(self.idle_timeout) as idle:
                if snapshot_task is not None:
                    prompt = add_page_snapshot(prompt, await snapshot_task)
                if use_stdin and proc.stdin is not None:
                    try:
                        stdin_payload = (
                            json.dumps({"event": "user", "message": {"content": prompt}}, ensure_ascii=False) + "\n"
                            if spec.adapter == "antigravity"
                            else prompt
                        )
                        proc.stdin.write(stdin_payload.encode("utf-8"))
                        await proc.stdin.drain()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    finally:
                        try:
                            proc.stdin.close()
                        except Exception:
                            pass

                streamed_any = False
                last_full_text = ""

                assert proc.stdout is not None
                while True:
                    raw_line = await proc.stdout.readline()
                    if not raw_line:
                        break
                    idle.reschedule(loop.time() + self.idle_timeout)
                    line = raw_line.decode("utf-8", errors="replace")
                    parsed = parse_stream_line(spec.adapter, line)
                    if parsed.get("session_id"):
                        self._record_session(device_id, agent_id, parsed["session_id"])
                    if parsed.get("tool"):
                        assistant_tools.append(str(parsed["tool"]))
                        await self._send_event(ws, request_id, "tool", tool=parsed["tool"])
                    if parsed.get("delta"):
                        streamed_any = True
                        assistant_chunks.append(parsed["delta"])
                        await self._send_event(ws, request_id, "delta", text=parsed["delta"])
                    elif parsed.get("full_text"):
                        full = parsed["full_text"]
                        if not streamed_any and full != last_full_text:
                            diff = full[len(last_full_text):] if full.startswith(last_full_text) else full
                            last_full_text = full
                            if diff:
                                assistant_chunks.append(diff)
                                await self._send_event(ws, request_id, "delta", text=diff)
                    elif parsed.get("final_text") and not streamed_any and not last_full_text:
                        assistant_chunks.append(parsed["final_text"])
                        await self._send_event(ws, request_id, "delta", text=parsed["final_text"])

                rc = await proc.wait()
                err_text = (await asyncio.shield(turn.stderr_task))[:500]
        except TimeoutError:
            if not idle.expired():
                raise
            err_msg = "Chat turn timed out waiting for agent output or exit."
            combined = "".join(assistant_chunks)
            combined = f"{combined}\n\nError: {err_msg}" if combined else f"Error: {err_msg}"
            self.store.append_chat_entries(
                device_id,
                agent_id,
                [{"role": "assistant", "text": combined, "tools": assistant_tools}],
                scope=scope,
            )
            return err_msg
        if rc != 0 and existing_sid and not assistant_chunks and not assistant_tools and SESSION_GONE_RE.search(err_text):
            await self._cleanup_turn(turn)
            turn.spawn_task = turn.stderr_task = turn.scoped_token = turn.mcp_cfg = None
            self._forget_session(device_id, agent_id)
            return await self._run_turn(device_id, agent_id, ws, payload, turn, session_gone=True)
        if rc != 0:
            err_msg = err_text or f"{agent_id} exited with code {rc}"
            combined = "".join(assistant_chunks)
            combined = f"{combined}\n\nError: {err_msg}" if combined else f"Error: {err_msg}"
            self.store.append_chat_entries(
                device_id,
                agent_id,
                [{"role": "assistant", "text": combined, "tools": assistant_tools}],
                scope=scope,
            )
            return err_msg

        final_body = "".join(assistant_chunks)
        if not final_body.strip() and not assistant_tools:
            # Never leave a blank bubble: an unparsed or empty stream is a failure the user must see.
            err_msg = f"{spec.name} finished without a reply."
            if err_text:
                err_msg = f"{err_msg} {err_text}"
            self.store.append_chat_entries(
                device_id,
                agent_id,
                [{"role": "assistant", "text": f"Error: {err_msg}", "tools": assistant_tools}],
                scope=scope,
            )
            return err_msg
        self.store.append_chat_entries(
            device_id,
            agent_id,
            [{"role": "assistant", "text": final_body, "tools": assistant_tools}],
            scope=scope,
        )
        return None

    async def _cleanup_turn(self, turn: _ChatTurn) -> None:
        if self.hub is not None and turn.scoped_token and turn.scoped_token.startswith("cts_"):
            self.hub.revoke_scoped_token(turn.scoped_token)
        try:
            if turn.spawn_task is not None:
                [proc] = await asyncio.gather(turn.spawn_task, return_exceptions=True)
                if isinstance(proc, asyncio.subprocess.Process):
                    await _terminate_process_group(proc)
        finally:
            if turn.stderr_task is not None:
                turn.stderr_task.cancel()
                await asyncio.gather(turn.stderr_task, return_exceptions=True)
            if turn.mcp_cfg is not None:
                try:
                    turn.mcp_cfg.unlink(missing_ok=True)
                except OSError:
                    pass
