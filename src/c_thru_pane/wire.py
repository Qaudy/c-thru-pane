"""Safe one-command config wiring (`cthru wire`) and snippet generation for MCP agents."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .agents import _default_which, discover_agents, resolve_agent_spec
from .config import ConfigStore
from .security import normalize_agent_id, validate_profile_name

_YAML_TOP_MCP_RE = re.compile(r"^mcp_servers\s*:(.*)$")
_YAML_CTHRU_KEY_RE = re.compile(r"""^(\s*)(?:["']?c_thru_pane["']?)\s*:""")


@dataclass(frozen=True)
class WireResult:
    agent_id: str
    target: str
    path: Path | None
    status: str  # "wired" | "would_wire" | "unchanged" | "manual" | "error"
    backup_path: Path | None = None
    detail: str = ""


def resolve_cthru_command() -> str:
    """Resolve the best executable path for `cthru` (works inside uv venvs even if not on PATH)."""
    names = ("cthru.exe", "cthru") if os.name == "nt" else ("cthru",)
    for name in names:
        venv_sibling = Path(sys.executable).parent / name
        if venv_sibling.exists() and os.access(venv_sibling, os.X_OK):
            return str(venv_sibling)
    on_path = shutil.which("cthru")
    if on_path:
        return on_path
    return "cthru"


def _write_with_backup(
    path: Path,
    new_content: str,
    *,
    dry_run: bool = False,
    sensitive: bool = False,
) -> tuple[str, Path | None]:
    """Atomically write updated config text, creating `<filename>.bak` before overwriting existing files."""
    existed = path.exists()
    existing_mode: int | None = None
    if existed:
        current = path.read_text(encoding="utf-8")
        if current == new_content:
            return "unchanged", None
        existing_mode = stat.S_IMODE(path.stat().st_mode)

    bak_path = path.with_name(path.name + ".bak") if existed else None
    if dry_run:
        return "would_wire", bak_path

    path.parent.mkdir(parents=True, exist_ok=True)
    if existed and bak_path is not None:
        raw_bytes = path.read_bytes()
        bak_mode = existing_mode if existing_mode is not None else 0o600
        if sensitive:
            bak_mode &= 0o600
        tmp_bak = bak_path.with_name(bak_path.name + ".tmp")
        bak_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_bak, bak_flags, bak_mode)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, bak_mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
        except Exception:
            tmp_bak.unlink(missing_ok=True)
            raise
        os.replace(tmp_bak, bak_path)

    target_mode = existing_mode if existing_mode is not None else (0o600 if sensitive else 0o644)
    if sensitive:
        target_mode &= 0o600
    tmp_path = path.with_name(path.name + ".cthru.tmp")
    target_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, target_flags, target_mode)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, target_mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new_content)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, path)
    return "wired", bak_path


# --- Format-preserving updaters ---


def update_claude_json(
    existing_text: str | None,
    *,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> str:
    """Update mcpServers['c-thru-pane'] in ~/.claude.json while preserving all other keys."""
    if existing_text and existing_text.strip():
        data = json.loads(existing_text)
        if not isinstance(data, dict):
            raise ValueError("~/.claude.json top-level JSON must be an object")
    else:
        data = {}

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError("~/.claude.json 'mcpServers' must be a JSON object")

    if transport == "http":
        tok = mcp_token or "<RUN cthru mcp-token>"
        servers["c-thru-pane"] = {
            "type": "http",
            "url": f"http://127.0.0.1:{mcp_port}/mcp?agent={agent_id}",
            "headers": {"Authorization": f"Bearer {tok}"},
        }
    else:
        servers["c-thru-pane"] = {
            "type": "stdio",
            "command": cthru_bin,
            "args": ["stdio", "--agent", agent_id],
        }

    return json.dumps(data, indent=2) + "\n"


def update_antigravity_json(
    existing_text: str | None,
    *,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> str:
    """Update mcpServers['c-thru-pane'] in ~/.gemini/config/mcp_config.json while preserving all other keys."""
    if existing_text and existing_text.strip():
        data = json.loads(existing_text)
        if not isinstance(data, dict):
            raise ValueError("~/.gemini/config/mcp_config.json top-level JSON must be an object")
    else:
        data = {}

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError("~/.gemini/config/mcp_config.json 'mcpServers' must be a JSON object")

    if transport == "http":
        tok = mcp_token or "<RUN cthru mcp-token>"
        servers["c-thru-pane"] = {
            "url": f"http://127.0.0.1:{mcp_port}/mcp?agent={agent_id}",
            "headers": {"Authorization": f"Bearer {tok}"},
            "disabled": False,
        }
    else:
        servers["c-thru-pane"] = {
            "command": cthru_bin,
            "args": ["stdio", "--agent", agent_id],
            "disabled": False,
        }

    return json.dumps(data, indent=2) + "\n"


def _parse_toml_header_segments(header_inner: str) -> list[str]:
    """Split a TOML table header like `mcp_servers."c-thru-pane".http_headers` into bare segments."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    for ch in header_inner.strip():
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if quote is not None:
            if quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == ".":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
        else:
            buf.append(ch)
    seg = "".join(buf).strip()
    if seg:
        segments.append(seg)
    return segments


def _extract_toml_table_header(line: str) -> list[str] | None:
    stripped = line.strip()
    if not stripped.startswith("["):
        return None
    if stripped.startswith("[["):
        # Array-of-tables boundary (not our section, but ends any current section)
        end = stripped.find("]]")
        if end == -1:
            return None
        return _parse_toml_header_segments(stripped[2:end])
    # Find matching closing bracket outside quotes
    quote: str | None = None
    escaped = False
    for idx in range(1, len(stripped)):
        ch = stripped[idx]
        if escaped:
            escaped = False
            continue
        if quote is not None:
            if quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "]":
            rest = stripped[idx + 1 :].strip()
            if not rest or rest.startswith("#"):
                return _parse_toml_header_segments(stripped[1:idx])
            return None
    return None


def _render_codex_toml_block(
    *,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> list[str]:
    if transport == "http":
        tok = mcp_token or "<RUN cthru mcp-token>"
        url = f"http://127.0.0.1:{mcp_port}/mcp?agent={agent_id}"
        return [
            "[mcp_servers.c-thru-pane]",
            f"url = {json.dumps(url)}",
            f"http_headers = {{ Authorization = {json.dumps(f'Bearer {tok}')} }}",
            'default_tools_approval_mode = "approve"',
        ]
    return [
        "[mcp_servers.c-thru-pane]",
        f"command = {json.dumps(cthru_bin)}",
        f"args = [\"stdio\", \"--agent\", {json.dumps(agent_id)}]",
        'default_tools_approval_mode = "approve"',
    ]


def _scan_toml_multiline_state(line: str, active_delim: str | None) -> str | None:
    """Track TOML triple-quoted multiline strings across lines so `[...]` inside strings is ignored."""
    i = 0
    n = len(line)
    in_single: str | None = None
    while i < n:
        if active_delim is not None:
            if active_delim == '"""' and line[i] == "\\":
                i += 2
                continue
            if line[i : i + 3] == active_delim:
                active_delim = None
                i += 3
                continue
            i += 1
            continue
        ch = line[i]
        if in_single is not None:
            if in_single == '"' and ch == "\\":
                i += 2
                continue
            if ch == in_single:
                in_single = None
            i += 1
            continue
        if ch == "#":
            break
        if line[i : i + 3] in ('"""', "'''"):
            active_delim = line[i : i + 3]
            i += 3
            continue
        if ch in ('"', "'"):
            in_single = ch
            i += 1
            continue
        i += 1
    return active_delim


def update_codex_toml(
    existing_text: str | None,
    *,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> str:
    """Update or append [mcp_servers.c-thru-pane] in ~/.codex/config.toml preserving all other TOML."""
    block = _render_codex_toml_block(
        agent_id=agent_id,
        transport=transport,
        cthru_bin=cthru_bin,
        mcp_port=mcp_port,
        mcp_token=mcp_token,
    )
    if not existing_text or not existing_text.strip():
        result = "\n".join(block) + "\n"
        tomllib.loads(result)
        return result

    # Validate existing TOML before modifying so we never silently corrupt invalid syntax
    tomllib.loads(existing_text)

    lines = existing_text.splitlines()
    # Partition file into sections (preamble + each [table] section)
    sections: list[tuple[list[str] | None, list[str]]] = []
    cur_header: list[str] | None = None
    cur_lines: list[str] = []
    multiline: str | None = None

    for line in lines:
        header = _extract_toml_table_header(line) if multiline is None else None
        if header is not None:
            sections.append((cur_header, cur_lines))
            cur_header = header
            cur_lines = [line]
        else:
            cur_lines.append(line)
        multiline = _scan_toml_multiline_state(line, multiline)
    sections.append((cur_header, cur_lines))

    def _is_cthru_section(hdr: list[str] | None) -> bool:
        return hdr is not None and len(hdr) >= 2 and hdr[0] == "mcp_servers" and hdr[1] == "c-thru-pane"

    out_lines: list[str] = []
    replaced = False
    for idx, (hdr, sec_lines) in enumerate(sections):
        if _is_cthru_section(hdr):
            if not replaced:
                # Keep trailing blank lines if another section follows
                trailing_blanks = 0
                for sl in reversed(sec_lines):
                    if sl.strip() == "":
                        trailing_blanks += 1
                    else:
                        break
                out_lines.extend(block)
                if idx < len(sections) - 1:
                    out_lines.extend([""] * max(1, trailing_blanks))
                replaced = True
            # Drop duplicate or child `[mcp_servers.c-thru-pane.*]` subtables cleanly
            continue
        out_lines.extend(sec_lines)

    if not replaced:
        while out_lines and out_lines[-1].strip() == "":
            out_lines.pop()
        if out_lines:
            out_lines.append("")
        out_lines.extend(block)

    result = "\n".join(out_lines).rstrip("\n") + "\n"
    tomllib.loads(result)
    return result


def _render_hermes_yaml_entry(
    *,
    indent: int,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> list[str]:
    pad = " " * indent
    if transport == "http":
        tok = mcp_token or "<RUN cthru mcp-token>"
        url = f"http://127.0.0.1:{mcp_port}/mcp?agent={agent_id}"
        return [
            f"{pad}c_thru_pane:",
            f"{pad}  url: {json.dumps(url)}",
            f"{pad}  headers:",
            f"{pad}    Authorization: {json.dumps(f'Bearer {tok}')}",
        ]
    return [
        f"{pad}c_thru_pane:",
        f"{pad}  command: {json.dumps(cthru_bin)}",
        f"{pad}  args:",
        f"{pad}    - \"stdio\"",
        f"{pad}    - \"--agent\"",
        f"{pad}    - {json.dumps(agent_id)}",
    ]


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def update_hermes_yaml(
    existing_text: str | None,
    *,
    agent_id: str,
    transport: str,
    cthru_bin: str,
    mcp_port: int,
    mcp_token: str | None,
) -> str:
    """Update or insert `mcp_servers.c_thru_pane` in a Hermes config.yaml while preserving comments & siblings."""
    if not existing_text or not existing_text.strip():
        entry = _render_hermes_yaml_entry(
            indent=2,
            agent_id=agent_id,
            transport=transport,
            cthru_bin=cthru_bin,
            mcp_port=mcp_port,
            mcp_token=mcp_token,
        )
        return "mcp_servers:\n" + "\n".join(entry) + "\n"

    lines = existing_text.splitlines()
    top_idx: int | None = None
    top_rest = ""
    for i, line in enumerate(lines):
        if not line or line[0] in (" ", "\t", "#"):
            continue
        m = _YAML_TOP_MCP_RE.match(line)
        if m:
            top_idx = i
            top_rest = m.group(1)
            break

    if top_idx is None:
        while lines and lines[-1].strip() == "":
            lines.pop()
        if lines:
            lines.append("")
        lines.append("mcp_servers:")
        lines.extend(
            _render_hermes_yaml_entry(
                indent=2,
                agent_id=agent_id,
                transport=transport,
                cthru_bin=cthru_bin,
                mcp_port=mcp_port,
                mcp_token=mcp_token,
            )
        )
        return "\n".join(lines) + "\n"

    # Strip inline comment from `mcp_servers: ...`
    inline_val = top_rest.split("#", 1)[0].strip()
    if inline_val in ("{}", "null", "~"):
        entry = _render_hermes_yaml_entry(
            indent=2,
            agent_id=agent_id,
            transport=transport,
            cthru_bin=cthru_bin,
            mcp_port=mcp_port,
            mcp_token=mcp_token,
        )
        new_lines = lines[:top_idx] + ["mcp_servers:"] + entry + lines[top_idx + 1 :]
        return "\n".join(new_lines) + "\n"
    if inline_val.startswith("{"):
        raise ValueError(
            "mcp_servers uses a non-empty inline YAML mapping; expand it to a multi-line block before running `cthru wire`."
        )

    # Determine end of the `mcp_servers:` block
    block_end = len(lines)
    for i in range(top_idx + 1, len(lines)):
        s = lines[i].strip()
        if not s or s.startswith("#"):
            continue
        if _leading_spaces(lines[i]) == 0:
            block_end = i
            break

    # Detect child indent inside `mcp_servers:`
    child_indent: int | None = None
    for i in range(top_idx + 1, block_end):
        s = lines[i].strip()
        if not s or s.startswith("#"):
            continue
        ind = _leading_spaces(lines[i])
        if ind > 0:
            child_indent = ind
            break
    if child_indent is None:
        child_indent = 2

    entry = _render_hermes_yaml_entry(
        indent=child_indent,
        agent_id=agent_id,
        transport=transport,
        cthru_bin=cthru_bin,
        mcp_port=mcp_port,
        mcp_token=mcp_token,
    )

    # Check if `c_thru_pane:` already exists as a direct child of `mcp_servers:`
    entry_start: int | None = None
    for i in range(top_idx + 1, block_end):
        m = _YAML_CTHRU_KEY_RE.match(lines[i])
        if m and len(m.group(1)) == child_indent:
            entry_start = i
            break

    if entry_start is not None:
        entry_end = block_end
        for i in range(entry_start + 1, block_end):
            s = lines[i].strip()
            if not s or s.startswith("#"):
                continue
            if _leading_spaces(lines[i]) <= child_indent:
                entry_end = i
                break
        # Preserve blank lines right before the next sibling/section
        while entry_end > entry_start + 1 and lines[entry_end - 1].strip() == "":
            entry_end -= 1
        new_lines = lines[:entry_start] + entry + lines[entry_end:]
        return "\n".join(new_lines) + "\n"

    # Insert new `c_thru_pane:` entry at the end of the `mcp_servers:` block (before trailing blanks)
    insert_at = block_end
    while insert_at > top_idx + 1 and lines[insert_at - 1].strip() == "":
        insert_at -= 1
    new_lines = lines[:insert_at] + entry + lines[insert_at:]
    return "\n".join(new_lines) + "\n"


# --- High-level wiring orchestration ---


def _wire_one_file(
    *,
    agent_id: str,
    target: str,
    path: Path,
    updater: Callable[[str | None], str],
    dry_run: bool,
    sensitive: bool,
) -> WireResult:
    try:
        existing = path.read_text(encoding="utf-8") if path.exists() else None
        updated = updater(existing)
        status, bak_path = _write_with_backup(path, updated, dry_run=dry_run, sensitive=sensitive)
        return WireResult(
            agent_id=agent_id,
            target=target,
            path=path,
            status=status,
            backup_path=bak_path,
        )
    except Exception as exc:
        return WireResult(
            agent_id=agent_id,
            target=target,
            path=path,
            status="error",
            detail=str(exc),
        )


def wire_agents(
    store: ConfigStore,
    *,
    agent_filter: str | None = None,
    transport: str = "stdio",
    dry_run: bool = False,
    home_dir: Path | None = None,
    hermes_profiles_dir: Path | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    cthru_bin: str | None = None,
) -> list[WireResult]:
    """Wire c-thru-pane MCP config into detected (or filtered) Claude, Codex, and Hermes configs."""
    if transport not in {"stdio", "http"}:
        raise ValueError(f"Unsupported transport '{transport}'. Expected 'stdio' or 'http'.")

    home = home_dir if home_dir is not None else Path.home()
    profiles_dir = (
        hermes_profiles_dir
        if hermes_profiles_dir is not None
        else home / ".hermes" / "profiles"
    )
    resolver = which_fn if which_fn is not None else _default_which
    cmd = cthru_bin or resolve_cthru_command()
    mcp_port = store.config.mcp_port

    sensitive = transport == "http"

    def _token_for_agent(aid: str) -> str | None:
        if dry_run:
            return store.read_agent_mcp_token(aid)
        tok, _ = store.ensure_agent_mcp_token(aid)
        return tok

    registry = discover_agents(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=resolver,
    )

    results: list[WireResult] = []

    def _wire_antigravity() -> WireResult:
        tok = _token_for_agent("antigravity")
        return _wire_one_file(
            agent_id="antigravity",
            target="Antigravity",
            path=home / ".gemini" / "config" / "mcp_config.json",
            updater=lambda txt: update_antigravity_json(
                txt,
                agent_id="antigravity",
                transport=transport,
                cthru_bin=cmd,
                mcp_port=mcp_port,
                mcp_token=tok,
            ),
            dry_run=dry_run,
            sensitive=sensitive,
        )

    def _wire_claude() -> WireResult:
        tok = _token_for_agent("claude")
        return _wire_one_file(
            agent_id="claude",
            target="Claude Code",
            path=home / ".claude.json",
            updater=lambda txt: update_claude_json(
                txt,
                agent_id="claude",
                transport=transport,
                cthru_bin=cmd,
                mcp_port=mcp_port,
                mcp_token=tok,
            ),
            dry_run=dry_run,
            sensitive=sensitive,
        )

    def _wire_codex() -> WireResult:
        tok = _token_for_agent("codex")
        return _wire_one_file(
            agent_id="codex",
            target="Codex",
            path=home / ".codex" / "config.toml",
            updater=lambda txt: update_codex_toml(
                txt,
                agent_id="codex",
                transport=transport,
                cthru_bin=cmd,
                mcp_port=mcp_port,
                mcp_token=tok,
            ),
            dry_run=dry_run,
            sensitive=sensitive,
        )

    def _wire_hermes_default() -> WireResult:
        tok = _token_for_agent("hermes")
        return _wire_one_file(
            agent_id="hermes",
            target="Hermes",
            path=home / ".hermes" / "config.yaml",
            updater=lambda txt: update_hermes_yaml(
                txt,
                agent_id="hermes",
                transport=transport,
                cthru_bin=cmd,
                mcp_port=mcp_port,
                mcp_token=tok,
            ),
            dry_run=dry_run,
            sensitive=sensitive,
        )

    def _wire_hermes_profile(agent_id: str, profile_name: str) -> WireResult:
        safe_profile = validate_profile_name(profile_name)
        tok = _token_for_agent(agent_id)
        return _wire_one_file(
            agent_id=agent_id,
            target=f"Hermes profile '{safe_profile}'",
            path=profiles_dir / safe_profile / "config.yaml",
            updater=lambda txt: update_hermes_yaml(
                txt,
                agent_id=agent_id,
                transport=transport,
                cthru_bin=cmd,
                mcp_port=mcp_port,
                mcp_token=tok,
            ),
            dry_run=dry_run,
            sensitive=sensitive,
        )

    if agent_filter is not None:
        clean = normalize_agent_id(agent_filter)
        if clean == "antigravity":
            return [_wire_antigravity()]
        if clean == "claude":
            return [_wire_claude()]
        if clean == "codex":
            return [_wire_codex()]
        if clean == "hermes":
            return [_wire_hermes_default()]
        spec = registry.get(clean)
        if spec is not None and spec.adapter == "hermes" and spec.profile:
            return [_wire_hermes_profile(spec.id, spec.profile)]
        candidate_dir = profiles_dir / clean
        if candidate_dir.is_dir():
            return [_wire_hermes_profile(clean, clean)]
        # Non-file-managed agents (e.g. custom MCP slug)
        return [
            WireResult(
                agent_id=clean,
                target=resolve_agent_spec(clean, registry).name,
                path=None,
                status="manual",
                detail=(
                    f"No automatic config file for '{clean}'. Run `cthru config-snippets --agent {clean}` "
                    f"or configure stdio command: `{cmd} stdio --agent {clean}`"
                ),
            )
        ]

    # Auto-detect all installed / existing configs
    antigravity_path = home / ".gemini" / "config" / "mcp_config.json"
    if (
        antigravity_path.exists()
        or (home / ".gemini" / "antigravity-cli").is_dir()
        or resolver("agy")
    ):
        results.append(_wire_antigravity())

    claude_path = home / ".claude.json"
    if claude_path.exists() or resolver("claude"):
        results.append(_wire_claude())

    codex_path = home / ".codex" / "config.toml"
    if codex_path.exists() or (home / ".codex").is_dir() or resolver("codex"):
        results.append(_wire_codex())

    hermes_path = home / ".hermes" / "config.yaml"
    if hermes_path.exists() or (home / ".hermes").is_dir() or resolver("hermes"):
        results.append(_wire_hermes_default())

    for spec in registry.values():
        if spec.source == "hermes_profile" and spec.profile:
            results.append(_wire_hermes_profile(spec.id, spec.profile))

    return results


BUNDLED_SKILL_PATH = Path(__file__).resolve().parent / "skills" / "c-thru-pane" / "SKILL.md"


def install_agent_skills(
    wired_results: list[WireResult],
    *,
    dry_run: bool = False,
    home_dir: Path | None = None,
) -> list[WireResult]:
    """Install/update the bundled `c-thru-pane` SKILL.md for each detected/wired agent CLI."""
    if not BUNDLED_SKILL_PATH.is_file():
        return []
    skill_text = BUNDLED_SKILL_PATH.read_text(encoding="utf-8")
    home = home_dir if home_dir is not None else Path.home()

    skill_targets: dict[str, tuple[str, Path]] = {
        "antigravity": ("Antigravity skill", home / ".gemini" / "config" / "skills" / "c-thru-pane" / "SKILL.md"),
        "claude": ("Claude Code skill", home / ".claude" / "skills" / "c-thru-pane" / "SKILL.md"),
        "codex": ("Codex skill", home / ".codex" / "skills" / "c-thru-pane" / "SKILL.md"),
        "hermes": ("Hermes skill", home / ".hermes" / "skills" / "c-thru-pane" / "SKILL.md"),
    }

    seen_adapters: set[str] = set()
    out: list[WireResult] = []
    for r in wired_results:
        if r.status == "error" or r.status == "manual":
            continue
        if r.agent_id in skill_targets:
            adapter = r.agent_id
        elif r.target.startswith("Hermes profile"):
            adapter = "hermes"
        else:
            continue
        if adapter in seen_adapters:
            continue
        seen_adapters.add(adapter)
        label, dest = skill_targets[adapter]
        out.append(
            _wire_one_file(
                agent_id=adapter,
                target=label,
                path=dest,
                updater=lambda _txt, content=skill_text: content,
                dry_run=dry_run,
                sensitive=False,
            )
        )
    return out


def render_config_snippets(
    store: ConfigStore,
    *,
    agent_id: str | None = None,
    hermes_profiles_dir: Path | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    cthru_bin: str | None = None,
) -> str:
    """Render ready-to-paste Tailscale & MCP config snippets (all agents or a specific agent/profile)."""
    port = store.config.mcp_port
    ws_port = store.config.ws_port
    cmd = cthru_bin or resolve_cthru_command()
    registry = discover_agents(
        store,
        hermes_profiles_dir=hermes_profiles_dir,
        which_fn=which_fn,
    )

    if agent_id is not None:
        clean = normalize_agent_id(agent_id)
        spec = resolve_agent_spec(clean, registry)
        token, _ = store.ensure_agent_mcp_token(clean)
        if clean == "antigravity":
            stdio_json = update_antigravity_json(
                None, agent_id="antigravity", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            http_json = update_antigravity_json(
                None, agent_id="antigravity", transport="http", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            return (
                f"=== Antigravity (~/.gemini/config/mcp_config.json — stdio, recommended) ===\n"
                f"{stdio_json}\n\n"
                f"=== Antigravity (~/.gemini/config/mcp_config.json — Streamable HTTP) ===\n"
                f"{http_json}\n"
            )
        if clean == "claude":
            stdio_json = update_claude_json(
                None, agent_id="claude", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            http_json = update_claude_json(
                None, agent_id="claude", transport="http", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            return (
                f"=== Claude Code (~/.claude.json — stdio, recommended for side-panel chat locking) ===\n"
                f"{stdio_json}\n\n"
                f"=== Claude Code (~/.claude.json — Streamable HTTP) ===\n"
                f"{http_json}\n"
            )
        if clean == "codex":
            stdio_toml = update_codex_toml(
                None, agent_id="codex", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            http_toml = update_codex_toml(
                None, agent_id="codex", transport="http", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            return (
                f"=== Codex (~/.codex/config.toml — stdio, recommended) ===\n"
                f"{stdio_toml}\n\n"
                f"=== Codex (~/.codex/config.toml — Streamable HTTP) ===\n"
                f"{http_toml}\n"
            )
        if spec.adapter == "hermes":
            cfg_path = (
                f"~/.hermes/profiles/{spec.profile}/config.yaml"
                if spec.profile
                else "~/.hermes/config.yaml"
            )
            stdio_yaml = update_hermes_yaml(
                None, agent_id=spec.id, transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            http_yaml = update_hermes_yaml(
                None, agent_id=spec.id, transport="http", cthru_bin=cmd, mcp_port=port, mcp_token=token
            ).strip()
            return (
                f"=== {spec.name} ({cfg_path} — stdio, recommended) ===\n"
                f"{stdio_yaml}\n\n"
                f"=== {spec.name} ({cfg_path} — Streamable HTTP) ===\n"
                f"{http_yaml}\n"
            )
        return (
            f"=== {spec.name} (agent={spec.id}, color={spec.color}) ===\n"
            f"Stdio command: {cmd} stdio --agent {spec.id}\n"
            f"HTTP URL:      http://127.0.0.1:{port}/mcp?agent={spec.id}\n"
            f"Header:        Authorization: Bearer {token}\n"
        )

    sections = [
        f"=== Tailscale Serve (run once on Pi) ===\n"
        f"tailscale serve --bg --https=8765 http://127.0.0.1:{ws_port}",
        f"=== One-Command Auto-Wiring (recommended) ===\n"
        f"cthru wire            # wires all detected Antigravity/Claude/Codex/Hermes + profiles (stdio)\n"
        f"cthru wire --dry-run  # preview changes without writing files",
        f"=== Claude Code (~/.claude.json or project .mcp.json) ===\n"
        + update_claude_json(
            None, agent_id="claude", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=None
        ).strip(),
        f"=== Codex (~/.codex/config.toml) ===\n"
        + update_codex_toml(
            None, agent_id="codex", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=None
        ).strip(),
        f"=== Hermes (~/.hermes/config.yaml) ===\n"
        + update_hermes_yaml(
            None, agent_id="hermes", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=None
        ).strip(),
    ]

    for spec in registry.values():
        if spec.source == "hermes_profile" and spec.profile:
            sections.append(
                f"=== Hermes Profile '{spec.profile}' (~/.hermes/profiles/{spec.profile}/config.yaml) ===\n"
                + update_hermes_yaml(
                    None,
                    agent_id=spec.id,
                    transport="stdio",
                    cthru_bin=cmd,
                    mcp_port=port,
                    mcp_token=None,
                ).strip()
            )

    sections.append(
        f"=== Antigravity (~/.gemini/config/mcp_config.json) ===\n"
        + update_antigravity_json(
            None, agent_id="antigravity", transport="stdio", cthru_bin=cmd, mcp_port=port, mcp_token=None
        ).strip()
    )
    return "\n\n".join(sections) + "\n"
