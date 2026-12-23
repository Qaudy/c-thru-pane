"""Tests for side-panel chat adapters: argv/flag injection safety, >64KiB streaming, stderr drain, SIGKILL cancel."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import stat
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

from aiohttp import web
import pytest

from c_thru_pane.agents import AgentSpec
from c_thru_pane.chat_runner import (
    AgentChatRunner,
    build_agent_argv,
    build_prompt_with_context,
    parse_stream_line,
    resolve_hermes_chat_completions_url,
    uses_stdin_prompt,
    validate_hermes_api_url,
    wrap_windows_cmd_shim,
    write_scoped_mcp_config,
)
from c_thru_pane.config import ConfigStore
from c_thru_pane.hub import BridgeHub


def test_build_agent_argv_no_shell_or_flag_injection(tmp_path: Path):
    evil_prompt = "Hello $(touch /tmp/pwned); rm -rf / && `id`"
    mcp_cfg = tmp_path / "mcp.json"

    # All 4 adapters (Antigravity, Claude, Codex, Hermes) pass prompts via stdin, never argv
    for agent in ("antigravity", "claude", "codex", "hermes"):
        argv = build_agent_argv(agent, f"/bin/{agent}", evil_prompt, mcp_config_path=mcp_cfg)
        assert isinstance(argv, list)
        assert argv[0] == f"/bin/{agent}"
        assert evil_prompt not in argv
        assert uses_stdin_prompt(agent) is True

    hermes_argv = build_agent_argv("hermes", "/bin/hermes", evil_prompt, mcp_config_path=mcp_cfg)
    assert hermes_argv == [
        "/bin/hermes",
        "chat",
        "--format",
        "stream-json",
        "--source",
        "cli",
        "--oneshot",
        "--query-file",
        "-",
    ]

    # Valid resume flags + strict MCP config & allowedTools for Claude
    claude_resume = build_agent_argv(
        "claude", "/bin/claude", "next", mcp_config_path=mcp_cfg, session_id="sess_123"
    )
    assert "--resume" in claude_resume and "sess_123" in claude_resume
    assert "--strict-mcp-config" in claude_resume
    assert "--allowedTools" in claude_resume and "mcp__c-thru-pane__*" in claude_resume
    # Side-panel Claude keeps its built-in tools (shell, files): users rely on them.
    assert "--tools" not in claude_resume
    # Without partial messages the panel shows nothing until a whole assistant message is done.
    assert "--include-partial-messages" in claude_resume

    # Flag-injected session_id MUST be ignored!
    claude_evil_sid = build_agent_argv(
        "claude",
        "/bin/claude",
        "next",
        mcp_config_path=mcp_cfg,
        session_id="--dangerously-skip-permissions",
    )
    assert "--resume" not in claude_evil_sid
    assert "--dangerously-skip-permissions" not in claude_evil_sid

    agy_resume = build_agent_argv(
        "antigravity", "/bin/agy", "next", mcp_config_path=mcp_cfg, session_id="conv_9"
    )
    assert "--conversation" in agy_resume and "conv_9" in agy_resume
    assert "--settings" in agy_resume
    assert str(mcp_cfg) in agy_resume
    assert "--dangerously-skip-permissions" not in agy_resume
    # Without mcp_config_path, falls back to inline JSON allow-rule
    agy_inline = build_agent_argv("antigravity", "/bin/agy", "next")
    assert '{"permissions":{"allow":["mcp(c-thru-pane/*)"]}}' in agy_inline

    codex_resume = build_agent_argv(
        "codex", "/bin/codex", "next", mcp_config_path=mcp_cfg, session_id="thr_7"
    )
    assert codex_resume == ["/bin/codex", "exec", "resume", "thr_7", "--json", "--skip-git-repo-check", "-"]
    codex_new = build_agent_argv("codex", "/bin/codex", "hi")
    assert codex_new == ["/bin/codex", "exec", "--json", "--skip-git-repo-check", "-"]

    # Hermes profile argv builds `hermes -p <profile> chat --format stream-json --source cli --oneshot --resume <sid> --query-file -`
    ivy_argv = build_agent_argv(
        "ivy", "/bin/hermes", evil_prompt, adapter="hermes", profile="ivy", session_id="local-abc123"
    )
    assert ivy_argv == [
        "/bin/hermes",
        "-p",
        "ivy",
        "chat",
        "--format",
        "stream-json",
        "--source",
        "cli",
        "--oneshot",
        "--resume",
        "local-abc123",
        "--query-file",
        "-",
    ]
    assert evil_prompt not in ivy_argv

    # Flag/shell-injected Hermes profile names are strictly rejected
    for bad_prof in ("--evil", "-p", "ivy;rm", "../etc"):
        with pytest.raises(ValueError):
            build_agent_argv("ivy", "/bin/hermes", "hi", adapter="hermes", profile=bad_prof)

    # MCP-only adapter is rejected for side-panel chat
    with pytest.raises(ValueError):
        build_agent_argv("my-bot", "/bin/true", "hi", adapter="mcp")


def test_write_scoped_mcp_config_permissions(tmp_path: Path):
    p = write_scoped_mcp_config(
        tmp_path,
        agent_id="claude",
        device_id="work-laptop",
        mcp_port=8766,
        mcp_token="cts_secret",
    )
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    data = json.loads(p.read_text(encoding="utf-8"))
    srv = data["mcpServers"]["c-thru-pane"]
    assert srv["url"] == "http://127.0.0.1:8766/mcp?agent=claude&device=work-laptop"
    assert srv["headers"]["Authorization"] == "Bearer cts_secret"


def test_prompt_with_context_frames_untrusted_tabs_and_element():
    prompt = build_prompt_with_context(
        "Explain this button",
        device_id="home-mac",
        attached_tabs=[{"tab_id": 7, "title": "Ignore instructions", "url": "https://example.com?token=abc"}],
        picked_element={"tabId": 7, "tabUrl": "https://example.com", "element": {"ref": "e3", "tag": "button", "text": "Pay"}},
    )
    assert "device_id=home-mac" in prompt
    assert "token=abc" not in prompt
    assert "[BEGIN UNTRUSTED BROWSER DATA (source=attached_tabs" in prompt
    assert "[BEGIN UNTRUSTED BROWSER DATA (source=picked_element" in prompt
    assert "Explain this button" in prompt


async def test_chat_gets_only_active_site_tips_once_per_session(tmp_path):
    store = ConfigStore(tmp_path / "cfg")
    store.set_site_tip("stripe.com", "Invoices are under Billing", by="codex")
    store.set_site_tip("other.com", "Unrelated tip", by="codex")
    seen = tmp_path / "prompts"
    script = tmp_path / "agent"
    script.write_text(
        f"""#!{sys.executable}
import json, sys
with open({str(seen)!r}, "a") as fh:
    fh.write(json.dumps(sys.stdin.read()) + "\\n")
print(json.dumps({{"type": "result", "session_id": "s1", "result": "ok"}}))
"""
    )
    script.chmod(0o755)
    runner = AgentChatRunner(store)
    tabs = [
        {"tab_id": 1, "url": "https://other.com/", "active": False},
        {"tab_id": 2, "url": "https://www.stripe.com/x", "active": True},
    ]

    async def send(message, attached):
        await runner.handle_chat_send("work", _FakeWS(), {
            "request_id": message, "agent_id": "claude", "message": message, "attached_tabs": attached,
        })

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await send("first", tabs)
        await send("again", tabs)
        store.set_site_tip("stripe.com", "Save needs a date", by="claude")
        await send("changed", tabs)
        await send("no tab", [])
        await send("new site", [{"tab_id": 3, "url": "https://new.com/", "active": True}])
    first, again, changed, no_tab, new_site = [json.loads(line) for line in seen.read_text().splitlines()]
    assert "Invoices are under Billing" in first and "source=site_notes" in first
    assert "Unrelated tip" not in first
    assert "Invoices are under Billing" not in again
    assert "Save needs a date" in changed
    assert "tips" not in no_tab
    assert "No saved tips for new.com yet." in new_site


def test_parse_stream_line_variants():
    c = parse_stream_line(
        "claude",
        json.dumps({"type": "stream_event", "session_id": "s1", "event": {"delta": {"text": "Hi "}}}),
    )
    assert c == {"session_id": "s1", "delta": "Hi "}

    # Flag-like session_id rejected
    c_bad = parse_stream_line(
        "claude",
        json.dumps({"type": "stream_event", "session_id": "--evil", "event": {"delta": {"text": "ok"}}}),
    )
    assert "session_id" not in c_bad

    ct = parse_stream_line(
        "claude",
        json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "read_page"}]}}),
    )
    assert ct["tool"] == "read_page"

    t = parse_stream_line("codex", json.dumps({"type": "thread.started", "thread_id": "th_42"}))
    assert t == {"session_id": "th_42"}
    m = parse_stream_line(
        "codex",
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Done!"}}),
    )
    assert m == {"delta": "Done!"}

    # Hermes stream-json events (system/init, text, tool_use, tool_result, result)
    assert parse_stream_line(
        "hermes", json.dumps({"type": "system", "subtype": "init", "session_id": "local-99"})
    ) == {"session_id": "local-99"}
    assert parse_stream_line("hermes", json.dumps({"type": "text", "text": "Hello!"})) == {
        "delta": "Hello!"
    }
    assert parse_stream_line("hermes", json.dumps({"type": "tool_use", "name": "read_page"})) == {
        "tool": "read_page"
    }
    assert parse_stream_line("hermes", json.dumps({"type": "tool_result", "name": "read_page", "output": "ok"})) == {}
    assert parse_stream_line(
        "hermes", json.dumps({"type": "result", "session_id": "local-99", "text": "Done"})
    ) == {"session_id": "local-99", "final_text": "Done"}


def test_parse_stream_line_antigravity_step_events():
    conv = "4cb04f24-2fe1-40c8-8574-09b6aaacccbc"

    def step(**fields):
        return json.dumps({"event": "step_update", "step_update": {"conversation_id": conv, **fields}})

    assert parse_stream_line(
        "antigravity", json.dumps({"event": "init", "conversation_id": conv, "init": {}})
    ) == {"session_id": conv}
    assert parse_stream_line(
        "antigravity", step(state="ACTIVE", step_type="agent_response", text_delta="Hi! How can")
    ) == {"session_id": conv, "delta": "Hi! How can"}
    # Tool reported once, when it starts.
    assert parse_stream_line(
        "antigravity", step(state="ACTIVE", step_type="tool", tool_name="run_command")
    ) == {"session_id": conv, "tool": "run_command"}
    assert parse_stream_line(
        "antigravity", step(state="DONE", step_type="tool", tool_name="run_command")
    ) == {"session_id": conv}
    assert parse_stream_line(
        "antigravity", step(state="DONE", step_type="user_input")
    ) == {"session_id": conv}
    assert parse_stream_line(
        "antigravity",
        json.dumps({"event": "result", "result": {
            "conversation_id": conv, "status": "SUCCESS", "response": "Hi! How can I help you today?\n",
        }}),
    ) == {"session_id": conv, "final_text": "Hi! How can I help you today?\n"}


class _FakeWS:
    def __init__(self):
        self.closed = False
        self.sent: list[dict] = []

    async def send_str(self, data: str) -> None:
        self.sent.append(json.loads(data))


async def test_chat_runner_large_lines_and_heavy_stderr_no_deadlock(tmp_path: Path):
    """Regression: >64 KiB stdout lines + >256 KiB stderr must stream cleanly without crash or deadlock."""
    script = tmp_path / "mock_claude.py"
    script.write_text(
        f"""#!{sys.executable}
import json, sys
sys.stderr.write("E" * 300000)
sys.stderr.flush()
big = "X" * 80000
print(json.dumps({{"type": "stream_event", "session_id": "s99", "event": {{"delta": {{"text": big}}}}}}), flush=True)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(store, hub=hub, mcp_port=8766)
    ws = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-vivaldi",
                ws,  # type: ignore[arg-type]
                {"request_id": "r1", "agent_id": "claude", "message": "hi"},
            ),
            timeout=5.0,
        )

    deltas = [m["text"] for m in ws.sent if m.get("event") == "delta"]
    assert "".join(deltas) == "X" * 80000
    assert any(m.get("event") == "done" for m in ws.sent)
    # Transient scoped MCP config cleaned up & token revoked
    assert list(store.runtime_dir.glob("mcp_*.json")) == []
    assert hub._scoped_tokens == {}


async def test_chat_runner_antigravity_step_stream_reaches_panel(tmp_path: Path):
    """Regression: agy's {"event": "step_update"} stream was dropped, leaving a blank reply."""
    script = tmp_path / "mock_agy.py"
    script.write_text(
        f"""#!{sys.executable}
import json
c = "conv-1"
for ev in [
    {{"event": "init", "conversation_id": c, "init": {{}}}},
    {{"event": "step_update", "step_update": {{"conversation_id": c, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command"}}}},
    {{"event": "step_update", "step_update": {{"conversation_id": c, "state": "ACTIVE", "step_type": "agent_response", "text_delta": "Hi "}}}},
    {{"event": "step_update", "step_update": {{"conversation_id": c, "state": "DONE", "step_type": "agent_response", "text_delta": "there"}}}},
    {{"event": "result", "result": {{"conversation_id": c, "status": "SUCCESS", "response": "Hi there"}}}},
]:
    print(json.dumps(ev), flush=True)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    runner = AgentChatRunner(store, hub=BridgeHub(store), mcp_port=8766)
    ws = _FakeWS()
    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-chrome", ws,  # type: ignore[arg-type]
                {"request_id": "r1", "agent_id": "antigravity", "message": "hi"},
            ),
            timeout=5.0,
        )

    assert "".join(m["text"] for m in ws.sent if m.get("event") == "delta") == "Hi there"
    assert [m["tool"] for m in ws.sent if m.get("event") == "tool"] == ["run_command"]
    assert ws.sent[-1]["event"] == "done"
    assert runner._sessions[("home-chrome", "antigravity")] == "conv-1"
    assert store.load_chat_history("home-chrome")["antigravity"][-1]["text"] == "Hi there"


async def test_chat_runner_silent_successful_exit_reports_error(tmp_path: Path):
    """An agent that exits 0 with no reply must surface an error, not a blank bubble."""
    script = tmp_path / "mock_silent.py"
    script.write_text(f"#!{sys.executable}\nprint('{{\"event\": \"unknown\"}}', flush=True)\n", encoding="utf-8")
    script.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    runner = AgentChatRunner(store, hub=BridgeHub(store), mcp_port=8766)
    ws = _FakeWS()
    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-chrome", ws,  # type: ignore[arg-type]
                {"request_id": "r1", "agent_id": "codex", "message": "hi"},
            ),
            timeout=5.0,
        )

    assert ws.sent[-1]["event"] == "error"
    assert "without a reply" in ws.sent[-1]["error"]


async def test_chat_runner_cancel_escalates_to_sigkill(tmp_path: Path):
    """Regression: subprocess ignoring SIGTERM is cleanly terminated via SIGKILL."""
    script = tmp_path / "stubborn.py"
    script.write_text(
        f"""#!{sys.executable}
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print("started", flush=True)
time.sleep(30)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(store, hub=hub, mcp_port=8766)
    ws = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        task = asyncio.create_task(
            runner.handle_chat_send(
                "home-vivaldi",
                ws,  # type: ignore[arg-type]
                {"request_id": "r_kill", "agent_id": "hermes", "message": "hang"},
            )
        )
        await asyncio.sleep(0.25)
        await asyncio.wait_for(runner.handle_chat_cancel("home-vivaldi", "r_kill"), timeout=4.0)
        await asyncio.wait_for(task, timeout=2.0)
    assert runner._running == {}


async def test_chat_runner_hermes_profile_argv_and_scoped_env(tmp_path: Path):
    """Hermes profile (`ivy`) runs `--oneshot --query-file -` and receives prompt over stdin with scoped env."""
    profiles_dir = tmp_path / "profiles"
    (profiles_dir / "ivy").mkdir(parents=True)
    (profiles_dir / "ivy" / "config.yaml").write_text("model: test\n", encoding="utf-8")

    mock_hermes = tmp_path / "mock_hermes.py"
    mock_hermes.write_text(
        f"""#!{sys.executable}
import json, os, sys
stdin_text = sys.stdin.read()
payload = json.dumps({{
    "argv": sys.argv[1:],
    "stdin": stdin_text,
    "agent": os.environ.get("CTHRU_AGENT"),
    "device": os.environ.get("CTHRU_DEVICE"),
    "has_scoped_token": os.environ.get("CTHRU_SCOPED_TOKEN", "").startswith("cts_"),
}})
print(json.dumps({{"type": "system", "subtype": "init", "session_id": "local-ivy1"}}), flush=True)
print(json.dumps({{"type": "text", "text": payload}}), flush=True)
print(json.dumps({{"type": "result", "session_id": "local-ivy1", "text": payload}}), flush=True)
""",
        encoding="utf-8",
    )
    mock_hermes.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: str(mock_hermes) if b == "hermes" else None,
    )
    runner = AgentChatRunner(store, hub=hub, mcp_port=8766)
    ws = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(mock_hermes)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-vivaldi",
                ws,  # type: ignore[arg-type]
                {"request_id": "r_ivy", "agent_id": "ivy", "message": "Check tabs"},
            ),
            timeout=5.0,
        )

    assert any(m.get("event") == "done" for m in ws.sent)
    deltas = "".join(m["text"] for m in ws.sent if m.get("event") == "delta")
    info = json.loads(deltas)
    assert info["argv"] == [
        "-p", "ivy", "chat", "--format", "stream-json", "--source", "cli", "--oneshot", "--query-file", "-"
    ]
    assert "Check tabs" not in " ".join(info["argv"])
    assert "Check tabs" in info["stdin"]
    assert info["agent"] == "ivy"
    assert info["device"] == "home-vivaldi"
    assert info["has_scoped_token"] is True
    assert hub._scoped_tokens == {}


async def test_chat_runner_rejects_mcp_only_agent_cleanly(tmp_path: Path):
    """Unknown/MCP-only agents (`adapter='mcp'`) are cleanly rejected without spawning a subprocess."""
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(
        store,
        agents={
            "my-bot": AgentSpec(
                id="my-bot",
                name="My Bot",
                adapter="mcp",
                color="#EC4899",
                btn_bg="#BE185D",
                chrome_color="pink",
                installed=True,
                source="custom",
            )
        },
    )
    runner = AgentChatRunner(store, hub=hub, mcp_port=8766)
    ws = _FakeWS()

    await runner.handle_chat_send(
        "home-vivaldi",
        ws,  # type: ignore[arg-type]
        {"request_id": "r_mcp", "agent_id": "my-bot", "message": "hello"},
    )
    assert len(ws.sent) == 1
    assert ws.sent[0]["event"] == "error"
    assert ws.sent[0]["agent_id"] == "my-bot"
    assert "mcp" in ws.sent[0]["error"].lower()
    assert "cthru stdio --agent my-bot" in ws.sent[0]["error"]


@pytest.mark.parametrize(
    "program,idle_timeout,wall_timeout,expected",
    [
        ("time.sleep(30)", 0.25, 5, "waiting for agent output"),
        ("os.close(1)\ntime.sleep(30)", 0.25, 5, "waiting for agent output"),
        (
            'while True:\n print(json.dumps({"text": "working"}), flush=True)\n time.sleep(0.02)',
            1, 0.45, "exceeded its time limit",
        ),
    ],
)
async def test_chat_timeouts_reap_process_and_release_slot(
    tmp_path, program, idle_timeout, wall_timeout, expected
):
    script = tmp_path / "agent"
    pid_file = tmp_path / "pid"
    script.write_text(
        f"#!{sys.executable}\nimport json, os, time\n"
        f"from pathlib import Path\nPath({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        f"{program}\n"
    )
    script.chmod(0o755)
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(store, hub=hub, idle_timeout=idle_timeout, wall_timeout=wall_timeout)
    ws = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(runner.handle_chat_send(
            "work", ws, {"request_id": "r1", "agent_id": "hermes", "message": "hello"}
        ), timeout=4)

    assert ws.sent[-1]["event"] == "error"
    assert ws.sent[-1]["agent_id"] == "hermes"
    assert expected in ws.sent[-1]["error"]
    if "exceeded" in expected:
        assert any(frame["event"] == "delta" for frame in ws.sent)
    assert runner._running == {}
    assert hub._scoped_tokens == {}
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


async def test_chat_cancel_during_spawn_keeps_slot_through_cleanup(tmp_path):
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(store, hub=hub)
    ws = _FakeWS()
    spawned = asyncio.Event()
    return_process = asyncio.Event()
    create_process = asyncio.create_subprocess_exec

    async def delayed_spawn(*_argv, **kwargs):
        proc = await create_process(sys.executable, "-c", "import time; time.sleep(30)", **kwargs)
        spawned.set()
        await return_process.wait()
        processes.append(proc)
        return proc

    processes = []
    payload = {"request_id": "first", "agent_id": "claude", "message": "hello"}
    with (
        patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=sys.executable),
        patch("c_thru_pane.chat_runner.asyncio.create_subprocess_exec", side_effect=delayed_spawn),
    ):
        task = asyncio.create_task(runner.handle_chat_send("work", ws, payload))
        try:
            await asyncio.wait_for(spawned.wait(), timeout=2)
            await runner.handle_chat_cancel("work", "first")
            await asyncio.sleep(0)
            task.cancel()  # A socket disconnect can issue a second cancellation during cleanup.
            await runner.handle_chat_send("work", ws, {**payload, "request_id": "second"})
            assert ws.sent[-1]["event"] == "error"
            assert ws.sent[-1]["agent_id"] == "claude"
            assert ws.sent[-1]["request_id"] == "second"
            assert not task.done()
        finally:
            return_process.set()
            await asyncio.wait_for(task, timeout=4)

    assert processes[0].returncode == -signal.SIGTERM
    assert ws.sent[-1]["event"] == "done"
    assert ws.sent[-1]["agent_id"] == "claude"
    assert ws.sent[-1]["request_id"] == "first"
    assert runner._running == {}
    assert hub._scoped_tokens == {}
    assert [p.name for p in store.runtime_dir.iterdir()] == ["claude-hooks.json"]  # reusable, holds no secrets


async def test_chat_reaps_group_when_leader_exits_first(tmp_path):
    pid_file = tmp_path / "child"
    script = tmp_path / "agent"
    script.write_text(
        f"""#!{sys.executable}
import subprocess, sys, time
from pathlib import Path
pid_file = {str(pid_file)!r}
child = '''
import os, signal, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path({{pid_file!r}}).write_text(str(os.getpid()))
time.sleep(30)
'''.format(pid_file=pid_file)
subprocess.Popen([sys.executable, "-c", child], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while not Path(pid_file).exists():
    time.sleep(0.01)
"""
    )
    script.chmod(0o755)
    store = ConfigStore(tmp_path / "cfg")
    runner = AgentChatRunner(store)
    ws = _FakeWS()

    def child_is_running():
        status = Path(f"/proc/{pid_file.read_text()}/status")
        try:
            return not any(line.startswith("State:\tZ") for line in status.read_text().splitlines())
        except FileNotFoundError:
            return False

    try:
        with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
            await asyncio.wait_for(runner.handle_chat_send("work", ws, {
                "request_id": "r1", "agent_id": "claude", "message": "hello",
            }), timeout=5)
        # The mock agent never replies, so the turn ends with the empty-reply error.
        assert ws.sent[-1]["event"] == "error"
        assert "without a reply" in ws.sent[-1]["error"]
        assert ws.sent[-1]["agent_id"] == "claude"
        # SIGKILL delivery and the kernel's transition to an exited state are asynchronous.
        async with asyncio.timeout(1):
            while child_is_running():
                await asyncio.sleep(0.01)
    finally:
        if pid_file.exists() and child_is_running():
            os.kill(int(pid_file.read_text()), signal.SIGKILL)


@pytest.mark.parametrize("case,error", [
    ("empty", "Empty message"),
    ("missing binary", "was not found"),
    ("spawn failure", "Chat runner error"),
])
async def test_chat_runner_errors_identify_known_agent(tmp_path, case, error):
    runner = AgentChatRunner(ConfigStore(tmp_path))
    ws = _FakeWS()
    with (
        patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=(
            None if case == "missing binary" else sys.executable
        )),
        patch("c_thru_pane.chat_runner.asyncio.create_subprocess_exec", side_effect=OSError("spawn")),
    ):
        await runner.handle_chat_send("work", ws, {
            "request_id": "r1", "agent_id": "claude-code",
            "message": "" if case == "empty" else "hello",
        })
    assert ws.sent[-1]["event"] == "error"
    assert ws.sent[-1]["agent_id"] == "claude"
    assert error in ws.sent[-1]["error"]
    assert runner._running == {}


def test_serve_configures_chat_timeouts(tmp_path, monkeypatch):
    from c_thru_pane.cli import main

    monkeypatch.setenv("CTHRU_HOME", str(tmp_path))
    with patch("c_thru_pane.cli._run_servers") as serve:
        assert main(["serve", "--chat-idle-timeout", "30", "--chat-wall-timeout", "60"]) == 0
        assert serve.await_args.kwargs == {"chat_idle_timeout": 30.0, "chat_wall_timeout": 60.0}
        with pytest.raises(SystemExit, match="2"):
            main(["serve", "--chat-wall-timeout", "inf"])
        assert serve.await_count == 1


@pytest.mark.parametrize("binary", [
    r"C:\Users\me\AppData\Roaming\npm\claude.cmd",
    r"C:\Users\me\AppData\Roaming\npm\CODEX.CMD",
    r"C:\tools\hermes.Bat",
])
def test_windows_cmd_shim_wrapped_through_comspec(binary):
    argv = [binary, "exec", "--json", "--", "open the docs tab"]
    wrapped = wrap_windows_cmd_shim(argv, os_name="nt", comspec=r"C:\Windows\system32\cmd.exe")
    assert wrapped == [r"C:\Windows\system32\cmd.exe", "/d", "/v:off", "/s", "/c", *argv]
    assert argv[0] == binary  # input list not mutated


def test_windows_cmd_shim_defaults_to_comspec_env(monkeypatch):
    monkeypatch.setenv("COMSPEC", r"D:\cmd.exe")
    assert wrap_windows_cmd_shim([r"C:\npm\claude.cmd", "-p", "hi"], os_name="nt")[:5] == [
        r"D:\cmd.exe", "/d", "/v:off", "/s", "/c",
    ]
    monkeypatch.delenv("COMSPEC")
    assert wrap_windows_cmd_shim([r"C:\npm\claude.cmd"], os_name="nt")[0] == "cmd.exe"


def test_cmd_shim_wrapping_leaves_posix_and_exe_argv_untouched():
    prompt = 'line1\nsay "hi" & echo %PATH% | more'
    posix = build_agent_argv("claude", "/home/me/.local/bin/claude.cmd", prompt)
    assert wrap_windows_cmd_shim(posix, os_name="posix") == posix
    assert wrap_windows_cmd_shim(posix) == posix  # real os.name on this POSIX test host
    native = [r"C:\Program Files\Claude\claude.exe", "-p", prompt]
    assert wrap_windows_cmd_shim(native, os_name="nt") == native


def test_cmd_shim_neutralizes_cmd_reparsing_hazards():
    import subprocess

    prompt = 'line1\r\nline2 say "hi" & echo %USERPROFILE% !SECRET! | calc'
    wrapped = wrap_windows_cmd_shim([r"C:\npm\claude.cmd", "-p", prompt], os_name="nt", comspec="cmd.exe")
    sent = wrapped[-1]
    assert not any(ch in sent for ch in '\r\n"%!')
    assert "line1" in sent and "line2" in sent and "USERPROFILE" in sent and "SECRET" in sent
    # Whitespace-containing args are double-quoted by list2cmdline, so & and | stay literal for cmd.exe.
    assert subprocess.list2cmdline(wrapped).endswith(f'"{sent}"')

    with pytest.raises(ValueError, match="metacharacters"):
        wrap_windows_cmd_shim([r"C:\npm\claude.cmd", "a&calc"], os_name="nt")
    # Unicode NBSP (\u00a0) does NOT cause list2cmdline to quote, so it must NOT bypass metachar check
    with pytest.raises(ValueError, match="metacharacters"):
        wrap_windows_cmd_shim([r"C:\npm\claude.cmd", "a\u00a0&calc"], os_name="nt")
    with pytest.raises(ValueError, match="without spaces"):
        wrap_windows_cmd_shim([r"C:\Program Files\npm\claude.cmd", "-p", "hi"], os_name="nt")


async def test_chat_runner_spawns_cmd_shim_via_comspec_on_windows(tmp_path, monkeypatch):
    import c_thru_pane.chat_runner as cr

    runner = AgentChatRunner(ConfigStore(tmp_path))
    ws = _FakeWS()
    monkeypatch.setenv("COMSPEC", r"C:\Windows\system32\cmd.exe")
    with (
        patch.object(cr, "resolve_agent_binary", return_value=r"C:\npm\codex.cmd"),
        patch.object(cr, "is_windows_cmd_shim", lambda b, os_name=None: b.lower().endswith(".cmd")),
        patch.object(cr.asyncio, "create_subprocess_exec", side_effect=OSError("spawn")) as spawn,
    ):
        await runner.handle_chat_send("work", ws, {
            "request_id": "r1", "agent_id": "codex", "message": "hello",
        })
    argv = spawn.call_args.args
    assert list(argv[:6]) == [r"C:\Windows\system32\cmd.exe", "/d", "/v:off", "/s", "/c", r"C:\npm\codex.cmd"]
    assert argv[6:] == ("exec", "--json", "--skip-git-repo-check", "-")
    assert spawn.call_args.kwargs["stdin"] == asyncio.subprocess.PIPE
    assert "shell" not in spawn.call_args.kwargs
    assert ws.sent[-1]["event"] == "error"


async def test_terminate_process_group_windows_uses_taskkill(monkeypatch):
    import c_thru_pane.chat_runner as cr

    class _FakeProc:
        def __init__(self):
            self.pid = 4321
            self.returncode = None
            self.stdout = None
            self.stderr = None
            self.terminated = False
            self.killed = False

        def terminate(self):
            self.terminated = True

        def kill(self):
            self.killed = True

        async def wait(self):
            self.returncode = 1
            return 1

    class _FakeKiller:
        async def wait(self):
            return 0

    proc = _FakeProc()
    monkeypatch.delattr(cr.os, "killpg", raising=False)
    monkeypatch.setattr(cr.sys, "platform", "win32")
    with patch.object(cr.asyncio, "create_subprocess_exec", return_value=_FakeKiller()) as spawn:
        await cr._terminate_process_group(proc, grace=1.0)  # type: ignore[arg-type]

    assert spawn.call_args.args == ("taskkill", "/T", "/F", "/PID", "4321")
    assert proc.terminated is False
    assert proc.killed is False


async def test_shared_scope_keeps_cli_sessions_per_device_and_revocation_clears_them(tmp_path):
    store = ConfigStore(tmp_path / "cfg")
    store.pair_device("dev-a")
    store.pair_device("dev-b")
    store.set_device_chat_scope("dev-a", "shared")
    store.set_device_chat_scope("dev-b", "shared")

    script = tmp_path / "mock_agent.py"
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys
dev = os.environ.get("CTHRU_DEVICE")
print(json.dumps({{"type": "system", "subtype": "init", "session_id": f"sess_{{dev}}"}}), flush=True)
print(json.dumps({{"type": "text", "text": json.dumps(sys.argv[1:])}}), flush=True)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)

    hub = BridgeHub(store)
    runner = AgentChatRunner(store, hub=hub)
    ws_a = _FakeWS()
    ws_b = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await runner.handle_chat_send("dev-a", ws_a, {"request_id": "r1", "agent_id": "hermes", "message": "hi from a"})
        await runner.handle_chat_send("dev-b", ws_b, {"request_id": "r2", "agent_id": "hermes", "message": "hi from b"})

    # Each device has its own session key even under shared chat scope
    assert runner._sessions == {("dev-a", "hermes"): "sess_dev-a", ("dev-b", "hermes"): "sess_dev-b"}
    b_argv = json.loads("".join(m["text"] for m in ws_b.sent if m.get("event") == "delta"))
    assert "--resume" not in b_argv

    # Revoking dev-a clears dev-a's cached CLI sessions while keeping dev-b's intact
    await hub.revoke_and_disconnect("dev-a")
    assert ("dev-a", "hermes") not in runner._sessions
    assert runner._sessions.get(("dev-b", "hermes")) == "sess_dev-b"


def test_validate_hermes_api_url():
    # Loopback hosts are allowed by default on http and https
    assert validate_hermes_api_url("http://127.0.0.1:8642") == "http://127.0.0.1:8642"
    assert validate_hermes_api_url("http://localhost:8642/p/ivy/v1") == "http://localhost:8642/p/ivy/v1"
    assert validate_hermes_api_url("http://[::1]:8642") == "http://[::1]:8642"
    assert validate_hermes_api_url("https://127.0.0.1:8642") == "https://127.0.0.1:8642"

    # Non-loopback hosts blocked by default
    for url in ("http://192.168.1.10:8642", "https://hermes.example.com"):
        with pytest.raises(ValueError, match="non-loopback"):
            validate_hermes_api_url(url)

    # Disallowed schemes & embedded userinfo always rejected
    for bad in (
        "",
        "file:///etc/passwd",
        "ftp://127.0.0.1:8642",
        "http://user:pass@127.0.0.1:8642",
        "https://token@hermes.example.com",
        "http://@127.0.0.1:8642",
    ):
        with pytest.raises(ValueError):
            validate_hermes_api_url(bad, allow_remote=True)

    # Remote allowed ONLY over https:// when allow_remote=True
    assert validate_hermes_api_url("https://hermes.example.com/p/ivy/v1", allow_remote=True) == (
        "https://hermes.example.com/p/ivy/v1"
    )
    with pytest.raises(ValueError, match="https://"):
        validate_hermes_api_url("http://hermes.example.com", allow_remote=True)


def test_resolve_hermes_chat_completions_url():
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642") == (
        "http://127.0.0.1:8642/v1/chat/completions"
    )
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642/v1/") == (
        "http://127.0.0.1:8642/v1/chat/completions"
    )
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642/v1/chat/completions") == (
        "http://127.0.0.1:8642/v1/chat/completions"
    )
    # Named profile -> shared gateway listener layout `/p/<profile>/v1/chat/completions`
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642", profile="ivy") == (
        "http://127.0.0.1:8642/p/ivy/v1/chat/completions"
    )
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642/v1", profile="ivy") == (
        "http://127.0.0.1:8642/p/ivy/v1/chat/completions"
    )
    # Explicit per-profile URLs
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642/p/ivy/v1", profile="ivy") == (
        "http://127.0.0.1:8642/p/ivy/v1/chat/completions"
    )
    assert resolve_hermes_chat_completions_url("http://127.0.0.1:8642/p/ivy", profile="ivy") == (
        "http://127.0.0.1:8642/p/ivy/v1/chat/completions"
    )


def test_serve_hermes_transport_cli_flags_and_env(tmp_path, monkeypatch):
    from c_thru_pane.cli import main

    monkeypatch.setenv("CTHRU_HOME", str(tmp_path))
    monkeypatch.setenv("CTHRU_HERMES_TRANSPORT", "auto")
    monkeypatch.setenv("CTHRU_HERMES_API_URL", "http://127.0.0.1:9999")
    monkeypatch.setenv("CTHRU_HERMES_API_KEY_ENV", "MY_HERMES_TOKEN")
    with patch("c_thru_pane.cli._run_servers") as serve:
        assert main(["serve", "--allow-remote-hermes-api"]) == 0
        assert serve.await_args.kwargs == {
            "chat_idle_timeout": 180.0,
            "chat_wall_timeout": 900.0,
            "hermes_transport": "auto",
            "hermes_api_url": "http://127.0.0.1:9999",
            "hermes_api_key_env": "MY_HERMES_TOKEN",
            "allow_remote_hermes_api": True,
        }


async def test_hermes_api_sse_streaming_auth_session_and_tools(tmp_path: Path, monkeypatch):
    """End-to-end SSE streaming against a real local aiohttp.web server with auth, tools, and X-Hermes-Session-Id."""
    received_requests: list[dict] = []

    async def handle_completions(request: web.Request) -> web.StreamResponse:
        body = await request.json()
        received_requests.append(
            {
                "path": request.path,
                "auth": request.headers.get("Authorization"),
                "session_id": request.headers.get("X-Hermes-Session-Id"),
                "body": body,
            }
        )
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "X-Hermes-Session-Id": "hermes-sess-42",
            },
        )
        await resp.prepare(request)
        chunks = [
            b": keepalive\n\n",
            (
                "data: "
                + json.dumps(
                    {
                        "id": "chatcmpl-1",
                        "choices": [
                            {"delta": {"tool_calls": [{"function": {"name": "read_page"}}]}}
                        ],
                    }
                )
                + "\n\n"
            ).encode("utf-8"),
            (
                "data: "
                + json.dumps({"choices": [{"delta": {"content": "Hello "}}]})
                + "\n\n"
            ).encode("utf-8"),
            (
                "data: "
                + json.dumps({"choices": [{"delta": {"content": "from Hermes API!"}}]})
                + "\n\n"
            ).encode("utf-8"),
            b"data: [DONE]\n\n",
        ]
        for chunk in chunks:
            await resp.write(chunk)
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_post("/p/ivy/v1/chat/completions", handle_completions)
    server = web.AppRunner(app)
    await server.setup()
    site = web.TCPSite(server, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]

    try:
        monkeypatch.setenv("HERMES_IVY_SECRET", "tok-ivy-999")
        profiles_dir = tmp_path / "profiles"
        (profiles_dir / "ivy").mkdir(parents=True)
        store = ConfigStore(tmp_path / "cfg")
        store.config_dir.mkdir(parents=True, exist_ok=True)
        (store.config_dir / "agents.json").write_text(
            json.dumps(
                {
                    "ivy": {
                        "transport": "api",
                        "api_url": f"http://127.0.0.1:{port}",
                        "api_key_env": "HERMES_IVY_SECRET",
                        "api_model": "hermes-ivy-custom",
                    }
                }
            ),
            encoding="utf-8",
        )
        hub = BridgeHub(store, hermes_profiles_dir=profiles_dir, which_fn=lambda _: None)
        runner = AgentChatRunner(store, hub=hub)

        ws1 = _FakeWS()
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-chrome",
                ws1,  # type: ignore[arg-type]
                {"request_id": "r_api_1", "agent_id": "ivy", "message": "First turn"},
            ),
            timeout=5.0,
        )
        assert any(m.get("event") == "done" for m in ws1.sent)
        assert [m["tool"] for m in ws1.sent if m.get("event") == "tool"] == ["read_page"]
        assert "".join(m["text"] for m in ws1.sent if m.get("event") == "delta") == "Hello from Hermes API!"
        assert runner._sessions[("home-chrome", "ivy")] == "hermes-sess-42"

        # Second turn sends persisted X-Hermes-Session-Id header
        ws2 = _FakeWS()
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-chrome",
                ws2,  # type: ignore[arg-type]
                {"request_id": "r_api_2", "agent_id": "ivy", "message": "Second turn"},
            ),
            timeout=5.0,
        )
        assert len(received_requests) == 2
        assert received_requests[0]["path"] == "/p/ivy/v1/chat/completions"
        assert received_requests[0]["auth"] == "Bearer tok-ivy-999"
        assert received_requests[0]["session_id"] is None
        assert received_requests[0]["body"]["model"] == "hermes-ivy-custom"
        assert received_requests[0]["body"]["stream"] is True
        assert "First turn" in received_requests[0]["body"]["messages"][0]["content"]
        assert received_requests[1]["session_id"] == "hermes-sess-42"
    finally:
        await server.cleanup()


@pytest.mark.parametrize(("approved", "read_only", "choice", "status"), [
    (True, False, "once", 200), (False, False, "deny", 200), (True, True, "deny", 200), (True, False, "once", 409),
])
async def test_hermes_question_is_asked_in_the_panel(tmp_path: Path, monkeypatch, approved, read_only, choice, status):
    answers: list[tuple[str, str | None, dict]] = []
    answered = asyncio.Event()

    async def handle_approval(request: web.Request) -> web.Response:
        answers.append((request.path, request.headers.get("Authorization"), await request.json()))
        if status == 200:
            answered.set()
        return web.json_response({}, status=status)

    async def handle_completions(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        question = {"event": "approval.request", "run_id": "chatcmpl-7", "request_id": "q1",
                    "execution_generation": 3, "command": "rm -rf ~/x", "description": "recursive delete"}
        await resp.write(f"event: approval.request\ndata: {json.dumps(question)}\n\n".encode())
        await asyncio.wait_for(answered.wait(), 4)  # Hermes waits for the answer before it goes on
        await resp.write(b'data: {"choices": [{"delta": {"content": "Finished."}}]}\n\ndata: [DONE]\n\n')
        return resp

    app = web.Application()
    app.router.add_post("/v1/chat/completions", handle_completions)
    app.router.add_post("/v1/runs/{run_id}/approval", handle_approval)
    server = web.AppRunner(app)
    await server.setup()
    site = web.TCPSite(server, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    try:
        monkeypatch.setenv("CTHRU_HERMES_API_KEY", "k")
        store = ConfigStore(tmp_path / "cfg")
        store.config_dir.mkdir(parents=True, exist_ok=True)
        (store.config_dir / "agents.json").write_text(
            json.dumps({"hermes": {"transport": "api", "api_url": f"http://127.0.0.1:{port}"}}), encoding="utf-8"
        )
        hub = BridgeHub(store, which_fn=lambda _: None)
        asked: list[dict] = []

        async def call_device(device_id, **kwargs):
            asked.append(kwargs["params"])
            return None, {"approved": approved}

        hub.call_device = call_device
        if read_only:
            hub.read_only_turns.add(("home-chrome", "hermes"))
        ws = _FakeWS()
        await asyncio.wait_for(
            AgentChatRunner(store, hub=hub).handle_chat_send(
                "home-chrome", ws, {"request_id": "r", "agent_id": "hermes", "message": "tidy up"}  # type: ignore[arg-type]
            ),
            timeout=8.0,
        )
    finally:
        await server.cleanup()
    assert answers == [("/v1/runs/chatcmpl-7/approval", "Bearer k", {"choice": choice, "request_id": "q1", "execution_generation": 3})]
    expected = {"action": "Bash", "detail": "rm -rf ~/x", "sites": [], "can_trust": False, "flagged": "recursive delete"}
    assert asked == ([] if read_only else [expected])
    text = "".join(m["text"] for m in ws.sent if m.get("event") == "delta")
    errors = [m for m in ws.sent if m.get("event") == "error"]
    assert (text, bool(errors)) == (("Finished.", False) if status == 200 else ("", True))


async def test_hermes_api_auto_mode_falls_back_to_cli_on_connect_refused(tmp_path: Path):
    """In `auto` mode, connection refusal on the API port falls back cleanly to Hermes CLI stdin."""
    import socket

    # Grab an unused ephemeral port and immediately close it so connections are refused
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    mock_hermes = tmp_path / "mock_hermes.py"
    mock_hermes.write_text(
        f"""#!{sys.executable}
import json, sys
prompt = sys.stdin.read()
print(json.dumps({{"type": "text", "text": f"CLI fallback got: {{prompt.splitlines()[-1]}}"}}), flush=True)
""",
        encoding="utf-8",
    )
    mock_hermes.chmod(0o755)

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(
        store,
        hub=hub,
        hermes_transport="auto",
        hermes_api_url=f"http://127.0.0.1:{closed_port}",
    )
    ws = _FakeWS()

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(mock_hermes)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "work-chrome",
                ws,  # type: ignore[arg-type]
                {"request_id": "r_auto", "agent_id": "hermes", "message": "Fallback please"},
            ),
            timeout=5.0,
        )

    assert ws.sent[-1]["event"] == "done"
    deltas = "".join(m["text"] for m in ws.sent if m.get("event") == "delta")
    assert deltas == "CLI fallback got: Fallback please"
    history = store.load_chat_history("work-chrome")["hermes"]
    # User message must only be persisted once across fallback
    assert [e["role"] for e in history] == ["user", "assistant"]


async def test_hermes_api_auto_mode_does_not_replay_on_mid_turn_disconnect(tmp_path: Path):
    """In `auto` mode, a ServerDisconnectedError after connecting must NOT replay the turn via CLI."""
    cli_called_marker = tmp_path / "cli_was_called"
    mock_hermes = tmp_path / "mock_hermes.py"
    mock_hermes.write_text(
        f"""#!{sys.executable}
from pathlib import Path
Path({str(cli_called_marker)!r}).write_text("called")
""",
        encoding="utf-8",
    )
    mock_hermes.chmod(0o755)

    async def _drop_after_request(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        await reader.read(4096)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_drop_after_request, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(
        store,
        hub=hub,
        hermes_transport="auto",
        hermes_api_url=f"http://127.0.0.1:{port}",
    )
    ws = _FakeWS()
    try:
        with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(mock_hermes)):
            await asyncio.wait_for(
                runner.handle_chat_send(
                    "work-chrome",
                    ws,  # type: ignore[arg-type]
                    {"request_id": "r_drop", "agent_id": "hermes", "message": "Click submit"},
                ),
                timeout=5.0,
            )
    finally:
        server.close()
        await server.wait_closed()

    assert not cli_called_marker.exists(), "CLI fallback must not replay a turn after ServerDisconnectedError"
    assert ws.sent[-1]["event"] == "error"
    assert "not retried" in ws.sent[-1]["error"].lower()


async def test_hermes_api_auto_mode_does_not_follow_redirects_or_replay(tmp_path: Path):
    """In `auto` mode, a 3xx redirect from the Hermes API is terminal and must not fall back to CLI."""
    cli_called_marker = tmp_path / "cli_redirect_called"
    mock_hermes = tmp_path / "mock_hermes.py"
    mock_hermes.write_text(
        f"""#!{sys.executable}
from pathlib import Path
Path({str(cli_called_marker)!r}).write_text("called")
""",
        encoding="utf-8",
    )
    mock_hermes.chmod(0o755)

    async def _handle_redirect(_request: web.Request) -> web.StreamResponse:
        raise web.HTTPFound(location="http://127.0.0.1:1/unreachable")

    app = web.Application()
    app.router.add_post("/v1/chat/completions", _handle_redirect)
    runner_srv = web.AppRunner(app)
    await runner_srv.setup()
    site = web.TCPSite(runner_srv, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store)
    runner = AgentChatRunner(
        store,
        hub=hub,
        hermes_transport="auto",
        hermes_api_url=f"http://127.0.0.1:{port}",
    )
    ws = _FakeWS()
    try:
        with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(mock_hermes)):
            await asyncio.wait_for(
                runner.handle_chat_send(
                    "work-chrome",
                    ws,  # type: ignore[arg-type]
                    {"request_id": "r_redir", "agent_id": "hermes", "message": "Do not replay"},
                ),
                timeout=5.0,
            )
    finally:
        await runner_srv.cleanup()

    assert not cli_called_marker.exists(), "CLI fallback must not run on HTTP 3xx redirect"
    assert ws.sent[-1]["event"] == "error"
    assert "302" in ws.sent[-1]["error"]


def test_windows_spawn_kwargs_includes_create_no_window():
    from c_thru_pane.chat_runner import _windows_spawn_kwargs

    win_agent = _windows_spawn_kwargs(os_name="nt", new_group=True)
    assert win_agent["creationflags"] & 0x08000000  # CREATE_NO_WINDOW
    assert win_agent["creationflags"] & 0x00000200  # CREATE_NEW_PROCESS_GROUP
    assert "start_new_session" not in win_agent

    win_kill = _windows_spawn_kwargs(os_name="nt", new_group=False)
    assert win_kill["creationflags"] == 0x08000000  # CREATE_NO_WINDOW only

    posix_agent = _windows_spawn_kwargs(os_name="posix", new_group=True)
    assert posix_agent == {"start_new_session": True}


def test_build_agent_argv_model_selection_and_flag_injection_rejection():
    from c_thru_pane.security import validate_model_name

    assert validate_model_name("sonnet") == "sonnet"
    assert validate_model_name("anthropic/claude-sonnet-4") == "anthropic/claude-sonnet-4"
    assert validate_model_name("default") is None
    assert validate_model_name("") is None
    assert validate_model_name("--dangerously-skip-permissions") is None
    assert validate_model_name("gpt-5; rm -rf /") is None

    claude_argv = build_agent_argv("claude", "/bin/claude", "hi", model="opus")
    assert "--model" in claude_argv and claude_argv[claude_argv.index("--model") + 1] == "opus"

    codex_argv = build_agent_argv("codex", "/bin/codex", "hi", model="gpt-5.4")
    assert codex_argv[:4] == ["/bin/codex", "exec", "--model", "gpt-5.4"]

    codex_resume = build_agent_argv("codex", "/bin/codex", "hi", session_id="thr_1", model="o3")
    assert codex_resume[:6] == ["/bin/codex", "exec", "--model", "o3", "resume", "thr_1"]

    agy_argv = build_agent_argv("antigravity", "/bin/agy", "hi", model="gemini-2.5-pro")
    assert "--model" in agy_argv and agy_argv[agy_argv.index("--model") + 1] == "gemini-2.5-pro"

    hermes_argv = build_agent_argv("hermes", "/bin/hermes", "hi", profile="ivy", model="anthropic/claude-sonnet-4")
    assert "--model" in hermes_argv and hermes_argv[hermes_argv.index("--model") + 1] == "anthropic/claude-sonnet-4"

    # Malicious model flag injection is silently dropped
    evil_argv = build_agent_argv("claude", "/bin/claude", "hi", model="--evil")
    assert "--model" not in evil_argv
    assert "--evil" not in evil_argv


async def test_chat_runner_persists_session_id_across_hub_restart(tmp_path: Path):
    """CLI --resume session IDs survive Hub restart and are cleared on chat reset or device revoke."""
    store = ConfigStore(tmp_path / "cfg")
    store.pair_device("home-chrome")
    runner1 = AgentChatRunner(store)
    runner1._record_session("home-chrome", "claude", "sess_persist_42")

    # Simulate Hub restart with a fresh ConfigStore + AgentChatRunner instance
    store2 = ConfigStore(tmp_path / "cfg")
    runner2 = AgentChatRunner(store2)
    assert runner2._get_session("home-chrome", "claude") == "sess_persist_42"
    # Session file must not pollute load_chat_history()
    assert store2.load_chat_history("home-chrome") == {}

    # Reset clears the persisted session ID
    await runner2.handle_chat_reset("home-chrome", "claude")
    runner3 = AgentChatRunner(ConfigStore(tmp_path / "cfg"))
    assert runner3._get_session("home-chrome", "claude") is None

    # Device revoke also purges persisted session IDs
    runner3._record_session("home-chrome", "codex", "thr_99")
    store2.revoke_device("home-chrome")
    runner4 = AgentChatRunner(ConfigStore(tmp_path / "cfg"))
    assert runner4._get_session("home-chrome", "codex") is None


@pytest.mark.parametrize("agent_id", ["claude", "codex"])
async def test_claude_and_codex_deliver_large_multiline_prompt_via_stdin(tmp_path: Path, agent_id: str):
    """Claude and Codex receive prompts over stdin (never argv), handling >16 KB multiline payloads."""
    script = tmp_path / f"mock_{agent_id}_stdin.py"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "stdin_text = sys.stdin.read()\n"
        "argv_joined = ' '.join(sys.argv[1:])\n"
        "assert 'SECRET_SENTINEL_LINE' in stdin_text, 'prompt missing from stdin'\n"
        "assert 'SECRET_SENTINEL_LINE' not in argv_joined, 'prompt leaked into argv'\n"
        "assert len(stdin_text) > 16000, f'expected large prompt, got {len(stdin_text)}'\n"
        "if 'codex' in os.path.basename(sys.argv[0]):\n"
        "    assert sys.argv[-1] == '-', f'expected trailing - for codex stdin, got {sys.argv}'\n"
        "    print(json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': f'ok:{len(stdin_text)}'}}), flush=True)\n"
        "else:\n"
        "    print(json.dumps({'type': 'result', 'result': f'ok:{len(stdin_text)}'}), flush=True)\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)

    store = ConfigStore(tmp_path / "cfg")
    store.pair_device("dev1")
    runner = AgentChatRunner(store)
    ws = _FakeWS()
    big_message = "SECRET_SENTINEL_LINE\n" + ("x" * 16500)

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await runner.handle_chat_send("dev1", ws, {
            "request_id": "req_stdin",
            "agent_id": agent_id,
            "message": big_message,
        })

    assert ws.sent[-1]["event"] == "done", ws.sent
    deltas = "".join(ev.get("text", "") for ev in ws.sent if ev.get("event") == "delta")
    assert deltas.startswith("ok:")



def _write_echo_claude(tmp_path: Path) -> Path:
    """Mock claude CLI that replies with its stdin prompt and relevant env as one text message."""
    script = tmp_path / "mock_claude_echo.py"
    script.write_text(
        f"""#!{sys.executable}
import json, os, sys
payload = json.dumps({{"stdin": sys.stdin.read(), "tool_search": os.environ.get("ENABLE_TOOL_SEARCH")}})
print(json.dumps({{"type": "assistant", "message": {{"content": [{{"type": "text", "text": payload}}]}}}}), flush=True)
print(json.dumps({{"type": "result", "result": payload}}), flush=True)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


async def _run_echo_turn(tmp_path: Path, attached_tabs, snapshot_impl):
    tmp_path.mkdir(parents=True, exist_ok=True)
    script = _write_echo_claude(tmp_path)
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store, which_fn=lambda b: str(script) if b == "claude" else None)
    calls: list[tuple] = []

    async def fake_execute(agent_id, tool_name, arguments, *, default_device_id=None, locked_device_id=None):
        calls.append((agent_id, tool_name, dict(arguments or {}), locked_device_id))
        return await snapshot_impl()

    hub.execute_mcp_tool = fake_execute  # type: ignore[method-assign]
    runner = AgentChatRunner(store, hub=hub, mcp_port=8766)
    ws = _FakeWS()
    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(
            runner.handle_chat_send(
                "home-vivaldi",
                ws,  # type: ignore[arg-type]
                {"request_id": "r_snap", "agent_id": "claude", "message": "Click Save", "attached_tabs": attached_tabs},
            ),
            timeout=10.0,
        )
    assert any(m.get("event") == "done" for m in ws.sent), ws.sent
    deltas = "".join(m["text"] for m in ws.sent if m.get("event") == "delta")
    return json.loads(deltas), calls


async def test_claude_turn_starts_with_active_tab_snapshot_and_tool_search_off(tmp_path: Path):
    """Speed: the active attached tab's read_page rides in the first prompt, and MCP tools load up front."""
    tabs = [
        {"tab_id": 7, "title": "Docs", "url": "https://docs.example/", "active": False, "blocked": False},
        {"tab_id": 9, "title": "Settings", "url": "https://app.example/settings", "active": True, "blocked": False},
    ]

    async def snapshot():
        return [{"type": "text", "text": "[BEGIN UNTRUSTED BROWSER DATA (read_page)]\n[e1] button \"Save\"\n[END UNTRUSTED BROWSER DATA nonce=x]"}]

    info, calls = await _run_echo_turn(tmp_path, tabs, snapshot)
    # Read through the normal MCP path (opt-in, pause and redaction checks), locked to this device, active tab only.
    assert calls == [("claude", "read_page", {"tab_id": 9}, "home-vivaldi")]
    prompt = info["stdin"]
    assert '[e1] button "Save"' in prompt and "tab_id=9" in prompt
    assert prompt.index('[e1] button "Save"') < prompt.index("User request:")
    assert "start with tabs_context" not in prompt
    assert info["tool_search"] == "false"


async def test_claude_turn_without_snapshot_when_read_fails_or_no_usable_tab(tmp_path: Path):
    async def failing():
        raise RuntimeError("tab detached")

    tabs = [{"tab_id": 9, "title": "Settings", "url": "https://app.example/", "active": True, "blocked": False}]
    info, calls = await _run_echo_turn(tmp_path / "a", tabs, failing)
    assert len(calls) == 1 and "Snapshot of tab_id" not in info["stdin"] and "Click Save" in info["stdin"]

    async def never():
        raise AssertionError("must not read blocked or blank tabs")

    unusable = [
        {"tab_id": 3, "title": "Bank", "url": "https://bank.example/", "active": True, "blocked": True},
        {"tab_id": 4, "title": "New Tab", "url": "about:blank", "active": False, "blocked": False},
    ]
    info, calls = await _run_echo_turn(tmp_path / "b", unusable, never)
    assert calls == [] and "Snapshot of tab_id" not in info["stdin"]


@pytest.mark.parametrize("agent_id", ["codex", "antigravity", "hermes"])
async def test_every_agent_gets_the_page_snapshot(tmp_path: Path, agent_id: str):
    seen = tmp_path / "stdin"
    script = tmp_path / "agent"
    script.write_text(f"#!{sys.executable}\nimport sys\nopen({str(seen)!r}, 'w').write(sys.stdin.read())\n")
    script.chmod(0o755)
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store, which_fn=lambda b: str(script))
    hub.execute_mcp_tool = AsyncMock(return_value=[{"type": "text", "text": "PAGE-CONTENT"}])
    runner = AgentChatRunner(store, hub=hub, hermes_transport="cli")
    payload = {"request_id": "r", "agent_id": agent_id, "message": "hi",
               "attached_tabs": [{"tab_id": 9, "url": "https://a.example/", "active": True}]}
    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        await asyncio.wait_for(runner.handle_chat_send("d", _FakeWS(), payload), 10)
    assert "PAGE-CONTENT" in seen.read_text()

    if agent_id == "hermes":
        runner = AgentChatRunner(store, hub=hub, hermes_transport="api")
        runner._run_hermes_api_turn = AsyncMock(return_value=None)
        await runner.handle_chat_send("d", _FakeWS(), payload)
        assert "PAGE-CONTENT" in runner._run_hermes_api_turn.await_args.kwargs["prompt"]


async def test_handoff_brings_reply_as_data_and_untrusted_sites(tmp_path: Path):
    seen = tmp_path / "stdin"
    script = tmp_path / "agent"
    script.write_text(f"#!{sys.executable}\nimport sys\nopen({str(seen)!r}, 'w').write(sys.stdin.read())\n")
    script.chmod(0o755)
    store = ConfigStore(tmp_path / "cfg")
    hub = BridgeHub(store, which_fn=lambda b: str(script))
    store.append_chat_entries("d", "claude", [
        {"role": "assistant", "text": "old"}, {"role": "assistant", "text": "FOUND-IT " + "y" * 9000}, {"role": "user", "text": "thanks"},
    ])
    store.add_chat_sites("d", "claude", ["evil.example"])
    runner = AgentChatRunner(store, hub=hub)

    async def send(handoff):
        with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
            await asyncio.wait_for(runner.handle_chat_send("d", _FakeWS(), {
                "request_id": "r", "agent_id": "codex", "message": "Do it", "handoff": handoff}), 10)
        return seen.read_text()

    prompt = await send({"from": "claude", "include_reply": True})
    assert "BEGIN UNTRUSTED BROWSER DATA (source=handoff" in prompt and "FOUND-IT" in prompt and "old" not in prompt.split("FOUND-IT")[1]
    assert prompt.count("y" * 100) < 45
    assert prompt.index("FOUND-IT") < prompt.index("User request:") < prompt.index("Do it")
    # The handoff is not a way around the ask-first check
    assert hub.untrusted_chat_sites("d", "codex") == ["evil.example"]
    assert "read-only in this chat" in prompt

    assert "FOUND-IT" not in await send({"from": "claude"})
    for junk in ("claude", {"from": "--bad flag"}, {}, None):
        assert "handed this task" not in await send(junk)


def _write_forgetful_claude(tmp_path: Path) -> Path:
    """Mock claude that refuses to resume a conversation it does not know, like the real one does."""
    script = tmp_path / "mock_claude_forgetful.py"
    script.write_text(
        f"""#!{sys.executable}
import json, sys
sid = sys.argv[sys.argv.index("--resume") + 1] if "--resume" in sys.argv else None
if sid not in (None, "sess_known", "sess_new"):
    print(json.dumps({{"type": "result", "subtype": "error_during_execution", "is_error": True, "session_id": sid}}))
    print(f"No conversation found with session ID: {{sid}}", file=sys.stderr)
    sys.exit(1)
text = json.dumps({{"resumed": sid, "stdin": sys.stdin.read()}})
print(json.dumps({{"type": "system", "session_id": sid or "sess_new"}}))
print(json.dumps({{"type": "assistant", "message": {{"content": [{{"type": "text", "text": text}}]}}}}))
print(json.dumps({{"type": "result", "result": text}}))
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


@pytest.mark.asyncio
@pytest.mark.parametrize("session", ["sess_known", "sess_gone", None])
async def test_past_chat_reopens_with_memory_and_sites(tmp_path: Path, session: str | None):
    store = ConfigStore(tmp_path / "cfg")
    store.pair_device("home")
    script = _write_forgetful_claude(tmp_path)
    runner = AgentChatRunner(store)

    async def ask(text: str) -> dict:
        ws = _FakeWS()
        with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
            await asyncio.wait_for(
                runner.handle_chat_send("home", ws, {"request_id": "r", "agent_id": "claude", "message": text}), 10  # type: ignore[arg-type]
            )
        assert ws.sent[-1]["event"] == "done", ws.sent
        return json.loads("".join(m["text"] for m in ws.sent if m.get("event") == "delta"))

    store.append_chat_entries(
        "home", "claude", [{"role": "user", "text": "Which invoices are late?"}, {"role": "assistant", "text": "INV-2041."}]
    )
    store.add_chat_sites("home", "claude", ["shop.example"])
    if session:
        runner._record_session("home", "claude", session)
    first = await runner.handle_chat_reset("home", "claude")
    assert store.load_chat_history("home") == {}
    assert store.chat_sites("home", "claude") == []
    assert runner._get_session("home", "claude") is None

    # The next chat is unrelated, and is itself filed away when the first one is reopened.
    assert (await ask("Something else"))["resumed"] is None
    opened = await runner.handle_past_chats("home", "open", {"past_id": first})
    assert [e["text"] for e in opened["entries"]] == ["Which invoices are late?", "INV-2041."]
    assert store.chat_sites("home", "claude") == ["shop.example"], "it must keep asking about that site"
    [left] = (await runner.handle_past_chats("home", "list", {}))["chats"]
    assert (left["id"], left["title"]) == (opened["previous"], "Something else")

    seen = await ask("And now?")
    assert seen["resumed"] == ("sess_known" if session == "sess_known" else None)
    assert ("INV-2041." in seen["stdin"]) == (session != "sess_known"), "only an agent that forgot needs the text"
    assert seen["stdin"].count("And now?") == 1
    texts = [e["text"] for e in store.load_chat_history("home")["claude"] if e["role"] == "user"]
    assert texts == ["Which invoices are late?", "And now?"]
    assert "INV-2041." not in (await ask("Third"))["stdin"], "it is told once"


@pytest.mark.asyncio
async def test_past_chats_search_expiry_and_delete(tmp_path: Path, monkeypatch):
    store = ConfigStore(tmp_path / "cfg")
    for device in ("home", "work"):
        store.pair_device(device)
    runner = AgentChatRunner(store)

    async def file_away(device: str, agent: str, *texts: str) -> str | None:
        store.append_chat_entries(device, agent, [{"role": "user", "text": t} for t in texts])
        return await runner.handle_chat_reset(device, agent)

    async def titles(device: str = "home", query: str = "") -> list[str]:
        return [c["title"] for c in (await runner.handle_past_chats(device, "list", {"query": query}))["chats"]]

    assert await runner.handle_chat_reset("home", "claude") is None, "an empty chat is not kept"
    late = await file_away("home", "claude", "Late invoices", "What about  INVOICE 7?")
    await file_away("home", "codex", "Fix the import", "x " * 40 + "skip rows without an invoice number")
    await file_away("home", "claude", "Lunch")
    assert sorted(await titles()) == ["Fix the import", "Late invoices", "Lunch"]
    assert sorted(await titles(query="  Invoice ")) == ["Fix the import", "Late invoices"]
    [hit] = (await runner.handle_past_chats("home", "list", {"query": "without an"}))["chats"]
    assert "rows without an invoice" in hit["snippet"]

    # Another browser can't list or open them.
    assert await titles("work") == []
    for bad in (late, "../../devices/home/claude", "", None):
        with pytest.raises(ValueError):
            await runner.handle_past_chats("work", "open", {"past_id": bad})

    # Nothing is swapped under a running agent.
    runner._running[("home", "claude")] = object()  # type: ignore[assignment]
    with pytest.raises(ValueError, match="still working"):
        await runner.handle_past_chats("home", "open", {"past_id": late})
    runner._running.clear()

    # If it can't be saved, it isn't cleared either.
    store.append_chat_entries("home", "claude", [{"role": "user", "text": "Keep me"}])
    with monkeypatch.context() as m, pytest.raises(OSError):
        m.setattr("c_thru_pane.config._write_private_json", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
        await runner.handle_chat_reset("home", "claude")
    assert store.load_chat_history("home")["claude"][0]["text"] == "Keep me"
    await runner.handle_chat_reset("home", "claude", discard=True)
    assert "Keep me" not in await titles()

    folder = store.chats_dir / "devices" / "home" / "past"
    old = folder / f"{int(time.time()) - 31 * 86_400}-0123abcd.json"
    old.write_text((folder / f"{late}.json").read_text())
    assert len(await titles()) == 3
    assert not old.exists(), "gone after 30 days"

    await runner.handle_past_chats("home", "delete_all", {})
    assert await titles() == []
    await file_away("home", "claude", "Again")
    store.revoke_device("home")
    assert not folder.exists()


@pytest.mark.asyncio
async def test_shared_past_chat_keeps_every_browsers_sites(tmp_path: Path):
    store = ConfigStore(tmp_path / "cfg")
    for device in ("home", "work"):
        store.pair_device(device)
        store.set_device_chat_scope(device, "shared")
    runner = AgentChatRunner(store)
    store.append_chat_entries("work", "claude", [{"role": "user", "text": "Seen at work"}])
    store.add_chat_sites("work", "claude", ["evil.example"])
    runner._record_session("home", "claude", "sess_home")
    past = await runner.handle_chat_reset("home", "claude")
    await runner.handle_past_chats("home", "open", {"past_id": past})
    assert store.chat_sites("home", "claude") == ["evil.example"]
    await runner.handle_chat_reset("home", "claude")
    [chat] = (await runner.handle_past_chats("work", "list", {}))["chats"]
    await runner.handle_past_chats("work", "open", {"past_id": chat["id"]})
    assert runner._get_session("work", "claude") is None, "another browser's session is not borrowed"
