"""Asking first: side-panel agents' own tools in chats that involve untrusted sites, plus the activity log."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from c_thru_pane import cli, permission_hook
from c_thru_pane.activity import MAX_BYTES, activity_path, read_activity
from c_thru_pane.chat_runner import build_agent_argv, write_antigravity_hooks, write_permission_hook_settings
from c_thru_pane.config import ConfigStore
from c_thru_pane.hub import AGY_TOOL_DOCS, BridgeHub, HubError, describe_tool_use, is_harmless_tool
from c_thru_pane.mcp_server import build_mcp_app


def _hub(tmp_path: Path, url: str = "https://shop.example/x") -> BridgeHub:
    store = ConfigStore(config_dir=tmp_path / "cfg")
    store.pair_device("d")
    hub = BridgeHub(store)
    hub.devices["d"] = SimpleNamespace(
        device_id="d", attached_tabs={"claude": [{"tab_id": 1, "url": url}]}, ws=SimpleNamespace(send_str=AsyncMock())
    )
    hub.call_device = AsyncMock(return_value=(hub.devices["d"], {"approved": True}))
    return hub


async def _bash(hub: BridgeHub, command: str = "ls") -> str:
    return (await hub.review_tool_use("claude", "d", "Bash", {"command": command}, None))[0]


async def test_asks_only_when_an_untrusted_site_is_involved(tmp_path: Path) -> None:
    hub = _hub(tmp_path)
    assert await _bash(hub, "rm -rf ~/x") == "allow"
    params = hub.call_device.await_args.kwargs["params"]
    assert params == {"action": "Bash", "detail": "rm -rf ~/x", "sites": ["shop.example"], "can_trust": True}

    # The site stays in the chat's memory after its tab is gone, and after a Hub restart
    hub.devices["d"].attached_tabs = {}
    hub.call_device.return_value = (None, {"approved": False})
    assert await _bash(hub) == "deny"
    assert hub.untrusted_chat_sites("d", "claude") == ["shop.example"]
    assert BridgeHub(ConfigStore(config_dir=tmp_path / "cfg")).untrusted_chat_sites("d", "claude") == ["shop.example"]

    # Another agent's chat is not affected; a new chat starts clean
    assert hub.untrusted_chat_sites("d", "codex") == []
    hub.store.clear_chat_sites("d", "claude")
    hub.call_device.reset_mock()
    assert await _bash(hub) == "pass"
    hub.call_device.assert_not_awaited()


async def test_trust_is_remembered_exact_and_never_for_sites_full_of_strangers(tmp_path: Path) -> None:
    hub = _hub(tmp_path)
    hub.call_device.return_value = (None, {"approved": True, "trust_sites": True})
    assert await _bash(hub) == "allow"
    assert await _bash(hub) == "pass"
    hub.devices["d"].attached_tabs["claude"][0]["url"] = "https://evil.shop.example/"
    assert hub.untrusted_chat_sites("d", "claude") == []
    hub.call_device.return_value = (None, {"approved": False, "trust_sites": True})
    assert await _bash(hub) == "deny"  # subdomains are separate, and a denial never trusts
    assert list(hub.store.list_trusted_sites()) == ["shop.example"]

    for url in ("https://mail.google.com/mail", "https://old.reddit.com/r/x", "file:///tmp/a.pdf"):
        hub.store.clear_chat_sites("d")
        hub.devices["d"].attached_tabs["claude"][0]["url"] = url
        hub.call_device.return_value = (None, {"approved": True, "trust_sites": True})
        assert await _bash(hub) == "allow"
        assert hub.call_device.await_args.kwargs["params"]["can_trust"] is False
    assert list(hub.store.list_trusted_sites()) == ["shop.example"]
    with pytest.raises(ValueError, match="always asks"):
        hub.store.set_site_trusted("www.x.com", True)


async def test_no_answer_or_unreadable_request_is_denied(tmp_path: Path) -> None:
    hub = _hub(tmp_path)
    hub.call_device.side_effect = HubError("Browser is offline")
    assert await _bash(hub) == "deny"
    hub.call_device.side_effect = None
    for answer in ({}, {"approved": "yes"}, {"approved": 1}):
        hub.call_device.return_value = (None, answer)
        assert await _bash(hub) == "deny"
    hub.call_device.reset_mock()
    assert await _bash(hub, "x" * 60_001) == "deny"
    hub.call_device.assert_not_awaited()


async def test_fetching_a_page_brings_its_site_into_the_chat(tmp_path: Path) -> None:
    hub = _hub(tmp_path, url="about:blank")
    fetch = {"url": "https://blog.example/post", "prompt": "summarise"}
    assert (await hub.review_tool_use("claude", "d", "WebFetch", fetch, None))[0] == "pass"
    assert await _bash(hub) == "allow"
    assert hub.call_device.await_args.kwargs["params"]["sites"] == ["blog.example"]


def test_only_reading_the_chats_own_folder_is_harmless(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "link").symlink_to("/etc")
    ok = [("Read", {"file_path": str(ws / "a")}), ("Read", {"file_path": "a"}), ("Grep", {"pattern": "x"}),
          ("Glob", {"pattern": "**/*.py"}), ("TodoWrite", {})]
    ask = [("Read", {"file_path": "/etc/passwd"}), ("Read", {"file_path": "../secret"}), ("Read", {"file_path": "~/x"}),
           ("Read", {"file_path": str(ws / "link/passwd")}), ("Glob", {"pattern": "../*"}), ("Glob", {"pattern": "/etc/*"}),
           ("Grep", {"pattern": "x", "path": "/home"}), ("Write", {"file_path": str(ws / "a")}), ("Bash", {}), ("New", {})]
    assert all(is_harmless_tool(t, i, ws) for t, i in ok)
    assert not any(is_harmless_tool(t, i, ws) for t, i in ask)
    assert not is_harmless_tool("Read", {"file_path": "a"}, None)


def test_hidden_characters_are_shown() -> None:
    assert describe_tool_use("Bash", {"command": "ls \u202e# safe\n\x1b[2K"}) == "ls \\u202e# safe\n\\u001b[2K"
    # Options beyond the command itself are never hidden from the user
    assert "dangerouslyDisableSandbox" in describe_tool_use("Bash", {"command": "ls", "dangerouslyDisableSandbox": True})


async def test_permission_endpoint_and_hook_script(tmp_path: Path) -> None:
    hub = _hub(tmp_path)
    bound, _ = hub.store.ensure_agent_mcp_token("claude")
    scoped = hub.issue_scoped_token("claude", "d")
    async with TestClient(TestServer(build_mcp_app(hub.store, hub, port=8766))) as client:
        host = {"Host": "127.0.0.1:8766"}
        body = {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/"}
        for token in ("", bound, "cts_wrong"):  # only the running turn's own token may ask
            res = await client.post("/internal/permission", json=body, headers={**host, "Authorization": f"Bearer {token}"})
            assert res.status == 401
        auth = {**host, "Authorization": f"Bearer {scoped}"}
        res = await client.post("/internal/permission", json=body, headers=auth)
        assert await res.json() == {"decision": "allow", "reason": "Approved by the user in the C-Thru side panel."}
        assert (await client.post("/internal/permission", json={"tool_name": 1}, headers=auth)).status == 400

        workspace = hub.store.ensure_workspace("d", "claude")
        read = {"tool_name": "Read", "tool_input": {"file_path": "notes.md"}, "cwd": str(workspace)}
        assert (await (await client.post("/internal/permission", json=read, headers=auth)).json())["decision"] == "pass"
        read["cwd"] = "/etc"  # after a `cd`, a relative path means another folder
        assert (await (await client.post("/internal/permission", json=read, headers=auth)).json())["decision"] == "allow"


@pytest.mark.parametrize("stdin", ["{}", "not json"])
@pytest.mark.parametrize("env", [{}, {"CTHRU_PERMISSION_URL": "http://127.0.0.1:9/x", "CTHRU_SCOPED_TOKEN": "t"}])
def test_hook_denies_when_it_cannot_ask(stdin: str, env: dict[str, str]) -> None:
    proc = subprocess.run(
        [sys.executable, "-I", permission_hook.__file__], input=stdin, env=env, capture_output=True, text=True, timeout=20
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_antigravity_tools(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "link").symlink_to("/etc")
    ok = [("read_file", {"Path": str(ws / "a")}), ("read_file", {"Path": str(AGY_TOOL_DOCS / "click.json")}),
          ("update_steps", {"steps": []}), ("call_mcp_tool", {"ServerName": "c-thru-pane", "ToolName": "click"})]
    ask = [("read_file", {"Path": "/etc/passwd"}), ("read_file", {"Path": str(ws / "link/passwd")}), ("read_file", {}),
           ("read_file", {"Path": str(AGY_TOOL_DOCS / "../../settings.json")}), ("run_command", {"CommandLine": "ls"}),
           ("write_file", {"Path": str(ws / "a")}), ("call_mcp_tool", {"ServerName": "other", "ToolName": "click"})]
    assert all(is_harmless_tool(t, i, ws) for t, i in ok)
    assert not any(is_harmless_tool(t, i, ws) for t, i in ask)
    assert not is_harmless_tool("read_file", {"Path": "a"}, None)
    command = {"CommandLine": "rm x", "WaitMsBeforeAsync": 5, "toolSummary": "Tidy up"}
    assert describe_tool_use("run_command", command) == "rm x"
    assert "BypassSandbox: true" in describe_tool_use("run_command", {**command, "BypassSandbox": True})


@pytest.mark.parametrize(("hub_says", "printed"), [
    ("allow", {"decision": "allow", "reason": "r"}), ("deny", {"decision": "deny", "reason": "r"}), ("pass", None),
])
async def test_antigravity_hook_speaks_its_format(hub_says: str, printed: dict[str, str] | None) -> None:
    seen: list[dict[str, object]] = []

    async def answer(request: web.Request) -> web.Response:
        seen.append(await request.json())
        return web.json_response({"decision": hub_says, "reason": "r"})

    app = web.Application()
    app.router.add_post("/p", answer)
    async with TestServer(app) as server:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-I", permission_hook.__file__, "antigravity",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            env={"CTHRU_PERMISSION_URL": str(server.make_url("/p")), "CTHRU_SCOPED_TOKEN": "t"},
        )
        call = {"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}, "cwd": "/w"}
        out, _ = await asyncio.wait_for(proc.communicate(json.dumps(call).encode()), 20)
    assert seen == [{"tool_name": "run_command", "tool_input": {"CommandLine": "ls"}, "cwd": "/w"}]
    assert (json.loads(out) if out else None) == printed


def test_antigravity_hook_denies_when_it_cannot_ask() -> None:
    proc = subprocess.run([sys.executable, "-I", permission_hook.__file__, "antigravity"], input="{}", env={},
                          capture_output=True, text=True, timeout=20)
    assert json.loads(proc.stdout)["decision"] == "deny"


def test_antigravity_hook_file_is_restored_every_turn(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / ".agents").symlink_to(elsewhere)
    path = write_antigravity_hooks(tmp_path)
    assert not list(elsewhere.iterdir())
    path.write_text("{}")
    [group] = json.loads(write_antigravity_hooks(tmp_path).read_text())["c-thru-pane"]["PreToolUse"]
    assert group["matcher"] == "*" and group["hooks"][0]["command"].endswith(' antigravity')
    assert group["hooks"][0]["timeout"] > 130
    assert "--no-server" in build_agent_argv("antigravity", "agy", "hi")


def test_agents_get_the_check(tmp_path: Path) -> None:
    settings = write_permission_hook_settings(tmp_path)
    hook = json.loads(settings.read_text())["hooks"]["PreToolUse"][0]
    assert "permission_hook.py" in hook["hooks"][0]["command"]
    assert hook["hooks"][0]["timeout"] > 130  # Claude ignores a hook that times out, so the script must give up first
    argv = build_agent_argv("claude", "claude", "hi", hook_settings=settings)
    assert argv[argv.index("--settings") + 1] == str(settings)
    codex = build_agent_argv("codex", "codex", "hi", session_id="s1", read_only=True)
    assert codex.index("--sandbox") < codex.index("resume") and "read-only" in codex
    assert "--sandbox" not in build_agent_argv("codex", "codex", "hi")


async def test_activity_log_survives_restart_redacts_and_rotates(tmp_path: Path, capsys, monkeypatch) -> None:
    hub = _hub(tmp_path)
    await _bash(hub, "curl -H 'Authorization: Bearer abc.def' https://x.example")
    path = activity_path(hub.store.config_dir)
    assert path.stat().st_mode & 0o777 == 0o600
    with path.open("a") as fh:
        fh.write('{"cut off')
    [entry] = [e for e in read_activity(hub.store.config_dir) if e["event"] == "agent_tool"]
    assert entry["decision"] == "approved" and "curl" in entry["detail"] and "abc.def" not in entry["detail"]

    monkeypatch.setenv("CTHRU_HOME", str(hub.store.config_dir))
    assert cli.main(["log", "--agent", "claude"]) == 0
    assert "agent_tool" in capsys.readouterr().out

    with path.open("a") as fh:
        fh.write("x" * MAX_BYTES + "\n")
    hub._audit("after_rotation")
    assert path.stat().st_size < 200
    assert [e["event"] for e in read_activity(hub.store.config_dir)][-1] == "after_rotation"


async def test_habits_count_days_of_the_tab_in_view_only(tmp_path: Path, monkeypatch) -> None:
    from datetime import date

    from c_thru_pane import config

    hub = _hub(tmp_path)
    day = "2026-12-01"
    monkeypatch.setattr(config, "date", SimpleNamespace(today=lambda: date.fromisoformat(day)))
    tabs = [
        {"url": "https://www.shop.example/secret-page?q=1", "active": True},
        {"url": "https://opened-by-agent.example/", "active": False},
        {"url": "file:///home/x", "active": True},
        "junk",
    ]
    for _ in range(3):
        await hub.record_habit("claude", tabs)
    assert hub.devices["d"].ws.send_str.await_count == 1  # nothing written or sent again the same day
    day = "2026-12-02"
    await hub.record_habit("claude", tabs)
    await hub.record_habit("codex", tabs)
    [(domain, entry)] = hub.store.list_site_habits().items()
    assert domain == "shop.example" and entry["days"] == 2 and entry["can_trust"] is True
    assert {a: e["days"] for a, e in entry["agents"].items()} == {"claude": 2, "codex": 1}
    assert "secret-page" not in hub.store.site_habits_path.read_text()
    assert hub.store.list_trusted_sites() == {}  # habits never grant trust
    hub.store.clear_site_habits()
    assert hub.store.list_site_habits() == {}

    monkeypatch.setattr(ConfigStore, "MAX_SITE_NOTES", 2)
    for i, dom in enumerate(("a.example", "b.example", "c.example")):
        day = f"2026-12-0{i + 3}"
        hub.store.record_site_use("claude", dom)
    assert sorted(hub.store.list_site_habits()) == ["b.example", "c.example"]
