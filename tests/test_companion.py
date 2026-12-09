"""Desktop pairing, wake protocol and graphical-session integration."""
import asyncio
import json
from unittest.mock import Mock

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from c_thru_pane import companion
from c_thru_pane.cli import main
from c_thru_pane.config import ConfigStore
from c_thru_pane.hub import BridgeHub, HubError
from c_thru_pane.mcp_server import build_mcp_app
from c_thru_pane.protocol import MCP_TOOLS_BY_NAME, validate_tool_arguments
from c_thru_pane.ws_gateway import build_ws_gateway_app


@pytest.fixture
async def bridge(tmp_path):
    store = ConfigStore(tmp_path / "hub")
    token, _ = store.ensure_agent_mcp_token("codex")
    _, device = store.pair_device("desktop")
    _, helper = store.pair_companion("login", "desktop", "My desktop")
    hub = BridgeHub(store)
    async with TestClient(TestServer(build_ws_gateway_app(store, hub))) as gateway:
        async with TestClient(TestServer(build_mcp_app(store, hub, port=8766))) as mcp:
            yield store, hub, gateway, mcp, device, helper, token


def auth(token, **kwargs):
    return {"type": "auth", "companion_id": "login", "token": token, "browsers": ["chrome"],
            "mode": "auto", "platform": "Linux", **kwargs}


async def rpc(mcp, token, name, **args):
    response = await mcp.post("/mcp?agent=codex", headers={"Host": "127.0.0.1:8766", "Authorization": f"Bearer {token}"},
                              json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": name, "arguments": args}})
    assert response.status == 200
    body = (await response.json())["result"]
    assert not body["isError"], body
    return json.loads(body["content"][0]["text"])


async def connect(gateway, token, **kwargs):
    ws = await gateway.ws_connect("/companion")
    await ws.send_json(auth(token, **kwargs))
    reply = await ws.receive_json(timeout=2)
    assert reply["type"] == "auth_ok"
    return ws


def test_state_compatibility_rotation_and_revoke(tmp_path):
    (tmp_path / "state.json").write_text('{"devices":{}}')
    store = ConfigStore(tmp_path)
    assert store.list_companions() == []
    rec, token = store.pair_companion("login", "browser")
    assert token.startswith("ctc_") and token not in store.state_path.read_text()
    other = ConfigStore(tmp_path)
    assert other.verify_companion("login", token).last_seen > 0
    assert not other.verify_mcp_token(token)
    _, rotated = other.pair_companion("login", "browser")
    assert not store.verify_companion("login", token)
    assert not store.record_companion_seen(rec)
    assert store.verify_companion("login", rotated)
    assert other.revoke_companion("login")
    assert store.verify_companion("login", rotated) is None
    assert store.list_companions()[0].revoked


async def test_websocket_role_isolation_and_shared_lockout(bridge):
    _, _, gateway, mcp, device, helper, token = bridge
    assert (await gateway.get("/companion?ToKeN=x")).status == 400
    assert (await gateway.get("/companion", headers={"Origin": "https://example.org"})).status == 403
    assert (await mcp.post("/mcp", headers={"Host": "127.0.0.1:8766", "Authorization": f"Bearer {helper}"})).status == 401
    for endpoint, frame in [
        ("/ws", {"type": "auth", "device_id": "desktop", "token": helper}),
        ("/companion", auth(device)), ("/companion", auth(token)),
        ("/companion", auth(helper, mode="bogus")), ("/companion", auth(helper, browsers="/bin/sh")),
    ]:
        async with gateway.ws_connect(endpoint) as ws:
            await ws.send_json(frame)
            assert (await ws.receive_json())["type"] == "auth_error"
    assert (await gateway.get("/ws")).status == 429


async def test_mcp_launch_and_extension_authentication(bridge):
    store, hub, gateway, mcp, device, helper, token = bridge
    ws = await connect(gateway, helper)
    try:
        listing = await rpc(mcp, token, "browsers_list")
        assert listing["browsers"] == []
        assert listing["companions"] == hub.status_snapshot()["companions"]
        assert listing["companions"][0]["device_id"] == "desktop"
        assert not listing["companions"][0]["browser_online"]
        scoped = hub.issue_scoped_token("codex", "other")
        assert (await rpc(mcp, scoped, "browsers_list"))["companions"] == []
        with pytest.raises(HubError, match="locked"):
            await hub.execute_mcp_tool("codex", "browser_wake", {"device_id": "desktop"}, locked_device_id="other")

        task = asyncio.create_task(rpc(mcp, token, "browser_wake", browser="chrome"))
        frame = await ws.receive_json(timeout=2)
        assert frame == {"type": "wake", "browser": "chrome", "agent_id": "codex", "request_id": frame["request_id"]}
        await ws.send_json({"type": "wake_ack", "request_id": frame["request_id"], "status": "accepted"})
        async with gateway.ws_connect("/ws") as browser:
            await browser.send_json({"type": "auth", "device_id": "desktop", "token": device})
            assert (await browser.receive_json())["type"] == "auth_ok"
            result = await asyncio.wait_for(task, 2)
            assert result["ok"] and result["launch_accepted"] and result["browser_online"]
            assert result["device_id"] == "desktop" and result["companion_id"] == "login"
            assert await rpc(mcp, token, "browser_wake", device_id="desktop") == {
                "ok": True, "already_connected": True, "device_id": "desktop",
                "launch_accepted": False, "browser_online": True}
            await ws.send_json({"type": "ping", "ts": 42})
            assert await ws.receive_json() == {"type": "pong", "ts": 42}

        assert store.revoke_companion("login")
        assert hub.list_companions() == []
        with pytest.raises(HubError, match="No matching"):
            await hub.wake_browser()
        await ws.send_json({"type": "ping"})
        assert (await ws.receive(timeout=2)).type == aiohttp.WSMsgType.CLOSE
    finally:
        await ws.close()


async def test_concurrent_wake_cooldown_timeout_and_ack_ownership(bridge):
    store, hub, gateway, _, _, helper, _ = bridge
    _, second = store.pair_companion("second", "elsewhere")
    ws = await connect(gateway, helper)
    other = await connect(gateway, second, companion_id="second")
    try:
        with pytest.raises(HubError, match="Multiple"):
            await hub.wake_browser()
        calls = [asyncio.create_task(hub.wake_browser(device_id="desktop", wait_seconds=.03)) for _ in range(2)]
        frame = await ws.receive_json(timeout=2)
        ack = {"type": "wake_ack", "request_id": frame["request_id"], "status": "accepted"}
        await other.send_json({**ack, "status": "denied"})
        await other.send_json({"type": "ping"})
        assert (await other.receive_json())["type"] == "pong"
        await ws.send_json({**ack, "request_id": "unrelated", "status": "error"})
        await ws.send_json(ack)
        for result in await asyncio.wait_for(asyncio.gather(*calls), 1):
            assert result["launch_accepted"] and not result["browser_online"]
            assert result["status"] == "browser_offline" and result["message"]
        assert (await hub.wake_browser(device_id="desktop"))["status"] == "cooldown"
        await ws.send_json({"type": "ping"})
        assert (await ws.receive_json())["type"] == "pong"
        assert not hub._online_waiters
    finally:
        await ws.close()
        await other.close()


async def test_real_desktop_client_ask_denial(bridge, monkeypatch):
    _, hub, gateway, mcp, _, helper, token = bridge
    monkeypatch.setattr(companion, "detect_browsers", lambda: {"chrome": ["/local/chrome"]})
    prompted = Mock(return_value=False)
    monkeypatch.setattr(companion, "confirm_launch", prompted)
    launched = Mock()
    monkeypatch.setattr(companion.subprocess, "Popen", launched)
    settings = companion.CompanionSettings(str(gateway.make_url("/companion").with_scheme("ws")), "login", helper)
    task = asyncio.create_task(companion.run_companion(settings))
    try:
        async with asyncio.timeout(2):
            while not hub.companions:
                await asyncio.sleep(.01)
        result = await rpc(mcp, token, "browser_wake")
        assert not result["launch_accepted"] and result["status"] == "denied"
        prompted.assert_called_once_with("chrome")
        launched.assert_not_called()
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def test_local_launch_policy_and_config(tmp_path, monkeypatch):
    monkeypatch.setenv("CTHRU_HOME", str(tmp_path))
    monkeypatch.setattr(companion, "detect_browsers", lambda: {"chrome": ["/local/chrome"]})
    monkeypatch.setattr(companion.platform, "system", lambda: "Linux")
    popen = Mock()
    monkeypatch.setattr(companion.subprocess, "Popen", popen)
    settings = companion.CompanionSettings("wss://hub", "login", "ctc_test", "chrome", "auto", "Profile 1")
    settings.save()
    assert (tmp_path / "companion.json").stat().st_mode & 0o777 == 0o600
    assert companion.CompanionSettings.load() == settings
    launcher = companion.DesktopLauncher(settings)
    frame = {"type": "wake", "request_id": "1", "agent_id": "agent", "browser": ""}
    for bad in ("--disable-web-security", "/tmp/program", "https://example.org", {}, ["chrome"]):
        assert await launcher.wake({**frame, "browser": bad}) == "error"
    for key in ("argv", "flags", "path", "url", "profile"):
        assert await launcher.wake({**frame, key: "remote"}) == "error"
    popen.assert_not_called()
    assert await launcher.wake(frame) == "accepted" and await launcher.wake(frame) == "denied"
    assert popen.call_args.args[0] == ["/local/chrome", "--profile-directory=Profile 1"]
    assert popen.call_args.kwargs["shell"] is False
    with pytest.raises(ValueError, match="profile"):
        companion.CompanionSettings.load(profile="../other")


@pytest.mark.parametrize("url", ["ws://example.org", "ws://localhost.example", "http://localhost",
                                 "wss://user:pw@hub", "wss://hub?token=secret", "ws://localhost@external"])
def test_tls_policy(url):
    with pytest.raises(ValueError):
        companion.validate_hub_url(url)


@pytest.mark.parametrize("base", ["ws://localhost:8765", "ws://127.0.0.1", "ws://[::1]", "wss://secure.example"])
def test_valid_endpoint(base):
    assert companion.validate_hub_url(base) == base + "/companion"


@pytest.mark.parametrize(("system", "expected"), [
    ("Linux", ["c-thru-companion.service", "WantedBy=graphical-session.target", "companion run"]),
    ("Darwin", ["com.cthrupane.companion.plist", "LimitLoadToSessionType", "Aqua", "ProgramArguments"]),
    ("Windows", [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "companion run"]),
])
def test_startup_dry_run(system, expected, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(companion.platform, "system", lambda: system)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert main(["companion", "install-startup", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert all(s in output for s in expected)
    assert not list(tmp_path.iterdir())


def test_wake_schema():
    assert MCP_TOOLS_BY_NAME["browser_wake"]["annotations"] == {
        "readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}
    for invalid in ({"wait_seconds": 2}, {"wait_seconds": 31}, {"wait_seconds": True},
                    {"browser": "file:///app"}, {"command": "chrome"}):
        assert not validate_tool_arguments("browser_wake", invalid)[0]


async def test_reconnect_and_replacement_fail_outstanding_wake(bridge):
    _, hub, gateway, _, _, helper, _ = bridge
    ws = await connect(gateway, helper)
    pending = asyncio.create_task(hub.wake_browser())
    await ws.receive_json(timeout=1)
    replacement = await connect(gateway, helper)
    try:
        result = await asyncio.wait_for(pending, 1)
        assert result["status"] == "disconnected" and not result["launch_accepted"]
        assert (await hub.wake_browser())["status"] == "cooldown"
        assert len(hub.list_companions()) == 1
    finally:
        await replacement.close()
        await ws.close()


async def test_desktop_redirect_never_sends_credentials(monkeypatch):
    from aiohttp import web

    redirected = asyncio.Event()
    target_hit = False

    async def target(request):
        nonlocal target_hit
        target_hit = True
        return web.Response()

    async def redirect(request):
        redirected.set()
        raise web.HTTPFound("/target")

    app = web.Application()
    app.router.add_get("/companion", redirect)
    app.router.add_get("/target", target)
    async with TestClient(TestServer(app)) as gateway:
        settings = companion.CompanionSettings(str(gateway.make_url("/").with_scheme("ws")), "login", "ctc_test")
        task = asyncio.create_task(companion.run_companion(settings))
        try:
            await asyncio.wait_for(redirected.wait(), 2)
            await asyncio.sleep(.05)
            assert not target_hit
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


async def test_desktop_reauthenticates_after_disconnect(bridge):
    _, hub, gateway, _, _, helper, _ = bridge
    settings = companion.CompanionSettings(str(gateway.make_url("/").with_scheme("ws")), "login", helper)
    task = asyncio.create_task(companion.run_companion(settings))
    try:
        async with asyncio.timeout(4):
            while not hub.companions:
                await asyncio.sleep(.01)
            first = hub.companions["login"]
            await first.ws.close()
            while hub.companions.get("login") in (None, first):
                await asyncio.sleep(.01)
            assert hub.list_companions()[0]["device_id"] == "desktop"
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.parametrize(("system", "relative"), [
    ("Windows", "Google/Chrome/Application/chrome.exe"),
    ("Darwin", "Applications/Google Chrome.app"),
    ("Linux", "google-chrome-stable"),
])
def test_local_browser_detection(tmp_path, monkeypatch, system, relative):
    monkeypatch.setattr(companion.platform, "system", lambda: system)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    installed = tmp_path / relative
    if system == "Darwin":
        installed.mkdir(parents=True)
    else:
        installed.parent.mkdir(parents=True, exist_ok=True)
        installed.touch(mode=0o700)
    argv = companion.detect_browsers()["chrome"]
    assert argv == (["/usr/bin/open", "-g", "-a", "Google Chrome"] if system == "Darwin" else [str(installed)])


def test_companion_cli_pair_run_save_list_revoke(tmp_path, monkeypatch, capsys):
    from unittest.mock import AsyncMock
    from c_thru_pane import cli

    monkeypatch.setenv("CTHRU_HOME", str(tmp_path))
    assert main(["companion", "pair", "login", "--device", "desktop", "--label", "Office"]) == 0
    token = capsys.readouterr().out.splitlines()[-1]
    assert token.startswith("ctc_")
    run = AsyncMock()
    monkeypatch.setattr(cli, "run_companion", run)
    assert main(["companion", "run", "--hub-url", "wss://hub", "--id", "login", "--token", token,
                 "--browser", "vivaldi", "--mode", "auto", "--save"]) == 0
    assert main(["companion", "run"]) == 0
    assert run.await_count == 2
    assert run.await_args_list[0] == run.await_args_list[1]
    assert main(["companion", "list"]) == 0
    listing = capsys.readouterr().out
    assert "Office" in listing and token not in listing
    assert main(["companion", "revoke", "login"]) == 0
    assert not ConfigStore(tmp_path).verify_companion("login", token)
