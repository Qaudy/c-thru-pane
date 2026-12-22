"""Watches and schedules: conditions, timing, limits and the read-only guarantee."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from c_thru_pane.automations import Automations, check_watch, clean_item, next_due, parse_number
from c_thru_pane.chat_runner import AgentChatRunner
from c_thru_pane.config import ConfigStore
from c_thru_pane.hub import BridgeHub, HubError

WATCH = {"kind": "watch", "name": "Price", "url": "https://shop.example/x?id=1", "selector": "#p", "condition": "changes", "every": 60}
SCHEDULE = {"kind": "schedule", "name": "Digest", "prompt": "Summarise", "agent": "claude", "at": "08:00", "days": [0, 1, 2, 3, 4]}


@pytest.mark.parametrize(("text", "number"), [
    ("R4 499,00", 4499), ("1,234.56", 1234.56), ("1.234,56", 1234.56), ("R4,499", 4499), ("3,5 stars", 3.5),
    ("$1,234,567", 1234567), ("-3.2C", -3.2), ("1\u00a0299", 1299), ("none", None),
])
def test_parse_number(text: str, number: float | None) -> None:
    assert parse_number(text) == number


def _readings(raw: dict, *texts: str) -> list[bool | None]:
    item = clean_item({**WATCH, **raw})
    return [check_watch(item, t) for t in texts]


def test_watch_fires_on_transitions_only() -> None:
    # Flicker (one odd reading) never fires; a change that holds for two checks does, once
    assert _readings({}, "a", "a", "AD", "a", "b", " b ", "b") == [False, False, False, False, False, True, False]
    assert _readings({"first_change": True}, "a", "b", "b") == [False, True, False]
    assert _readings({"condition": "below", "target": "4 500"}, "R5 000", "R4 400", "R4 300", "R4 600", "R4 000") == [
        False, True, False, False, True]
    assert _readings({"condition": "above", "target": "0"}, "3 open", "0 open", "no number", "1 open") == [False, False, None, True]
    assert _readings({"condition": "contains", "target": "PASSED"}, "running", "Checks passed") == [False, True]
    assert _readings({"condition": "not_contains", "target": "sold out"}, "Sold out", "In stock") == [False, True]


def test_next_due() -> None:
    friday = datetime(2026, 12, 18, 8, 0)
    assert next_due(clean_item(SCHEDULE), friday) == datetime(2026, 12, 21, 8, 0)  # skips the weekend
    assert next_due(clean_item(SCHEDULE), friday - timedelta(minutes=1)) == friday
    assert next_due(clean_item(WATCH), friday) == friday + timedelta(hours=1)


@pytest.mark.parametrize("bad", [
    {**WATCH, "every": 4}, {**WATCH, "every": True}, {**WATCH, "every": "60"}, {**WATCH, "url": "file:///etc/passwd"},
    {**WATCH, "url": "chrome://settings"}, {**WATCH, "selector": ""}, {**WATCH, "condition": "below", "target": "cheap"},
    {**WATCH, "condition": "contains"}, {**WATCH, "name": " "}, {**WATCH, "prompt": "hi", "agent": "--flag"},
    {**SCHEDULE, "at": "25:00"}, {**SCHEDULE, "days": []}, {**SCHEDULE, "days": [7]}, {**SCHEDULE, "at": "", "every": 15},
    {**SCHEDULE, "prompt": ""}, {"kind": "other"}, None,
])
def test_bad_input_is_refused(bad) -> None:
    with pytest.raises(ValueError):
        clean_item(bad)
    assert clean_item(SCHEDULE)["read_only"] is True


class _Rig:
    def __init__(self, tmp_path: Path) -> None:
        self.hub = BridgeHub(ConfigStore(tmp_path / "cfg"))
        self.time = datetime(2026, 12, 21, 7, 0)
        self.auto = self.hub.automations = Automations(self.hub, now=lambda: self.time)
        self.sent: list[dict] = []

        async def send(data: str) -> None:
            self.sent.append(json.loads(data))

        record = SimpleNamespace(allow_mcp=True, allow_chat=True)
        self.conn = SimpleNamespace(device_id="d", paused=False, record=record, attached_tabs={}, ws=SimpleNamespace(send_str=send, closed=False))
        self.hub.devices["d"] = self.conn
        self.answer: object = {"status": "started"}

        async def call(device_id, **kwargs):
            self.calls.append(kwargs)
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.conn, self.answer

        self.calls: list[dict] = []
        self.hub.call_device = call  # type: ignore[method-assign]

    async def add(self, raw: dict) -> dict:
        await self.auto.handle("d", "create", raw)
        return self.item

    @property
    def item(self) -> dict:
        return self.auto.list("d")[-1]

    async def at(self, **delta) -> None:
        self.time += timedelta(**delta)
        await self.auto.tick()

    @property
    def alerts(self) -> list[str]:
        return [m["message"] for m in self.sent if m["type"] == "automation_alert"]


async def test_watch_checks_alerts_and_then_asks(tmp_path: Path) -> None:
    rig = _Rig(tmp_path)
    await rig.add({**WATCH, "condition": "below", "target": "4500", "prompt": "Compare fares", "agent": "claude"})
    assert rig.auto._path("d").stat().st_mode & 0o777 == 0o600
    rig.answer = {"text": "R5 000", "status": "started"}
    await rig.at(seconds=1)
    await rig.at(minutes=30)  # not due yet
    assert [c["tool"] for c in rig.calls] == ["watch_check"] and rig.alerts == []
    rig.answer = {"text": "R4 000", "status": "started"}
    await rig.at(minutes=31)
    assert [c["tool"] for c in rig.calls] == ["watch_check", "watch_check", "automation_run"]
    assert rig.alerts == ["R4 000"] and rig.item["value"] == "R4 000"


async def test_failures_pause_and_tell_the_user(tmp_path: Path) -> None:
    rig = _Rig(tmp_path)
    await rig.add(WATCH)
    rig.answer = HubError("The page took too long to load.")
    for _ in range(4):
        await rig.at(hours=1)
    assert len(rig.calls) == 3 and rig.item["enabled"] is False
    assert len(rig.alerts) == 1 and "too long to load" in rig.alerts[0]
    await rig.auto.handle("d", "resume", {"id": rig.item["id"]})
    rig.answer = {"text": "ok"}
    await rig.at(seconds=1)
    assert rig.item["enabled"] and rig.item["failures"] == 0


async def test_schedule_runs_catches_up_once_and_reports(tmp_path: Path) -> None:
    rig = _Rig(tmp_path)
    await rig.add(SCHEDULE)
    await rig.at(minutes=59)
    assert rig.calls == []
    del rig.hub.devices["d"]  # browser closed at 08:00, back at 10:00
    await rig.at(minutes=5)
    rig.hub.devices["d"] = rig.conn
    await rig.at(hours=2)
    await rig.at(hours=1)
    assert len(rig.calls) == 1 and rig.item["due"] == "2026-12-22T08:00:00"
    await rig.auto.finished("d", rig.item["id"], None)
    assert rig.item["status"] == "Done"

    del rig.hub.devices["d"]
    await rig.at(days=2)
    rig.hub.devices["d"] = rig.conn
    await rig.at(hours=5)  # long past: recorded, not run
    assert len(rig.calls) == 1 and rig.item["status"].startswith("Missed")

    rig.answer = {"status": "busy"}
    rig.time = datetime.fromisoformat(rig.item["due"])
    await rig.at(minutes=1)
    await rig.at(minutes=1)
    assert len(rig.calls) == 3 and rig.item["status"].startswith("Missed")  # still trying
    await rig.at(minutes=10)
    assert rig.item["status"] == "Skipped: agent was busy" and rig.item["failures"] == 0


async def test_paused_browser_limits_damage_and_deletion(tmp_path: Path) -> None:
    rig = _Rig(tmp_path)
    await rig.add(WATCH)
    rig.conn.paused = True
    await rig.at(hours=1)
    assert rig.calls == []
    rig.conn.paused = False

    async def pause_midway(device_id, **kwargs):
        await rig.auto.handle("d", "pause", {"id": rig.item["id"]})
        return rig.conn, {"text": "x"}

    rig.hub.call_device = pause_midway  # type: ignore[method-assign]
    await rig.at(hours=1)
    assert rig.item["enabled"] is False and rig.item["value"] == "x"
    for _ in range(19):
        await rig.add(WATCH)
    with pytest.raises(ValueError, match="at most 20"):
        await rig.add(WATCH)
    for item in rig.auto.list("d"):
        await rig.auto.handle("d", "delete", {"id": item["id"]})
    assert rig.auto.list("d") == []
    rig.auto._path("d").write_text("{broken")
    with pytest.raises(ValueError, match="damaged"):
        await rig.add(WATCH)
    assert rig.auto._path("d").read_text() == "{broken"
    await rig.at(hours=1)


async def test_read_only_run_cannot_act(tmp_path: Path) -> None:
    """Enforced in the Hub for the whole turn, then lifted."""
    store = ConfigStore(tmp_path / "cfg")
    store.pair_device("d")
    hub = BridgeHub(store, which_fn=lambda b: "/bin/true")
    await hub.automations.handle("d", "create", {**SCHEDULE, "agent": "codex"})
    [item] = hub.automations.list("d")
    seen = tmp_path / "seen"
    script = tmp_path / "agent"
    script.write_text(f"#!{sys.executable}\nimport sys, time\nopen({str(seen)!r}, 'w').write(' '.join(sys.argv) + sys.stdin.read())\ntime.sleep(0.6)\n")
    script.chmod(0o755)
    ws = SimpleNamespace(closed=False, send_str=AsyncMock())
    conn = SimpleNamespace(device_id="d", paused=False, record=store.config.devices["d"], attached_tabs={}, ws=ws, safety_mode="autonomous")
    hub.devices["d"] = conn
    hub._select_device = lambda device_id: conn  # type: ignore[method-assign]
    hub.enforce_live_device_validity = AsyncMock(return_value=True)  # type: ignore[method-assign]
    runner = AgentChatRunner(store, hub=hub)

    async def blocked(tool: str, params: dict) -> bool:
        try:
            await hub.call_device("d", agent_id="codex", tool=tool, params=params, timeout=0.01)
        except HubError as exc:
            return "read-only" in str(exc)
        except TimeoutError:
            pass
        return False

    with patch("c_thru_pane.chat_runner.resolve_agent_binary", return_value=str(script)):
        turn = asyncio.create_task(runner.handle_chat_send("d", ws, {
            "request_id": "r", "agent_id": "codex", "message": "go", "automation_id": item["id"]}))
        while not seen.exists() or not seen.read_text():
            await asyncio.sleep(0.02)
        for tool, params in [("click", {}), ("navigate", {"url": "https://a.example"}), ("handoff", {}), ("javascript_eval", {}),
                             ("batch", {"steps": [{"tool": "wait"}, {"tool": "click"}]})]:
            assert await blocked(tool, params), tool
        assert not await blocked("read_page", {}) and not await blocked("batch", {"steps": [{"tool": "read_page"}]})
        assert (await hub.review_tool_use("codex", "d", "Bash", {"command": "ls"}, None))[0] == "deny"
        await asyncio.wait_for(turn, 10)
    assert "--sandbox read-only" in seen.read_text() and "It is read-only" in seen.read_text()
    assert not await blocked("click", {})
    assert hub.automations.list("d")[0]["history"]
