"""Tests for `cthru install-service` and `cthru doctor`."""

from __future__ import annotations

import http.server
import json
import os
import socket
import stat
import sys
import threading
from pathlib import Path

import pytest

from c_thru_pane import cli
from c_thru_pane.config import ConfigStore


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_mock_hub(
    expected_token: str,
    payload: dict,
) -> tuple[int, int, threading.Event, list[threading.Thread], http.server.ThreadingHTTPServer, socket.socket]:
    """Start a mock WS TCP listener + mock /internal/status HTTP server on ephemeral ports."""
    ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ws_sock.bind(("127.0.0.1", 0))
    ws_sock.listen(5)
    ws_port = int(ws_sock.getsockname()[1])

    stop_event = threading.Event()

    def accept_loop() -> None:
        ws_sock.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = ws_sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/internal/status":
                self.send_response(404)
                self.end_headers()
                return
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {expected_token}":
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    mcp_port = int(httpd.server_address[1])

    t_ws = threading.Thread(target=accept_loop, daemon=True)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_ws.start()
    t_http.start()
    return ws_port, mcp_port, stop_event, [t_ws, t_http], httpd, ws_sock


def test_install_service_dry_run_detects_paths_and_transport(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: "/usr/local/bin/uv")
    rc = cli.main(["install-service", "--dry-run", "--hermes-transport", "auto", "--ws-port", "9765"])
    assert rc == 0
    out = capsys.readouterr().out

    assert "[Unit]" in out
    assert "[Service]" in out
    assert "[Install]" in out
    assert "~/c-thru-pane" not in out
    assert "%h/c-thru-pane" not in out

    repo_root = Path(__file__).resolve().parents[1]
    assert f"WorkingDirectory={repo_root}" in out
    assert "ExecStart=/usr/local/bin/uv run cthru serve --ws-port 9765 --hermes-transport auto" in out


def test_install_service_fallback_when_outside_checkout(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_detect_project_root", lambda: None)
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: None)
    rc = cli.main(["install-service", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out

    assert "~/c-thru-pane" not in out
    assert "%h/c-thru-pane" not in out
    assert f"{sys.executable}" in out
    assert "-m c_thru_pane.cli serve" in out


def test_install_service_writes_output_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: "/opt/bin/uv")
    unit_file = tmp_path / "systemd" / "c-thru-pane.service"

    rc = cli.main(["install-service", "--output", str(unit_file)])
    assert rc == 0
    out = capsys.readouterr().out

    assert unit_file.is_file()
    content = unit_file.read_text(encoding="utf-8")
    assert "ExecStart=/opt/bin/uv run cthru serve" in content
    assert "~/c-thru-pane" not in content
    assert "%h/c-thru-pane" not in content

    if os.name == "posix":
        assert stat.S_IMODE(unit_file.stat().st_mode) == 0o644

    assert "systemctl --user daemon-reload" in out
    assert "systemctl --user enable --now c-thru-pane" in out
    assert 'sudo loginctl enable-linger "$USER"' in out
    assert "cthru doctor" in out


def test_doctor_when_hub_is_down(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CTHRU_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    dead_ws = _pick_free_port()
    dead_mcp = _pick_free_port()
    dead_hermes = _pick_free_port()

    rc_json = cli.main(
        [
            "doctor",
            "--ws-port",
            str(dead_ws),
            "--mcp-port",
            str(dead_mcp),
            "--hermes-api-url",
            f"http://127.0.0.1:{dead_hermes}",
            "--json",
        ]
    )
    assert rc_json == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["hub_ws"]["status"] == "FAIL"
    assert by_name["hub_internal"]["status"] == "FAIL"
    assert by_name["paired_devices"]["status"] == "WARN"
    assert "cthru pair" in by_name["paired_devices"]["message"]

    # Text output check
    rc_text = cli.main(
        [
            "doctor",
            "--ws-port",
            str(dead_ws),
            "--mcp-port",
            str(dead_mcp),
            "--hermes-api-url",
            f"http://127.0.0.1:{dead_hermes}",
        ]
    )
    assert rc_text == 1
    text = capsys.readouterr().out
    assert "[FAIL] hub_ws:" in text
    assert "[FAIL] hub_internal:" in text
    assert "[WARN] paired_devices:" in text


def test_doctor_when_hub_is_up_and_never_leaks_secrets(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("CTHRU_HOME", str(cfg_dir))
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)

    store = ConfigStore(cfg_dir)
    mcp_token = store.ensure_mcp_token()
    admin_token = store.ensure_admin_token()
    dev_rec, dev_token = store.pair_device("home-vivaldi", label="Home Vivaldi")
    assert mcp_token and admin_token and dev_token

    payload = {
        "browsers": [
            {
                "device_id": "home-vivaldi",
                "label": "Home Vivaldi",
                "paused": False,
                "safety_mode": "work_strict",
                "attached_tabs_by_agent": {},
            }
        ],
        "agents": [{"id": "claude", "name": "Claude"}],
        "recent_audit": [],
    }
    ws_port, mcp_port, stop_event, _threads, httpd, ws_sock = _start_mock_hub(admin_token, payload)
    dead_hermes = _pick_free_port()
    try:
        rc_json = cli.main(
            [
                "doctor",
                "--ws-port",
                str(ws_port),
                "--mcp-port",
                str(mcp_port),
                "--hermes-api-url",
                f"http://127.0.0.1:{dead_hermes}",
                "--json",
            ]
        )
        json_out = capsys.readouterr().out
        assert rc_json == 0
        data = json.loads(json_out)
        assert data["ok"] is True
        by_name = {c["name"]: c for c in data["checks"]}
        assert by_name["config_dir"]["status"] == "PASS"
        assert by_name["hub_ws"]["status"] == "PASS"
        assert by_name["hub_internal"]["status"] == "PASS"
        assert "1 browser(s) connected" in by_name["hub_internal"]["message"]
        assert by_name["paired_devices"]["status"] == "PASS"

        rc_text = cli.main(
            [
                "doctor",
                "--ws-port",
                str(ws_port),
                "--mcp-port",
                str(mcp_port),
                "--hermes-api-url",
                f"http://127.0.0.1:{dead_hermes}",
            ]
        )
        text_out = capsys.readouterr().out
        assert rc_text == 0
        assert "[PASS] hub_ws:" in text_out
        assert "[PASS] hub_internal:" in text_out
        assert "[PASS] paired_devices:" in text_out

        # Security assertion: no secret tokens or hashes appear anywhere in text or JSON output.
        store.reload_if_changed()
        secrets_to_forbid = [
            mcp_token,
            admin_token,
            dev_token,
            store.config.mcp_token_hash,
            store.config.admin_token_hash,
            dev_rec.token_hash,
        ]
        for secret in secrets_to_forbid:
            assert secret
            assert secret not in json_out
            assert secret not in text_out
    finally:
        stop_event.set()
        httpd.shutdown()
        httpd.server_close()
        ws_sock.close()


def test_doctor_warns_when_paired_devices_exist_but_none_connected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("CTHRU_HOME", str(cfg_dir))
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)

    store = ConfigStore(cfg_dir)
    admin_token = store.ensure_admin_token()
    assert admin_token
    store.pair_device("work-chrome", label="Work Chrome")

    payload = {"browsers": [], "agents": [], "recent_audit": []}
    ws_port, mcp_port, stop_event, _threads, httpd, ws_sock = _start_mock_hub(admin_token, payload)
    dead_hermes = _pick_free_port()
    try:
        rc = cli.main(
            [
                "doctor",
                "--ws-port",
                str(ws_port),
                "--mcp-port",
                str(mcp_port),
                "--hermes-api-url",
                f"http://127.0.0.1:{dead_hermes}",
                "--json",
            ]
        )
        assert rc == 0
        data = json.loads(capsys.readouterr().out)
        by_name = {c["name"]: c for c in data["checks"]}
        assert by_name["hub_ws"]["status"] == "PASS"
        assert by_name["hub_internal"]["status"] == "PASS"
        assert by_name["paired_devices"]["status"] == "WARN"
        assert "0 browsers connected" in by_name["paired_devices"]["message"]
    finally:
        stop_event.set()
        httpd.shutdown()
        httpd.server_close()
        ws_sock.close()


def test_update_dry_run_checkout_and_tool_modes(monkeypatch, capsys) -> None:
    # Git checkout mode (default in this repo)
    rc = cli.main(["update", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "pull --ff-only" in out

    # Non-checkout (uv tool install) mode
    monkeypatch.setattr(cli, "_detect_project_root", lambda: None)
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: "/usr/local/bin/uv")
    rc2 = cli.main(["update", "--dry-run"])
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "tool install --force --upgrade --from git+https://github.com/Qaudy/c-thru-pane.git c-thru-pane" in out2

    # Rejects non-HTTPS repo URLs
    rc3 = cli.main(["update", "--dry-run", "--repo-url", "file:///tmp/evil"])
    assert rc3 == 1


def test_update_only_shows_extension_reload_when_extension_changed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    import subprocess
    import c_thru_pane

    fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **kw: fake_ok)

    # 1. Git checkout: extension/ unchanged -> no reload prompt
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setattr(cli, "_detect_project_root", lambda: repo)
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: None)
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/git" if name == "git" else None)
    heads = iter(["aaa111", "bbb222"])
    monkeypatch.setattr(cli, "_git_rev_head", lambda *_a: next(heads))
    monkeypatch.setattr(cli, "_git_extension_changed", lambda *_a: False)

    assert cli.main(["update", "--no-restart"]) == 0
    out_no_ext = capsys.readouterr().out
    assert "C-Thru Hub updated." in out_no_ext
    assert "Reload" not in out_no_ext

    # 2. Git checkout: extension/ changed -> shows reload prompt
    heads2 = iter(["aaa111", "ccc333"])
    monkeypatch.setattr(cli, "_git_rev_head", lambda *_a: next(heads2))
    monkeypatch.setattr(cli, "_git_extension_changed", lambda *_a: True)

    assert cli.main(["update", "--no-restart"]) == 0
    out_git_ext = capsys.readouterr().out
    assert "Extension files changed" in out_git_ext
    assert "Reload" in out_git_ext

    # 3. uv tool mode: __extension_version__ unchanged -> no reload prompt
    monkeypatch.setattr(cli, "_detect_project_root", lambda: None)
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: "/usr/local/bin/uv")
    monkeypatch.setattr(cli, "_read_installed_extension_version", lambda: c_thru_pane.__extension_version__)

    assert cli.main(["update", "--no-restart"]) == 0
    out_tool_same = capsys.readouterr().out
    assert "C-Thru Hub updated." in out_tool_same
    assert "Reload" not in out_tool_same
    assert "c-thru-extension.zip" not in out_tool_same

    # 4. uv tool mode: __extension_version__ bumped -> shows download + reload prompt
    monkeypatch.setattr(cli, "_read_installed_extension_version", lambda: "9.9.9")

    assert cli.main(["update", "--no-restart"]) == 0
    out_tool_new = capsys.readouterr().out
    assert f"({c_thru_pane.__extension_version__} -> 9.9.9)" in out_tool_new
    assert "c-thru-extension.zip" in out_tool_new
    assert "Reload" in out_tool_new

    # 5. Windows uv tool mode hands off cleanly to a PowerShell helper script so cthru.exe unlocks first
    called_subproc = False
    popen_calls: list[list[str]] = []

    def _should_not_run(*_a, **_kw):
        nonlocal called_subproc
        called_subproc = True
        return fake_ok

    def _fake_popen(argv, **_kw):
        popen_calls.append(list(argv))
        return None

    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli.subprocess, "run", _should_not_run)
    monkeypatch.setattr(cli.subprocess, "Popen", _fake_popen)
    assert cli.main(["update"]) == 0
    assert not called_subproc
    assert len(popen_calls) == 1
    assert popen_calls[0][1:5] == ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
    ps_script = Path(popen_calls[0][5])
    try:
        script_body = ps_script.read_text(encoding="utf-8")
        assert "Wait-Process -Id" in script_body
        assert "tool install --force --upgrade --from $repoUrl 'c-thru-pane'" in script_body
        assert "C-Thru Hub" in script_body
    finally:
        ps_script.unlink(missing_ok=True)
    out_win = capsys.readouterr().out
    assert "Handing off update to PowerShell" in out_win


def test_update_macos_launchd_and_no_wire(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    import subprocess
    import c_thru_pane

    fake_home = tmp_path / "home"
    plist = fake_home / "Library" / "LaunchAgents" / "com.cthrupane.hub.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text("<plist/>", encoding="utf-8")

    monkeypatch.setattr(cli.Path, "home", lambda: fake_home)
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(cli, "_detect_project_root", lambda: None)
    monkeypatch.setattr(cli, "_detect_uv_binary", lambda: "/opt/homebrew/bin/uv")
    monkeypatch.setattr(
        cli.shutil,
        "which",
        lambda name: {"launchctl": "/bin/launchctl", "cthru": "/usr/local/bin/cthru"}.get(name),
    )
    monkeypatch.setattr(cli, "_read_installed_extension_version", lambda: c_thru_pane.__extension_version__)

    ran: list[list[str]] = []

    def _fake_run(cmd, **_kw):
        ran.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="[wired] Claude skill\n", stderr="")

    monkeypatch.setattr(cli.subprocess, "run", _fake_run)

    assert cli.main(["update"]) == 0
    out = capsys.readouterr().out
    assert "macOS" in out
    assert "[1/3]" in out and "[2/3]" in out and "[3/3]" in out
    assert "Refreshed 1 wired target(s)." in out
    assert "Restarted macOS LaunchAgent:" in out
    assert any(c[:2] == ["/usr/local/bin/cthru", "wire"] for c in ran)
    assert any(c[:3] == ["/bin/launchctl", "kickstart", "-k"] for c in ran)

    # --no-wire skips `cthru wire`
    ran.clear()
    assert cli.main(["update", "--no-wire", "--no-restart"]) == 0
    out2 = capsys.readouterr().out
    assert "Skipping agent skill refresh" in out2
    assert not any("wire" in c for c in ran)


def test_corrupt_config_prints_error_instead_of_crashing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    # Regression: the error path used default_config_dir() without importing it (NameError).
    def broken_store(*_args, **_kwargs):
        raise json.JSONDecodeError("Expecting value", "", 0)

    monkeypatch.setattr(cli, "ConfigStore", broken_store)
    monkeypatch.setenv("CTHRU_HOME", str(tmp_path))
    rc = cli.main(["status"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "failed to load C-Thru config" in err
    assert str(tmp_path / "state.json") in err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="systemd only")
@pytest.mark.parametrize(("cap", "warns"), [("180M", True), ("2G", False), ("4096M", False)])
def test_doctor_warns_about_low_memory_cap(cap, warns, tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CTHRU_HOME", str(tmp_path / "cfg"))
    monkeypatch.setattr(cli.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    unit = tmp_path / ".config/systemd/user/c-thru-pane.service"
    unit.parent.mkdir(parents=True)
    unit.write_text(f"[Service]\nMemoryMax={cap}\n")
    ports = ["--ws-port", str(_pick_free_port()), "--mcp-port", str(_pick_free_port())]
    cli.main(["doctor", *ports, "--hermes-api-url", f"http://127.0.0.1:{_pick_free_port()}", "--json"])
    names = {c["name"] for c in json.loads(capsys.readouterr().out)["checks"]}
    assert ("systemd_memory" in names) is warns


def test_version_mismatch_names_the_browser() -> None:
    browsers = [
        {"device_id": "old", "extension_version": "1.0.2"},
        {"device_id": "same", "extension_version": "1.0.3"},
        {"device_id": "from-an-older-hub"},
    ]
    [line] = cli._version_mismatches(browsers, "1.0.3")
    assert line.startswith("old runs extension v1.0.2")
    assert cli._version_mismatches(browsers, None) == []


def test_status_when_hub_accepts_but_does_not_answer(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("CTHRU_HOME", str(tmp_path / "cfg"))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        assert cli._cmd_status(ConfigStore(), silent.getsockname()[1]) == 1
    assert "still starting" in capsys.readouterr().out
