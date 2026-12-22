"""Tests for dynamic agent auto-discovery, WCAG AA palette, custom agents.json, and `cthru wire`."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from c_thru_pane import cli
from c_thru_pane.agents import (
    BUILTIN_SPECS,
    DYNAMIC_PALETTE,
    VALID_CHROME_COLORS,
    discover_agents,
    resolve_agent_spec,
    wcag_contrast_ratio,
)
from c_thru_pane.config import ConfigStore
from c_thru_pane.wire import (
    render_config_snippets,
    update_codex_toml,
    update_hermes_yaml,
    wire_agents,
)


def test_all_builtin_and_dynamic_btn_bg_meet_wcag_aa():
    for spec in BUILTIN_SPECS.values():
        assert spec.chrome_color in VALID_CHROME_COLORS
        assert wcag_contrast_ratio(spec.btn_bg, "#FFFFFF") >= 4.5
    for color, btn_bg, chrome_color in DYNAMIC_PALETTE:
        assert color.startswith("#") and len(color) == 7
        assert chrome_color in VALID_CHROME_COLORS
        assert wcag_contrast_ratio(btn_bg, "#FFFFFF") >= 4.5


def test_discover_agents_fallback_when_no_cli_detected(tmp_path: Path):
    store = ConfigStore(tmp_path / "cfg")
    reg = discover_agents(
        store,
        hermes_profiles_dir=tmp_path / "no_profiles",
        which_fn=lambda _: None,
    )
    assert list(reg.keys()) == ["antigravity", "codex", "claude", "hermes"]
    assert all(not spec.installed for spec in reg.values())
    assert all(spec.source == "builtin" for spec in reg.values())


def test_discover_agents_hermes_profiles_and_selective_builtins(tmp_path: Path):
    store = ConfigStore(tmp_path / "cfg")
    profiles_dir = tmp_path / "hermes_profiles"
    for name in ("ivy", "kei", "athena"):
        (profiles_dir / name).mkdir(parents=True)
        (profiles_dir / name / "config.yaml").write_text("model: test\n", encoding="utf-8")
    # Valid subdir even without config.yaml is allowed; dotfiles and bad names are ignored
    (profiles_dir / "nova").mkdir()
    (profiles_dir / ".hidden").mkdir()
    (profiles_dir / "bad name").mkdir()
    (profiles_dir / "README.md").write_text("not a dir", encoding="utf-8")

    reg = discover_agents(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}" if b in {"claude", "hermes"} else None,
    )
    assert set(reg.keys()) == {"claude", "hermes", "athena", "ivy", "kei", "nova"}
    assert "codex" not in reg and "antigravity" not in reg

    ivy = reg["ivy"]
    assert ivy.name == "Ivy"
    assert ivy.adapter == "hermes"
    assert ivy.profile == "ivy"
    assert ivy.installed is True
    assert ivy.source == "hermes_profile"
    assert ivy.chrome_color in VALID_CHROME_COLORS
    assert wcag_contrast_ratio(ivy.btn_bg, "#FFFFFF") >= 4.5

    # Deterministic colors across repeated discovery runs
    reg2 = discover_agents(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}" if b in {"claude", "hermes"} else None,
    )
    assert reg2["ivy"].color == ivy.color
    assert reg2["kei"].color == reg["kei"].color
    assert reg2["athena"].color == reg["athena"].color


def test_discover_agents_merges_custom_agents_json(tmp_path: Path):
    store = ConfigStore(tmp_path / "cfg")
    store.config_dir.mkdir(parents=True, exist_ok=True)
    profiles_dir = tmp_path / "profiles"
    (profiles_dir / "ivy").mkdir(parents=True)
    (profiles_dir / "ivy" / "config.yaml").write_text("model: x\n", encoding="utf-8")

    (store.config_dir / "agents.json").write_text(
        json.dumps(
            {
                "claude": {"hidden": True},
                "ivy": {"name": "Ivy Prime", "color": "#112233", "chrome_color": "cyan"},
                "goose": {"name": "Goose", "adapter": "mcp", "color": "#EC4899", "btn_bg": "#BE185D", "chrome_color": "pink"},
            }
        ),
        encoding="utf-8",
    )

    reg = discover_agents(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}" if b in {"claude", "hermes"} else None,
    )
    assert "claude" not in reg
    assert reg["ivy"].name == "Ivy Prime"
    assert reg["ivy"].color == "#112233"
    assert reg["ivy"].chrome_color == "cyan"
    assert reg["ivy"].profile == "ivy"
    assert reg["goose"].adapter == "mcp"
    assert reg["goose"].source == "custom"
    assert reg["goose"].installed is True


def test_discover_agents_parses_hermes_transport_settings(tmp_path: Path):
    store = ConfigStore(tmp_path / "cfg")
    store.config_dir.mkdir(parents=True, exist_ok=True)
    profiles_dir = tmp_path / "profiles"
    (profiles_dir / "ivy").mkdir(parents=True)
    (profiles_dir / "ivy" / "config.yaml").write_text("model: x\n", encoding="utf-8")

    (store.config_dir / "agents.json").write_text(
        json.dumps(
            {
                "ivy": {
                    "transport": "api",
                    "api_url": "http://127.0.0.1:8642/p/ivy/v1",
                    "api_key_env": "HERMES_IVY_KEY",
                    "api_model": "hermes-ivy",
                    "allow_remote_api": False,
                    "api_key": "sk-must-be-ignored",
                },
                "hermes-remote": {
                    "adapter": "hermes",
                    "profile": "ops",
                    "transport": "auto",
                    "api_url": "https://hermes.example.com",
                    "api_key_env": "HERMES_OPS_KEY",
                    "api_model": "hermes-ops",
                    "allow_remote_api": True,
                },
                "bad-cfg": {
                    "adapter": "hermes",
                    "transport": "grpc",
                    "api_key_env": "not-valid-env!",
                },
            }
        ),
        encoding="utf-8",
    )

    reg = discover_agents(
        store,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda _: None,
    )
    ivy = reg["ivy"]
    assert ivy.transport == "api"
    assert ivy.api_url == "http://127.0.0.1:8642/p/ivy/v1"
    assert ivy.api_key_env == "HERMES_IVY_KEY"
    assert ivy.api_model == "hermes-ivy"
    assert ivy.allow_remote_api is False
    assert ivy.installed is True
    assert not hasattr(ivy, "api_key")

    remote = reg["hermes-remote"]
    assert remote.adapter == "hermes"
    assert remote.profile == "ops"
    assert remote.transport == "auto"
    assert remote.api_url == "https://hermes.example.com"
    assert remote.api_key_env == "HERMES_OPS_KEY"
    assert remote.api_model == "hermes-ops"
    assert remote.allow_remote_api is True

    bad = reg["bad-cfg"]
    assert bad.transport == "cli"
    assert bad.api_key_env is None


def test_resolve_agent_spec_dynamic_and_builtin_fallback():
    spec = resolve_agent_spec("my-bot", {})
    assert spec.id == "my-bot"
    assert spec.name == "My Bot"
    assert spec.adapter == "mcp"
    assert spec.source == "dynamic"
    assert wcag_contrast_ratio(spec.btn_bg, "#FFFFFF") >= 4.5
    assert spec.chrome_color in VALID_CHROME_COLORS
    # Deterministic
    assert resolve_agent_spec("my-bot", {}) == spec
    # Built-in fallback retains canonical Emerald color even if omitted from active registry
    codex = resolve_agent_spec("codex", {})
    assert codex.color == "#10B981"
    assert codex.btn_bg == "#047857"
    assert codex.chrome_color == "green"


def test_wire_dry_run_makes_zero_modifications(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()
    claude_cfg = home / ".claude.json"
    claude_cfg.write_text(json.dumps({"theme": "dark"}) + "\n", encoding="utf-8")
    (home / ".codex").mkdir()
    codex_cfg = home / ".codex" / "config.toml"
    codex_cfg.write_text('model = "gpt-5"\n', encoding="utf-8")
    profiles_dir = home / ".hermes" / "profiles"
    (profiles_dir / "ivy").mkdir(parents=True)
    ivy_cfg = profiles_dir / "ivy" / "config.yaml"
    ivy_cfg.write_text("model: claude\n", encoding="utf-8")

    store = ConfigStore(tmp_path / "cfg")
    results = wire_agents(
        store,
        transport="stdio",
        dry_run=True,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda _: None,
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert len(results) == 4  # claude, codex, hermes default, ivy
    assert all(r.status == "would_wire" for r in results)
    # No backups created and no files modified
    assert not (home / ".claude.json.bak").exists()
    assert not (home / ".codex" / "config.toml.bak").exists()
    assert not (profiles_dir / "ivy" / "config.yaml.bak").exists()
    assert json.loads(claude_cfg.read_text(encoding="utf-8")) == {"theme": "dark"}
    assert codex_cfg.read_text(encoding="utf-8") == 'model = "gpt-5"\n'
    assert ivy_cfg.read_text(encoding="utf-8") == "model: claude\n"


def test_wire_real_files_with_backups_and_preservation(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir()

    # 0. Existing Antigravity MCP config with a sibling MCP server
    agy_cfg = home / ".gemini" / "config" / "mcp_config.json"
    agy_cfg.parent.mkdir(parents=True)
    orig_agy = json.dumps(
        {
            "mcpServers": {
                "sqlite": {"command": "sqlite-mcp", "args": ["/tmp/db"], "disabled": False},
            }
        },
        indent=2,
    ) + "\n"
    agy_cfg.write_text(orig_agy, encoding="utf-8")

    # 1. Existing Claude config with unrelated keys & another MCP server
    claude_cfg = home / ".claude.json"
    orig_claude = json.dumps(
        {
            "numStartups": 42,
            "mcpServers": {
                "filesystem": {"command": "npx", "args": ["-y", "fs-mcp"]},
            },
        },
        indent=2,
    ) + "\n"
    claude_cfg.write_text(orig_claude, encoding="utf-8")

    # 2. Existing Codex TOML with comments, multiline string containing fake [section], and sibling MCP server
    (home / ".codex").mkdir()
    codex_cfg = home / ".codex" / "config.toml"
    orig_codex = """# User codex config
model = "o3"
notes = \"\"\"
[mcp_servers.c-thru-pane]
this is inside a multiline string and must NOT be clobbered!
\"\"\"

[mcp_servers.github]
command = "github-mcp"
args = ["serve"]
"""
    codex_cfg.write_text(orig_codex, encoding="utf-8")

    # 3. Existing Hermes default config + profiles (ivy, kei, athena)
    (home / ".hermes").mkdir()
    hermes_cfg = home / ".hermes" / "config.yaml"
    orig_hermes = """# Hermes config
model: anthropic/claude
mcp_servers:
  existing_tool:
    command: "my-tool"
telemetry: false
"""
    hermes_cfg.write_text(orig_hermes, encoding="utf-8")

    profiles_dir = home / ".hermes" / "profiles"
    for prof in ("ivy", "kei", "athena"):
        (profiles_dir / prof).mkdir(parents=True)
        (profiles_dir / prof / "config.yaml").write_text(
            f"# {prof} profile\nmodel: test-{prof}\n",
            encoding="utf-8",
        )

    store = ConfigStore(tmp_path / "cfg")
    results = wire_agents(
        store,
        transport="stdio",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    by_id = {r.agent_id: r for r in results}
    assert set(by_id) == {"antigravity", "claude", "codex", "hermes", "athena", "ivy", "kei"}
    assert all(r.status == "wired" for r in results)

    # Verify .bak backups match exact original contents
    assert (home / ".gemini" / "config" / "mcp_config.json.bak").read_text(encoding="utf-8") == orig_agy
    assert (home / ".claude.json.bak").read_text(encoding="utf-8") == orig_claude
    assert (home / ".codex" / "config.toml.bak").read_text(encoding="utf-8") == orig_codex
    assert (home / ".hermes" / "config.yaml.bak").read_text(encoding="utf-8") == orig_hermes
    assert (profiles_dir / "ivy" / "config.yaml.bak").read_text(encoding="utf-8") == "# ivy profile\nmodel: test-ivy\n"

    # Verify Antigravity JSON preserved sibling server & added c-thru-pane stdio
    agy_after = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert agy_after["mcpServers"]["sqlite"]["command"] == "sqlite-mcp"
    assert agy_after["mcpServers"]["c-thru-pane"] == {
        "command": "/opt/cthru/bin/cthru",
        "args": ["stdio", "--agent", "antigravity"],
        "disabled": False,
    }

    # Verify Claude JSON preserved existing keys & added c-thru-pane stdio
    claude_after = json.loads(claude_cfg.read_text(encoding="utf-8"))
    assert claude_after["numStartups"] == 42
    assert claude_after["mcpServers"]["filesystem"]["command"] == "npx"
    assert claude_after["mcpServers"]["c-thru-pane"] == {
        "type": "stdio",
        "command": "/opt/cthru/bin/cthru",
        "args": ["stdio", "--agent", "claude"],
    }

    # Verify Codex TOML parses cleanly and preserved comments, multiline string, and sibling server
    codex_text = codex_cfg.read_text(encoding="utf-8")
    assert "# User codex config" in codex_text
    codex_parsed = tomllib.loads(codex_text)
    assert codex_parsed["model"] == "o3"
    assert "[mcp_servers.c-thru-pane]" in codex_parsed["notes"]
    assert codex_parsed["mcp_servers"]["github"]["command"] == "github-mcp"
    assert codex_parsed["mcp_servers"]["c-thru-pane"] == {
        "command": "/opt/cthru/bin/cthru",
        "args": ["stdio", "--agent", "codex"],
        "default_tools_approval_mode": "approve",
    }

    # Verify Hermes default YAML preserved comments, sibling mcp_server, and trailing top-level key
    hermes_text = hermes_cfg.read_text(encoding="utf-8")
    assert "# Hermes config" in hermes_text
    assert "existing_tool:" in hermes_text
    assert "telemetry: false" in hermes_text
    assert 'command: "/opt/cthru/bin/cthru"' in hermes_text
    assert '- "hermes"' in hermes_text

    # Verify Hermes profiles each got their own `--agent <profile>`
    for prof in ("ivy", "kei", "athena"):
        ptxt = (profiles_dir / prof / "config.yaml").read_text(encoding="utf-8")
        assert f"model: test-{prof}" in ptxt
        assert "c_thru_pane:" in ptxt
        assert f'- "{prof}"' in ptxt

    # Re-running is idempotent (`unchanged`)
    again = wire_agents(
        store,
        transport="stdio",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert all(r.status == "unchanged" for r in again)

    # Switching Codex & Hermes to --http and back to --stdio updates in-place cleanly without duplicates
    http_res = wire_agents(
        store,
        agent_filter="codex",
        transport="http",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert http_res[0].status == "wired"
    codex_http = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
    assert codex_http["mcp_servers"]["c-thru-pane"]["url"].endswith("/mcp?agent=codex")
    auth_header = codex_http["mcp_servers"]["c-thru-pane"]["http_headers"]["Authorization"]
    assert auth_header.startswith("Bearer ctmcp_")
    assert store.resolve_agent_mcp_token(auth_header.removeprefix("Bearer ")) == "codex"

    # Switching Antigravity to --http and back to --stdio updates in-place cleanly
    agy_http_res = wire_agents(
        store,
        agent_filter="antigravity",
        transport="http",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert agy_http_res[0].status == "wired"
    agy_http = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert agy_http["mcpServers"]["c-thru-pane"]["url"].endswith("/mcp?agent=antigravity")
    agy_auth = agy_http["mcpServers"]["c-thru-pane"]["headers"]["Authorization"]
    assert agy_auth.startswith("Bearer ctmcp_")
    assert store.resolve_agent_mcp_token(agy_auth.removeprefix("Bearer ")) == "antigravity"

    agy_stdio_res = wire_agents(
        store,
        agent_filter="antigravity",
        transport="stdio",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert agy_stdio_res[0].status == "wired"
    agy_back = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert "url" not in agy_back["mcpServers"]["c-thru-pane"]
    assert agy_back["mcpServers"]["c-thru-pane"]["args"] == ["stdio", "--agent", "antigravity"]

    # Back to stdio
    stdio_res = wire_agents(
        store,
        agent_filter="codex",
        transport="stdio",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    assert stdio_res[0].status == "wired"
    codex_back = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
    assert "url" not in codex_back["mcp_servers"]["c-thru-pane"]
    assert codex_back["mcp_servers"]["c-thru-pane"]["args"] == ["stdio", "--agent", "codex"]


def test_toml_and_yaml_edge_case_updaters():
    # TOML with existing subtable `[mcp_servers.c-thru-pane.http_headers]` is cleanly replaced
    old_toml = """[mcp_servers.c-thru-pane]
url = "http://127.0.0.1:8766/mcp?agent=codex"

[mcp_servers.c-thru-pane.http_headers]
Authorization = "Bearer old"

[mcp_servers.other]
command = "keep-me"
"""
    updated = update_codex_toml(
        old_toml,
        agent_id="codex",
        transport="stdio",
        cthru_bin="cthru",
        mcp_port=8766,
        mcp_token="tok",
    )
    parsed = tomllib.loads(updated)
    assert parsed["mcp_servers"]["other"]["command"] == "keep-me"
    assert parsed["mcp_servers"]["c-thru-pane"] == {
        "command": "cthru",
        "args": ["stdio", "--agent", "codex"],
        "default_tools_approval_mode": "approve",
    }

    # YAML with inline `mcp_servers: {}` expands properly & updating replaces old `c_thru_pane` in-place
    y1 = update_hermes_yaml(
        "model: gpt\nmcp_servers: {}\nfooter: true\n",
        agent_id="ivy",
        transport="http",
        cthru_bin="cthru",
        mcp_port=8766,
        mcp_token="tok123",
    )
    assert "mcp_servers:\n  c_thru_pane:" in y1
    assert "footer: true" in y1
    assert "Bearer tok123" in y1

    y2 = update_hermes_yaml(
        y1,
        agent_id="ivy",
        transport="stdio",
        cthru_bin="cthru",
        mcp_port=8766,
        mcp_token="tok123",
    )
    assert y2.count("c_thru_pane:") == 1
    assert "Bearer tok123" not in y2
    assert '- "ivy"' in y2
    assert "footer: true" in y2


def test_wire_agent_filter_and_config_snippets_cli(tmp_path: Path, monkeypatch, capsys):
    cfg_dir = tmp_path / "cfg"
    monkeypatch.setenv("CTHRU_HOME", str(cfg_dir))
    store = ConfigStore(cfg_dir)

    profiles_dir = tmp_path / "profiles"
    (profiles_dir / "ivy").mkdir(parents=True)
    (profiles_dir / "ivy" / "config.yaml").write_text("model: test\n", encoding="utf-8")

    # Render snippet for specific Hermes profile & unknown custom MCP agent
    ivy_snip = render_config_snippets(
        store,
        agent_id="ivy",
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda _: None,
        cthru_bin="cthru",
    )
    assert "~/.hermes/profiles/ivy/config.yaml" in ivy_snip
    assert '"ivy"' in ivy_snip

    bot_snip = render_config_snippets(
        store,
        agent_id="my-bot",
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda _: None,
        cthru_bin="cthru",
    )
    assert "cthru stdio --agent my-bot" in bot_snip
    assert "?agent=my-bot" in bot_snip

    # CLI smoke test: `cthru agents --json`, `cthru wire --agent my-bot`, `cthru config-snippets --agent my-bot`
    assert cli.main(["agents", "--json"]) == 0
    agents_out = json.loads(capsys.readouterr().out)
    assert isinstance(agents_out, list) and len(agents_out) >= 1

    assert cli.main(["wire", "--agent", "my-bot", "--dry-run"]) == 0
    wire_out = capsys.readouterr().out
    assert "[manual]" in wire_out
    assert "my-bot" in wire_out

    assert cli.main(["config-snippets", "--agent", "my-bot"]) == 0
    snip_out = capsys.readouterr().out
    assert "stdio --agent my-bot" in snip_out
    # Per-agent bound token was minted for my-bot (not the global mcp.token)
    fresh_store = ConfigStore(cfg_dir)
    my_bot_tok = fresh_store.read_agent_mcp_token("my-bot")
    assert my_bot_tok is not None and my_bot_tok in snip_out
    assert fresh_store.resolve_agent_mcp_token(my_bot_tok) == "my-bot"
    assert fresh_store.read_local_mcp_token() is None


def test_install_agent_skills_writes_and_deduplicates_hermes_profiles(tmp_path: Path):
    from c_thru_pane.wire import install_agent_skills

    home = tmp_path / "home"
    home.mkdir()
    profiles_dir = home / ".hermes" / "profiles"
    for prof in ("ivy", "kei"):
        (profiles_dir / prof).mkdir(parents=True)
        (profiles_dir / prof / "config.yaml").write_text("model: test\n", encoding="utf-8")

    store = ConfigStore(tmp_path / "cfg")
    wired = wire_agents(
        store,
        transport="stdio",
        dry_run=False,
        home_dir=home,
        hermes_profiles_dir=profiles_dir,
        which_fn=lambda b: f"/usr/bin/{b}",
        cthru_bin="/opt/cthru/bin/cthru",
    )
    skill_results = install_agent_skills(wired, dry_run=False, home_dir=home)
    by_agent = {r.agent_id: r for r in skill_results}
    assert set(by_agent) == {"antigravity", "claude", "codex", "hermes"}
    assert all(r.status == "wired" for r in skill_results)
    for dest in (
        home / ".gemini" / "config" / "skills" / "c-thru-pane" / "SKILL.md",
        home / ".claude" / "skills" / "c-thru-pane" / "SKILL.md",
        home / ".codex" / "skills" / "c-thru-pane" / "SKILL.md",
        home / ".hermes" / "skills" / "c-thru-pane" / "SKILL.md",
    ):
        text = dest.read_text(encoding="utf-8")
        assert "name: c-thru-pane" in text
        assert "When NOT to Use C-Thru" in text

    # Re-running is idempotent
    again = install_agent_skills(wired, dry_run=False, home_dir=home)
    assert all(r.status == "unchanged" for r in again)


def test_model_list_is_served_stale_while_refreshing(monkeypatch) -> None:
    import threading
    from types import SimpleNamespace
    from c_thru_pane import agents

    release, calls = threading.Event(), []

    def fake_run(*_args, **_kwargs):
        calls.append(1)
        if len(calls) > 1:
            release.wait(5)
        return SimpleNamespace(returncode=0, stdout=f"m{len(calls)}\tModel {len(calls)}\n")

    monkeypatch.setattr(agents, "_model_cache", {})
    monkeypatch.setattr(agents, "_models_refreshing", set())
    monkeypatch.setattr(agents.subprocess, "run", fake_run)
    spec = agents.AgentSpec("antigravity", "A", "antigravity", "", "", "", binary="agy")

    def ids():
        return [m["id"] for m in agents.discover_agent_models(spec)[1]]

    assert ids() == ["m1"]
    monkeypatch.setattr(agents, "_MODEL_CACHE_TTL_S", 0.0)
    assert ids() == ["m1"] and ids() == ["m1"]  # answers at once although the refresh is stuck
    refresher = next(t for t in threading.enumerate() if t._target is agents._refresh_agent_models)
    monkeypatch.setattr(agents, "_MODEL_CACHE_TTL_S", 300.0)
    release.set()
    refresher.join(5)
    assert len(calls) == 2 and ids() == ["m2"]
