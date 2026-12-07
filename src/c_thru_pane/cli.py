"""Command-line interface for C-Thru Pane (`cthru`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import signal
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from aiohttp import web

from .agents import ENV_VAR_NAME_RE, VALID_TRANSPORTS, discover_agents
from .chat_runner import (
    DEFAULT_CHAT_IDLE_TIMEOUT,
    DEFAULT_CHAT_WALL_TIMEOUT,
    DEFAULT_HERMES_API_URL,
    DEFAULT_HERMES_TRANSPORT,
    AgentChatRunner,
)
from .config import ConfigStore
from .hub import BridgeHub
from .mcp_server import build_mcp_app
from .security import normalize_agent_id, validate_device_id
from .stdio_bridge import run_stdio_bridge
from .wire import render_config_snippets, wire_agents
from .ws_gateway import build_ws_gateway_app


async def _run_servers(
    store: ConfigStore,
    ws_port: int,
    mcp_port: int,
    *,
    chat_idle_timeout: float,
    chat_wall_timeout: float,
    strict_agent_tokens: bool = False,
    hermes_transport: str = DEFAULT_HERMES_TRANSPORT,
    hermes_api_url: str = DEFAULT_HERMES_API_URL,
    hermes_api_key_env: str | None = None,
    allow_remote_hermes_api: bool = False,
) -> None:
    created_mcp = store.ensure_mcp_token()
    created_admin = store.ensure_admin_token()
    hub = BridgeHub(store)
    chat_runner = AgentChatRunner(
        store,
        hub=hub,
        mcp_port=mcp_port,
        idle_timeout=chat_idle_timeout,
        wall_timeout=chat_wall_timeout,
        hermes_transport=hermes_transport,
        hermes_api_url=hermes_api_url,
        hermes_api_key_env=hermes_api_key_env,
        allow_remote_hermes_api=allow_remote_hermes_api,
    )

    ws_app = build_ws_gateway_app(store, hub, chat_handler=chat_runner)
    mcp_app = build_mcp_app(store, hub, port=mcp_port, strict_agent_tokens=strict_agent_tokens)

    ws_runner = web.AppRunner(ws_app)
    mcp_runner = web.AppRunner(mcp_app)
    await ws_runner.setup()
    await mcp_runner.setup()

    ws_site = web.TCPSite(ws_runner, "127.0.0.1", ws_port)
    mcp_site = web.TCPSite(mcp_runner, "127.0.0.1", mcp_port)
    await ws_site.start()
    await mcp_site.start()

    print("C-Thru Pane Hub running:")
    print(f"  Extension WS Gateway (expose via tailscale serve): ws://127.0.0.1:{ws_port}/ws")
    print(f"  Local Agent MCP Server (strictly localhost-only):  http://127.0.0.1:{mcp_port}/mcp")
    print(f"  Config dir (0700): {store.config_dir}")
    if created_mcp:
        print(f"  Created local MCP token at:   {store.mcp_token_path} (chmod 0600)")
    if created_admin:
        print(f"  Created local admin token at: {store.admin_token_path} (chmod 0600)")
    print("Press Ctrl+C to stop.", flush=True)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        await stop_event.wait()
    finally:
        await ws_runner.cleanup()
        await mcp_runner.cleanup()


def _local_admin_request(
    store: ConfigStore,
    path: str,
    *,
    method: str = "GET",
    mcp_port: int | None = None,
) -> dict | None:
    """Call localhost admin endpoint bypassing HTTP_PROXY so tokens never leak to external proxies."""
    port = mcp_port or store.config.mcp_port
    token = store.read_local_admin_token()
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError:
        return None


def _cmd_pair(store: ConfigStore, args: argparse.Namespace) -> int:
    rec, token = store.pair_device(
        args.device_id,
        label=args.label or args.device_id,
        allow_chat=not args.no_chat,
        allow_mcp=not args.no_mcp,
    )
    print(f"Paired device '{rec.device_id}' (label: {rec.label})")
    print(f"  allow_chat={rec.allow_chat}  allow_mcp={rec.allow_mcp}")
    print("\nCopy this device token into the C-Thru Pane side panel (shown ONCE):")
    print(f"\n  {token}\n")
    print("Expose the WS gateway privately on your tailnet with:")
    print(f"  tailscale serve --bg --https=8765 http://127.0.0.1:{store.config.ws_port}")
    print("Then set Hub URL in your browser to:  wss://<your-pi>.<tailnet>.ts.net:8765/ws")
    return 0


def _cmd_devices(store: ConfigStore) -> int:
    store.reload_if_changed()
    if not store.config.devices:
        print("No paired devices yet. Run: cthru pair <device-id>")
        return 0
    for dev in store.config.devices.values():
        status = "REVOKED" if dev.revoked else "active"
        seen = (
            datetime.fromtimestamp(dev.last_seen).strftime("%Y-%m-%d %H:%M:%S")
            if dev.last_seen
            else "never"
        )
        print(
            f"- {dev.device_id:18s} [{status:7s}] chat={dev.allow_chat} mcp={dev.allow_mcp} last_seen={seen}"
        )
    return 0


def _cmd_revoke(store: ConfigStore, device_id: str, mcp_port: int | None = None) -> int:
    try:
        clean_id = validate_device_id(device_id)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    quoted = urllib.parse.quote(clean_id, safe="")
    live = _local_admin_request(
        store, f"/internal/revoke/{quoted}", method="POST", mcp_port=mcp_port
    )
    ok = store.revoke_device(clean_id)
    if not ok and not (live and live.get("revoked")):
        print(f"Unknown device '{clean_id}'", file=sys.stderr)
        return 1
    extra = " and disconnected active WebSocket" if live else ""
    print(f"Revoked device '{clean_id}'{extra}.")
    return 0


def _cmd_status(store: ConfigStore, mcp_port: int | None = None) -> int:
    port = mcp_port or store.config.mcp_port
    data = _local_admin_request(store, "/internal/status", method="GET", mcp_port=port)
    if data is None:
        print(f"Hub is not running on 127.0.0.1:{port}.")
        return 1
    browsers = data.get("browsers") or []
    if not browsers:
        print("Hub is running. No browsers currently connected.")
        return 0
    print(f"Hub is running. Connected browsers ({len(browsers)}):")
    for b in browsers:
        state = "PAUSED" if b["paused"] else "active"
        print(
            f"- {b['device_id']} ({b['label']}) | {state} | mode={b['safety_mode']} | tabs={b['attached_tabs_by_agent']}"
        )
    return 0


def _cmd_mcp_token(
    store: ConfigStore,
    *,
    agent: str | None = None,
    rotate: bool = False,
    revoke: bool = False,
    list_tokens: bool = False,
) -> int:
    if list_tokens:
        agents = store.list_agent_mcp_tokens()
        if not agents:
            print("No per-agent bound MCP tokens configured yet. Run: cthru mcp-token <agent>")
            return 0
        for aid in agents:
            print(aid)
        return 0

    if agent is not None:
        try:
            clean_agent = normalize_agent_id(agent)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if revoke:
            removed = store.revoke_agent_mcp_token(clean_agent)
            if not removed:
                print(f"No bound MCP token found for agent '{clean_agent}'.", file=sys.stderr)
                return 1
            print(f"Revoked bound MCP token for agent '{clean_agent}'.")
            return 0
        if rotate:
            tok = store.rotate_agent_mcp_token(clean_agent)
            print(f"Rotated bound MCP token for '{clean_agent}' (saved to {store.agent_token_path(clean_agent)}):")
            print(tok)
            return 0
        tok, _ = store.ensure_agent_mcp_token(clean_agent)
        print(tok)
        return 0

    if revoke:
        print("--revoke requires an agent ID (e.g. `cthru mcp-token claude --revoke`).", file=sys.stderr)
        return 1

    if rotate:
        tok = store.ensure_mcp_token(rotate=True)
        print(f"Rotated MCP token (saved to {store.mcp_token_path}):")
        print(tok)
    else:
        store.ensure_mcp_token(rotate=False)
        print(store.read_local_mcp_token() or "")
    return 0


def _cmd_agents(store: ConfigStore, *, as_json: bool = False) -> int:
    registry = discover_agents(store)
    if as_json:
        print(json.dumps([spec.to_wire_dict() for spec in registry.values()], indent=2))
        return 0
    if not registry:
        print("No agents discovered.")
        return 0
    print(f"{'ID':16s} {'NAME':16s} {'ADAPTER':12s} {'PROFILE':14s} {'COLOR':9s} {'INSTALLED':9s} SOURCE")
    for spec in registry.values():
        prof = spec.profile or "-"
        inst = "yes" if spec.installed else "no"
        print(
            f"{spec.id:16s} {spec.name:16s} {spec.adapter:12s} {prof:14s} "
            f"{spec.color:9s} {inst:9s} {spec.source}"
        )
    return 0


def _cmd_wire(store: ConfigStore, args: argparse.Namespace) -> int:
    transport = "http" if args.http else "stdio"
    try:
        results = wire_agents(
            store,
            agent_filter=args.agent,
            transport=transport,
            dry_run=args.dry_run,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not results:
        print(
            "No supported agent configs or CLIs detected (~/.claude.json, ~/.codex, ~/.hermes).\n"
            "Pass --agent <claude|codex|hermes|<profile>> to wire a specific config, or run `cthru config-snippets`."
        )
        return 0

    mode_label = "DRY RUN — " if args.dry_run else ""
    print(f"{mode_label}C-Thru Pane MCP wiring ({transport} transport):")
    had_error = False
    for r in results:
        loc = str(r.path) if r.path is not None else "(manual)"
        if r.status == "wired":
            bak = f" (backup: {r.backup_path})" if r.backup_path else ""
            print(f"  [wired]      {r.target:24s} -> {loc}{bak}")
        elif r.status == "would_wire":
            bak = f" (would backup to: {r.backup_path})" if r.backup_path else " (would create)"
            print(f"  [would-wire] {r.target:24s} -> {loc}{bak}")
        elif r.status == "unchanged":
            print(f"  [unchanged]  {r.target:24s} -> {loc}")
        elif r.status == "manual":
            print(f"  [manual]     {r.target:24s} — {r.detail}")
        else:
            had_error = True
            print(f"  [error]      {r.target:24s} -> {loc}: {r.detail}", file=sys.stderr)
    return 1 if had_error else 0


def _cmd_config_snippets(store: ConfigStore, *, agent_id: str | None = None) -> int:
    try:
        print(render_config_snippets(store, agent_id=agent_id), end="")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cthru", description="C-Thru Pane — Multi-agent browser hub")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the Pi Hub (WS gateway + local MCP server)")
    p_serve.add_argument("--ws-port", type=int, default=None)
    p_serve.add_argument("--mcp-port", type=int, default=None)
    p_serve.add_argument(
        "--chat-idle-timeout", type=float, default=DEFAULT_CHAT_IDLE_TIMEOUT,
        help="Maximum seconds without a line of agent output or exit (default: %(default)s)",
    )
    p_serve.add_argument(
        "--chat-wall-timeout", type=float, default=DEFAULT_CHAT_WALL_TIMEOUT,
        help="Maximum seconds per chat turn (default: %(default)s)",
    )
    p_serve.add_argument(
        "--strict-agent-tokens",
        action="store_true",
        help="Reject legacy global mcp.token and require per-agent or scoped tokens",
    )
    env_hermes_transport = (os.environ.get("CTHRU_HERMES_TRANSPORT") or DEFAULT_HERMES_TRANSPORT).strip().lower()
    p_serve.add_argument(
        "--hermes-transport",
        choices=["cli", "api", "auto"],
        default=env_hermes_transport,
        help="Hermes chat transport: cli (stdin), api (persistent gateway HTTP), or auto (API with CLI fallback)",
    )
    p_serve.add_argument(
        "--hermes-api-url",
        default=os.environ.get("CTHRU_HERMES_API_URL") or DEFAULT_HERMES_API_URL,
        help="Base URL for Persistent Hermes Gateway API (default: %(default)s)",
    )
    p_serve.add_argument(
        "--hermes-api-key-env",
        default=os.environ.get("CTHRU_HERMES_API_KEY_ENV") or None,
        help="Environment variable name holding the Hermes API bearer token",
    )
    p_serve.add_argument(
        "--allow-remote-hermes-api",
        action="store_true",
        default=False,
        help="Allow non-loopback Hermes API URLs (requires https://)",
    )

    p_pair = sub.add_parser("pair", help="Create or rotate a pairing token for a browser device")
    p_pair.add_argument("device_id", help="Short device name, e.g. home-vivaldi or work-chrome")
    p_pair.add_argument("--label", default="", help="Friendly display label")
    p_pair.add_argument("--no-chat", action="store_true", help="Disable side-panel chat from this device")
    p_pair.add_argument("--no-mcp", action="store_true", help="Disable MCP control of this device")

    sub.add_parser("devices", help="List paired browser devices")

    p_revoke = sub.add_parser("revoke", help="Revoke and immediately disconnect a browser device")
    p_revoke.add_argument("device_id")
    p_revoke.add_argument("--mcp-port", type=int, default=None)

    p_status = sub.add_parser("status", help="Show live connected browsers from the running hub")
    p_status.add_argument("--mcp-port", type=int, default=None)

    p_tok = sub.add_parser(
        "mcp-token",
        help="Show, rotate, or revoke the local MCP bearer token (global or per-agent bound)",
    )
    p_tok.add_argument(
        "agent",
        nargs="?",
        default=None,
        help="Agent ID for a per-agent bound token (omit for legacy global token)",
    )
    tok_action = p_tok.add_mutually_exclusive_group()
    tok_action.add_argument("--rotate", action="store_true", help="Mint a fresh token")
    tok_action.add_argument("--revoke", action="store_true", help="Revoke an agent's bound token")
    tok_action.add_argument("--list", action="store_true", dest="list_tokens", help="List agents with bound tokens")

    p_stdio = sub.add_parser("stdio", help="Run thin stdio MCP shim connected to local hub")
    p_stdio.add_argument("--agent", default="antigravity")
    p_stdio.add_argument("--device", default=None)
    p_stdio.add_argument("--mcp-port", type=int, default=None)

    p_agents = sub.add_parser("agents", help="List auto-discovered and custom agents")
    p_agents.add_argument("--json", action="store_true", dest="as_json", help="Output JSON")

    p_wire = sub.add_parser(
        "wire",
        help="Safely wire c-thru-pane MCP config into Claude Code, Codex, Hermes, and Hermes profiles",
    )
    p_wire.add_argument("--agent", default=None, help="Wire only a specific agent or Hermes profile")
    p_wire.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    wire_tx = p_wire.add_mutually_exclusive_group()
    wire_tx.add_argument(
        "--stdio",
        action="store_true",
        help="Use stdio bridge (default; inherits CTHRU_SCOPED_TOKEN device locking)",
    )
    wire_tx.add_argument("--http", action="store_true", help="Use localhost Streamable HTTP transport")

    p_snippets = sub.add_parser(
        "config-snippets",
        help="Print Tailscale and MCP configs (all agents or a specific --agent)",
    )
    p_snippets.add_argument("--agent", default=None, help="Print snippet for a specific agent or profile")

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    store = ConfigStore()

    if args.command == "serve":
        if not all(
            math.isfinite(seconds) and seconds > 0
            for seconds in (args.chat_idle_timeout, args.chat_wall_timeout)
        ):
            p_serve.error("Chat timeouts must be finite and positive")
        if args.hermes_transport not in VALID_TRANSPORTS:
            p_serve.error(f"Invalid --hermes-transport '{args.hermes_transport}'")
        if args.hermes_api_key_env and not ENV_VAR_NAME_RE.fullmatch(args.hermes_api_key_env):
            p_serve.error(
                f"Invalid --hermes-api-key-env '{args.hermes_api_key_env}' (must be an env var name)"
            )
        ws_port = args.ws_port or store.config.ws_port
        mcp_port = args.mcp_port or store.config.mcp_port
        serve_kwargs: dict[str, object] = {
            "chat_idle_timeout": args.chat_idle_timeout,
            "chat_wall_timeout": args.chat_wall_timeout,
        }
        if args.strict_agent_tokens:
            serve_kwargs["strict_agent_tokens"] = True
        if args.hermes_transport != DEFAULT_HERMES_TRANSPORT:
            serve_kwargs["hermes_transport"] = args.hermes_transport
        if args.hermes_api_url != DEFAULT_HERMES_API_URL:
            serve_kwargs["hermes_api_url"] = args.hermes_api_url
        if args.hermes_api_key_env:
            serve_kwargs["hermes_api_key_env"] = args.hermes_api_key_env
        if args.allow_remote_hermes_api:
            serve_kwargs["allow_remote_hermes_api"] = True
        asyncio.run(_run_servers(store, ws_port, mcp_port, **serve_kwargs))
        return 0
    if args.command == "pair":
        return _cmd_pair(store, args)
    if args.command == "devices":
        return _cmd_devices(store)
    if args.command == "revoke":
        return _cmd_revoke(store, args.device_id, mcp_port=args.mcp_port)
    if args.command == "status":
        return _cmd_status(store, mcp_port=args.mcp_port)
    if args.command == "mcp-token":
        return _cmd_mcp_token(
            store,
            agent=args.agent,
            rotate=args.rotate,
            revoke=args.revoke,
            list_tokens=args.list_tokens,
        )
    if args.command == "stdio":
        asyncio.run(run_stdio_bridge(agent=args.agent, device_id=args.device, mcp_port=args.mcp_port))
        return 0
    if args.command == "agents":
        return _cmd_agents(store, as_json=args.as_json)
    if args.command == "wire":
        return _cmd_wire(store, args)
    if args.command == "config-snippets":
        return _cmd_config_snippets(store, agent_id=args.agent)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
