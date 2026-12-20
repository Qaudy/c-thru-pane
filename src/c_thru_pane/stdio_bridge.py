"""Thin MCP stdio-to-Streamable-HTTP bridge for clients that prefer stdio MCP servers."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from urllib.parse import urlencode

import aiohttp

from .config import ConfigStore
from .security import normalize_agent_id

STDIO_LINE_LIMIT = 8 * 1024 * 1024  # 8 MiB (supports large tool payloads cleanly)


async def run_stdio_bridge(
    *,
    agent: str,
    device_id: str | None = None,
    mcp_port: int | None = None,
) -> None:
    store = ConfigStore()
    port = mcp_port or store.config.mcp_port
    clean_agent = normalize_agent_id(os.environ.get("CTHRU_AGENT") or agent)
    # Prefer ephemeral device-locked token when launched by side-panel chat runner,
    # otherwise read this agent's own bound `ctmcp_` token (never fall back to shared mcp.token
    # and never silently mint a new token after revocation).
    token = os.environ.get("CTHRU_SCOPED_TOKEN") or store.read_agent_mcp_token(clean_agent) or ""
    if not token:
        sys.stderr.write(
            f"[cthru stdio] No bound MCP token found for agent '{clean_agent}'. "
            f"Run `cthru wire --agent {clean_agent}` or `cthru mcp-token {clean_agent}`.\n"
        )
        sys.stderr.flush()
    eff_device = device_id or os.environ.get("CTHRU_DEVICE") or None

    params = {"agent": clean_agent}
    if eff_device:
        params["device"] = eff_device
    url = f"http://127.0.0.1:{port}/mcp?{urlencode(params)}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    session_id: str | None = None
    last_init_params: dict = {"protocolVersion": "2025-03-26", "clientInfo": {"name": clean_agent}}

    def _read_stdin_line() -> bytes:
        # Reading via sys.stdin.buffer.readline inside asyncio.to_thread works reliably
        # on Windows pipes as well as POSIX (where loop.connect_read_pipe fails on Windows).
        return sys.stdin.buffer.readline(STDIO_LINE_LIMIT + 1)

    # trust_env=False ensures HTTP_PROXY never intercepts localhost 127.0.0.1
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=150),
        trust_env=False,
    ) as http:
        try:
            while True:
                raw_line = await asyncio.to_thread(_read_stdin_line)
                if not raw_line:
                    break
                if len(raw_line) > STDIO_LINE_LIMIT and not raw_line.endswith(b"\n"):
                    # Drain the remainder of the oversized line cleanly
                    while True:
                        chunk = await asyncio.to_thread(_read_stdin_line)
                        if not chunk or chunk.endswith(b"\n"):
                            break
                    err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Input line exceeds {STDIO_LINE_LIMIT} byte limit"},
                    }
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    }
                    sys.stdout.write(json.dumps(err) + "\n")
                    sys.stdout.flush()
                    continue

                if isinstance(msg, dict) and msg.get("method") == "initialize" and isinstance(msg.get("params"), dict):
                    last_init_params = msg["params"]

                async def _post_once(sid: str | None, payload=msg):
                    req_headers = dict(headers)
                    if sid:
                        req_headers["Mcp-Session-Id"] = sid
                    async with http.post(url, json=payload, headers=req_headers) as resp:
                        return resp.status, resp.headers.get("Mcp-Session-Id"), (await resp.text()).strip()

                try:
                    status, new_sid, text = await _post_once(session_id)
                    # Auto-recover if hub restarted or evicted our session (404)
                    if status == 404 and session_id is not None:
                        session_id = None
                        init_payload = {"jsonrpc": "2.0", "id": "__reinit__", "method": "initialize", "params": last_init_params}
                        async with http.post(url, json=init_payload, headers=headers) as init_resp:
                            if init_resp.status == 200 and "Mcp-Session-Id" in init_resp.headers:
                                session_id = init_resp.headers["Mcp-Session-Id"]
                        status, new_sid, text = await _post_once(session_id)

                    if new_sid:
                        session_id = new_sid
                    if status == 202:
                        continue
                    if text:
                        try:
                            parsed = json.loads(text)
                            if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0":
                                sys.stdout.write(json.dumps(parsed) + "\n")
                                sys.stdout.flush()
                                continue
                        except json.JSONDecodeError:
                            pass
                    if status >= 400 and isinstance(msg, dict) and "id" in msg:
                        out = {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32000,
                                "message": f"Hub HTTP {status}: {text[:300]}",
                            },
                        }
                        sys.stdout.write(json.dumps(out) + "\n")
                        sys.stdout.flush()
                    elif text:
                        sys.stdout.write(text + "\n")
                        sys.stdout.flush()
                except Exception as exc:
                    if isinstance(msg, dict) and "id" in msg:
                        out = {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32000,
                                "message": f"Cannot reach local C-Thru Pane hub on 127.0.0.1:{port}: {exc}",
                            },
                        }
                        sys.stdout.write(json.dumps(out) + "\n")
                        sys.stdout.flush()
        finally:
            if session_id:
                try:
                    del_headers = dict(headers)
                    del_headers["Mcp-Session-Id"] = session_id
                    async with http.delete(url, headers=del_headers):
                        pass
                except Exception:
                    pass
