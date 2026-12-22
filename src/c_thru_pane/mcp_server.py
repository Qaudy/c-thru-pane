"""Localhost-only MCP Streamable HTTP Server (port 8766) + separated admin endpoints."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiohttp import web

from . import __version__
from .config import ConfigStore
from .hub import BridgeHub, HubError
from .protocol import MCP_TOOLS, SERVER_INSTRUCTIONS, validate_tool_arguments
from .security import (
    MAX_WS_PAYLOAD_BYTES,
    AuthRateLimiter,
    frame_untrusted_browser_data,
    normalize_agent_id,
    validate_localhost_mcp_request,
)

MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_MCP_VERSIONS = frozenset({"2025-03-26", "2024-11-05"})
MAX_MCP_SESSIONS = 256
logger = logging.getLogger("c_thru_pane.mcp")


@dataclass
class McpSession:
    session_id: str
    agent_id: str
    default_device_id: str | None = None
    locked_device_id: str | None = None
    agent_locked: bool = False


@dataclass(frozen=True)
class _McpAuthContext:
    bound_agent_id: str | None = None
    locked_device_id: str | None = None
    token_kind: str = "legacy"  # "scoped" | "agent" | "legacy"


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _extract_bearer(request: web.Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    return None


def build_mcp_app(
    store: ConfigStore,
    hub: BridgeHub,
    *,
    port: int = 8766,
    strict_agent_tokens: bool = True,
) -> web.Application:
    app = web.Application(client_max_size=MAX_WS_PAYLOAD_BYTES)
    sessions: OrderedDict[str, McpSession] = OrderedDict()
    auth_limiter = AuthRateLimiter(max_failures=10, window_seconds=60.0, lockout_seconds=120.0)

    def _guard_host_headers(request: web.Request) -> web.Response | None:
        ok, reason = validate_localhost_mcp_request(
            request.headers.get("Host"),
            request.headers.get("Origin"),
            port,
            sec_fetch_site=request.headers.get("Sec-Fetch-Site"),
            referer_header=request.headers.get("Referer"),
        )
        if not ok:
            return web.json_response({"error": reason}, status=403)
        return None

    def _check_bound_agent_claims(
        request: web.Request,
        bound_agent_id: str,
        token_kind: str,
    ) -> web.Response | None:
        for source, raw_claim in (
            ("query", request.query.get("agent")),
            ("header", request.headers.get("X-Agent-Name")),
        ):
            if raw_claim is None or not raw_claim.strip():
                continue
            try:
                claimed = normalize_agent_id(raw_claim)
            except ValueError:
                hub._audit(
                    "mcp_agent_mismatch",
                    token_kind=token_kind,
                    bound_agent=bound_agent_id,
                    claimed_agent=raw_claim[:64],
                    source=source,
                )
                return web.json_response(
                    {"error": f"Token is bound to agent '{bound_agent_id}', cannot claim '{raw_claim}'"},
                    status=403,
                )
            if claimed != bound_agent_id:
                hub._audit(
                    "mcp_agent_mismatch",
                    token_kind=token_kind,
                    bound_agent=bound_agent_id,
                    claimed_agent=claimed,
                    source=source,
                )
                return web.json_response(
                    {"error": f"Token is bound to agent '{bound_agent_id}', cannot claim '{claimed}'"},
                    status=403,
                )
        return None

    def _guard_mcp_auth(request: web.Request) -> tuple[web.Response | None, _McpAuthContext | None]:
        denied = _guard_host_headers(request)
        if denied is not None:
            return denied, None

        # Verify valid tokens BEFORE checking local IP lockout so one stale agent
        # on 127.0.0.1 can never lock out healthy agents using valid tokens.
        token = _extract_bearer(request)

        # 1. Ephemeral chat-turn scoped token (`cts_...`): locks both device_id and agent_id.
        scoped = hub.resolve_scoped_token(token)
        if scoped is not None:
            mismatch = _check_bound_agent_claims(request, scoped.agent_id, "scoped")
            if mismatch is not None:
                return mismatch, None
            return None, _McpAuthContext(
                bound_agent_id=scoped.agent_id,
                locked_device_id=scoped.locked_device_id,
                token_kind="scoped",
            )

        # 2. Per-agent bound MCP token (`ctmcp_...`): locks agent_id.
        bound_agent = store.resolve_agent_mcp_token(token)
        if bound_agent is not None:
            mismatch = _check_bound_agent_claims(request, bound_agent, "agent")
            if mismatch is not None:
                return mismatch, None
            return None, _McpAuthContext(
                bound_agent_id=bound_agent,
                locked_device_id=None,
                token_kind="agent",
            )

        # 3. Legacy global mcp.token (rejected by default unless strict_agent_tokens=False).
        if store.verify_mcp_token(token):
            if not strict_agent_tokens:
                return None, _McpAuthContext(
                    bound_agent_id=None,
                    locked_device_id=None,
                    token_kind="legacy",
                )
            logger.warning(
                "Rejected legacy shared mcp.token under strict mode. "
                "Run `cthru wire` for per-agent tokens or pass `--allow-legacy-shared-token`."
            )

        peer = f"mcp:{request.remote or 'local'}"
        blocked, retry_after = auth_limiter.is_blocked(peer)
        if blocked:
            return (
                web.json_response(
                    {"error": "Too many failed auth attempts", "retry_after": int(retry_after)},
                    status=429,
                ),
                None,
            )
        auth_limiter.record_failure(peer)
        return web.json_response({"error": "Unauthorized MCP request"}, status=401), None

    def _guard_admin_auth(request: web.Request) -> web.Response | None:
        denied = _guard_host_headers(request)
        if denied is not None:
            return denied
        token = _extract_bearer(request)
        if store.verify_admin_token(token):
            return None
        peer = f"adm:{request.remote or 'local'}"
        blocked, retry_after = auth_limiter.is_blocked(peer)
        if blocked:
            return web.json_response(
                {"error": "Too many failed admin auth attempts", "retry_after": int(retry_after)},
                status=429,
            )
        auth_limiter.record_failure(peer)
        return web.json_response({"error": "Unauthorized admin request"}, status=401)

    def _resolve_agent(
        request: web.Request,
        session: McpSession | None,
        auth_ctx: _McpAuthContext,
        client_name: str | None = None,
    ) -> str:
        if auth_ctx.bound_agent_id is not None:
            return auth_ctx.bound_agent_id
        if session and session.agent_locked:
            return session.agent_id
        raw = (
            request.query.get("agent")
            or request.headers.get("X-Agent-Name")
            or (session.agent_id if session else None)
            or client_name
            or "antigravity"
        )
        try:
            return normalize_agent_id(raw)
        except ValueError:
            return "antigravity"

    async def handle_mcp_post(request: web.Request) -> web.Response:
        denied, auth_ctx = _guard_mcp_auth(request)
        if denied is not None or auth_ctx is None:
            return denied or web.json_response({"error": "Unauthorized MCP request"}, status=401)

        try:
            body = await request.json()
        except Exception:
            return web.json_response(_jsonrpc_error(None, -32700, "Parse error"), status=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return web.json_response(_jsonrpc_error(None, -32600, "Invalid Request"), status=400)

        method = body.get("method")
        req_id = body.get("id")
        raw_params = body.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return web.json_response(
                _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object"),
                status=400,
            )

        sid_header = request.headers.get("Mcp-Session-Id")
        session: McpSession | None = None
        if sid_header:
            session = sessions.get(sid_header)
            if session is None and method != "initialize":
                return web.json_response(
                    _jsonrpc_error(req_id, -32001, "Unknown or expired Mcp-Session-Id"),
                    status=404,
                )
            if session is not None:
                if (
                    auth_ctx.bound_agent_id is not None
                    and session.agent_id != auth_ctx.bound_agent_id
                ):
                    hub._audit(
                        "mcp_agent_mismatch",
                        token_kind=auth_ctx.token_kind,
                        bound_agent=auth_ctx.bound_agent_id,
                        claimed_agent=session.agent_id,
                        source="session",
                    )
                    return web.json_response(
                        {
                            "error": (
                                f"Token is bound to agent '{auth_ctx.bound_agent_id}', "
                                f"cannot reuse session owned by '{session.agent_id}'"
                            )
                        },
                        status=403,
                    )
                sessions.move_to_end(sid_header)

        locked_device = (
            auth_ctx.locked_device_id
            if auth_ctx.locked_device_id is not None
            else (session.locked_device_id if session else None)
        )
        default_device = (
            locked_device
            or request.query.get("device")
            or request.headers.get("X-Default-Device")
            or (session.default_device_id if session else None)
        )

        # Notifications have no id and return 202 Accepted
        if req_id is None:
            return web.Response(status=202)

        if method == "initialize":
            raw_client = params.get("clientInfo")
            client_info = raw_client if isinstance(raw_client, dict) else {}
            agent_id = _resolve_agent(request, None, auth_ctx, client_info.get("name"))
            new_sid = uuid.uuid4().hex
            while len(sessions) >= MAX_MCP_SESSIONS:
                sessions.popitem(last=False)
            sessions[new_sid] = McpSession(
                session_id=new_sid,
                agent_id=agent_id,
                default_device_id=default_device,
                locked_device_id=locked_device,
                agent_locked=auth_ctx.bound_agent_id is not None,
            )
            requested_ver = params.get("protocolVersion")
            negotiated_ver = (
                requested_ver
                if isinstance(requested_ver, str) and requested_ver in SUPPORTED_MCP_VERSIONS
                else MCP_PROTOCOL_VERSION
            )
            res = _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated_ver,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "c-thru-pane", "version": __version__},
                    "instructions": SERVER_INSTRUCTIONS,
                },
            )
            return web.json_response(res, headers={"Mcp-Session-Id": new_sid})

        if method == "ping":
            return web.json_response(_jsonrpc_result(req_id, {}))

        if method == "tools/list":
            return web.json_response(_jsonrpc_result(req_id, {"tools": MCP_TOOLS}))

        if method == "resources/list":
            return web.json_response(_jsonrpc_result(req_id, {"resources": []}))

        if method == "prompts/list":
            return web.json_response(_jsonrpc_result(req_id, {"prompts": []}))

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(tool_name, str):
                return web.json_response(_jsonrpc_error(req_id, -32602, "Missing tool name"))
            ok_args, arg_err = validate_tool_arguments(tool_name, arguments)
            if not ok_args:
                return web.json_response(_jsonrpc_error(req_id, -32602, arg_err))

            agent_id = _resolve_agent(request, session, auth_ctx)
            try:
                content = await hub.execute_mcp_tool(
                    agent_id,
                    tool_name,
                    arguments,
                    default_device_id=default_device,
                    locked_device_id=locked_device,
                )
                return web.json_response(
                    _jsonrpc_result(req_id, {"content": content, "isError": False})
                )
            except HubError as exc:
                content = [{"type": "text", "text": str(exc)}]
                if exc.browser_detail:
                    content.append({
                        "type": "text",
                        "text": frame_untrusted_browser_data("browser_error", exc.browser_detail),
                    })
                return web.json_response(
                    _jsonrpc_result(
                        req_id,
                        {"content": content, "isError": True},
                    )
                )
            except Exception:
                logger.exception("Internal bridge error handling MCP tool %s", tool_name)
                return web.json_response(
                    _jsonrpc_result(
                        req_id,
                        {
                            "content": [{"type": "text", "text": "Internal bridge error"}],
                            "isError": True,
                        },
                    )
                )

        return web.json_response(_jsonrpc_error(req_id, -32601, f"Method not found: {method}"))

    async def handle_mcp_delete(request: web.Request) -> web.Response:
        denied, auth_ctx = _guard_mcp_auth(request)
        if denied is not None or auth_ctx is None:
            return denied or web.json_response({"error": "Unauthorized MCP request"}, status=401)
        sid = request.headers.get("Mcp-Session-Id")
        if sid:
            existing = sessions.get(sid)
            if (
                existing is not None
                and auth_ctx.bound_agent_id is not None
                and existing.agent_id != auth_ctx.bound_agent_id
            ):
                hub._audit(
                    "mcp_agent_mismatch",
                    token_kind=auth_ctx.token_kind,
                    bound_agent=auth_ctx.bound_agent_id,
                    claimed_agent=existing.agent_id,
                    source="session_delete",
                )
                return web.json_response(
                    {"error": f"Token is bound to agent '{auth_ctx.bound_agent_id}', cannot delete another agent's session"},
                    status=403,
                )
            sessions.pop(sid, None)
        return web.Response(status=204)

    async def handle_internal_status(request: web.Request) -> web.Response:
        denied = _guard_admin_auth(request)
        if denied is not None:
            return denied
        await asyncio.to_thread(hub.list_agents)  # fill the model cache without freezing the Hub
        return web.json_response(hub.status_snapshot())

    async def handle_internal_revoke(request: web.Request) -> web.Response:
        denied = _guard_admin_auth(request)
        if denied is not None:
            return denied
        device_id = request.match_info["device_id"]
        revoked = await hub.revoke_and_disconnect(device_id)
        return web.json_response({"device_id": device_id, "revoked": revoked})

    async def handle_permission(request: web.Request) -> web.Response:
        """Side-panel Claude's PreToolUse hook. Only the running chat turn's own token is accepted."""
        denied = _guard_host_headers(request)
        if denied is not None:
            return denied
        scoped = hub.resolve_scoped_token(_extract_bearer(request))
        if scoped is None:
            return web.json_response({"error": "Unauthorized"}, status=401)
        try:
            body = await request.json()
            tool, tool_input = body["tool_name"], body["tool_input"]
            if not isinstance(tool, str) or not isinstance(tool_input, dict):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return web.json_response({"error": "Invalid request"}, status=400)
        workspace: Path | None = store.ensure_workspace(scoped.locked_device_id, scoped.agent_id)
        # A `cd` moves the agent, and relative paths with it: only its own folder counts as harmless.
        cwd = str(body.get("cwd") or "")
        if Path(cwd or "/").resolve() != workspace.resolve():
            workspace = None
        decision, reason = await hub.review_tool_use(
            scoped.agent_id, scoped.locked_device_id, tool, tool_input, workspace
        )
        return web.json_response({"decision": decision, "reason": reason})

    app.router.add_post("/internal/permission", handle_permission)
    app.router.add_post("/mcp", handle_mcp_post)
    app.router.add_delete("/mcp", handle_mcp_delete)
    app.router.add_get("/internal/status", handle_internal_status)
    app.router.add_post("/internal/revoke/{device_id}", handle_internal_revoke)
    return app
