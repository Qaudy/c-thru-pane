"""WebSocket Gateway (port 8765, Tailscale Serve target): browser extension and desktop companion connections."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Protocol

from aiohttp import WSMsgType, web

from . import __version__
from .config import ConfigStore
from .hub import BridgeHub
from .protocol import BROWSER_NAMES, PROTOCOL_VERSION
from .security import MAX_WS_PAYLOAD_BYTES, AuthRateLimiter, check_url_allowed, normalize_agent_id

logger = logging.getLogger("c_thru_pane.ws")

MAX_UNAUTHENTICATED_CONNS = 32
DEVICE_VALIDITY_INTERVAL = 5.0
FORBIDDEN_QUERY_KEYS = frozenset({"token", "auth", "key", "secret", "password"})


class ChatHandler(Protocol):
    async def handle_chat_send(
        self,
        device_id: str,
        ws: web.WebSocketResponse,
        payload: dict[str, Any],
    ) -> None: ...

    async def handle_chat_cancel(self, device_id: str, session_id: str) -> None: ...

    async def handle_chat_reset(self, device_id: str, agent_id: str, *, discard: bool = False) -> str | None: ...

    async def handle_past_chats(self, device_id: str, op: Any, data: dict[str, Any]) -> dict[str, Any]: ...


def _peer_key(request: web.Request) -> str:
    """Derive tamper-resistant peer key: only trust rightmost X-Forwarded-For from loopback proxy."""
    remote = request.remote or "unknown"
    if remote in {"127.0.0.1", "::1"}:
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                return parts[-1]
    return remote


def _origin_allowed_for_ws(origin: str | None) -> bool:
    """Allow extension origins or non-browser (no Origin) clients; reject arbitrary web origins."""
    if origin is None:
        return True
    low = origin.strip().lower()
    return low.startswith("chrome-extension://") or low.startswith("moz-extension://")


def build_ws_gateway_app(
    store: ConfigStore,
    hub: BridgeHub,
    *,
    chat_handler: ChatHandler | None = None,
    auth_timeout: float = 5.0,
    device_validity_interval: float = DEVICE_VALIDITY_INTERVAL,
) -> web.Application:
    app = web.Application(client_max_size=MAX_WS_PAYLOAD_BYTES)
    rate_limiter = AuthRateLimiter(max_failures=5, window_seconds=60.0, lockout_seconds=300.0)
    unauth_sem = asyncio.Semaphore(MAX_UNAUTHENTICATED_CONNS)
    stop_sweep = asyncio.Event()

    async def sweep_devices() -> None:
        while not stop_sweep.is_set():
            try:
                await asyncio.wait_for(stop_sweep.wait(), timeout=device_validity_interval)
            except TimeoutError:
                try:
                    await hub.sweep_live_devices()
                    for conn in list(hub.companions.values()):
                        if store.record_companion_seen(conn.record) is None:
                            await conn.ws.close(code=4003, message=b"Companion revoked or re-paired")
                except Exception:
                    logger.exception("Could not revalidate live browser devices")

    async def device_sweep_context(_app: web.Application):
        task = asyncio.create_task(sweep_devices())
        try:
            yield
        finally:
            stop_sweep.set()
            await task

    async def shutdown_devices(_app: web.Application) -> None:
        stop_sweep.set()
        await asyncio.gather(*(conn.ws.close(code=1001) for conn in hub.companions.values()))
        await asyncio.gather(*(
            hub.disconnect_device(device_id, code=1001, reason=b"Gateway shutting down")
            for device_id in hub.devices
        ))

    app.cleanup_ctx.append(device_sweep_context)
    app.on_shutdown.append(shutdown_devices)

    async def health(_request: web.Request) -> web.Response:
        return web.json_response({"ok": True, "protocol": PROTOCOL_VERSION})

    async def companion_loop(record, ws, auth):
        cid = record.companion_id
        # Queue auth_ok before publishing this socket to concurrent MCP callers.
        await ws.send_json({"type": "auth_ok", "companion_id": cid, "device_id": record.device_id})
        try:
            await hub.register_companion(record, ws, browsers=auth["browsers"], mode=auth["mode"],
                                         platform=auth["platform"])
            async for msg in ws:
                if not hub.is_current_companion_socket(cid, ws) or msg.type != WSMsgType.TEXT:
                    break
                try:
                    data = json.loads(msg.data)
                except ValueError:
                    continue
                if not isinstance(data, dict):
                    continue
                if store.record_companion_seen(record) is None:
                    await ws.close(code=4003, message=b"Companion revoked or re-paired")
                    break
                if data.get("type") == "ping":
                    await ws.send_json({"type": "pong", "ts": data.get("ts")})
                elif data.get("type") == "wake_ack":
                    hub.handle_companion_wake_ack(cid, data, ws=ws)
        finally:
            hub.unregister_companion(cid, ws)
        return ws

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        origin = request.headers.get("Origin")
        peer = _peer_key(request)
        logger.info(
            "WS upgrade request from peer=%s remote=%s origin=%r upgrade=%r",
            peer,
            request.remote,
            origin,
            request.headers.get("Upgrade"),
        )
        # Reject cross-site webpage WebSocket upgrades (prevents CSWSH & lockout DoS)
        if not _origin_allowed_for_ws(origin):
            logger.warning("Rejected WS upgrade: disallowed Origin=%r peer=%s", origin, peer)
            raise web.HTTPForbidden(
                text=json.dumps({"error": "WebSocket Origin rejected; only browser extension origins allowed"}),
                content_type="application/json",
            )

        # Case-insensitive rejection of credentials in URL query string
        for k in request.query.keys():
            if k.lower() in FORBIDDEN_QUERY_KEYS:
                logger.warning("Rejected WS upgrade: credential query key=%r peer=%s", k, peer)
                raise web.HTTPBadRequest(
                    text=json.dumps(
                        {"error": "Do not pass token in query string; send it in the first WS auth frame"}
                    ),
                    content_type="application/json",
                )

        blocked, retry_after = rate_limiter.is_blocked(peer)
        if blocked:
            logger.warning("Rejected WS upgrade: rate-limited peer=%s retry_after=%ss", peer, int(retry_after))
            raise web.HTTPTooManyRequests(
                text=json.dumps({"error": "Too many failed auth attempts", "retry_after": int(retry_after)}),
                content_type="application/json",
            )

        if unauth_sem.locked():
            raise web.HTTPServiceUnavailable(
                text=json.dumps({"error": "Too many pending connections"}),
                content_type="application/json",
            )

        ws = web.WebSocketResponse(
            heartbeat=25.0,
            max_msg_size=MAX_WS_PAYLOAD_BYTES,
            autoping=True,
        )

        # First-frame authentication (bounded concurrency + strikes on malformed/timeout frames)
        async with unauth_sem:
            await ws.prepare(request)
            try:
                first_msg = await asyncio.wait_for(ws.receive(), timeout=auth_timeout)
            except asyncio.TimeoutError:
                rate_limiter.record_failure(peer)
                await ws.close(code=4001, message=b"Auth timeout")
                return ws

            if first_msg.type != WSMsgType.TEXT:
                rate_limiter.record_failure(peer)
                await ws.close(code=4001, message=b"Expected JSON auth frame")
                return ws

            try:
                auth = json.loads(first_msg.data)
            except json.JSONDecodeError:
                rate_limiter.record_failure(peer)
                await ws.close(code=4001, message=b"Invalid JSON in auth frame")
                return ws

            if not isinstance(auth, dict) or auth.get("type") != "auth":
                rate_limiter.record_failure(peer)
                await ws.close(code=4001, message=b"First frame must have type='auth'")
                return ws

            companion = request.path == "/companion"
            identity = auth.get("companion_id" if companion else "device_id")
            token = auth.get("token")
            record = None
            if isinstance(identity, str) and isinstance(token, str):
                if companion:
                    browsers = auth.get("browsers")
                    if (isinstance(browsers, list) and len(browsers) <= len(BROWSER_NAMES)
                            and all(b in BROWSER_NAMES for b in browsers)
                            and auth.get("mode") in ("auto", "ask")
                            and isinstance(auth.get("platform"), str) and 0 < len(auth["platform"]) <= 64):
                        record = store.verify_companion(identity, token)
                else:
                    record = store.verify_device(identity.strip(), token.strip())
            if not record:
                # Rate-limit by peer IP only (never lock a device_id globally across peers!)
                lock = rate_limiter.record_failure(peer)
                logger.warning("Rejected WS auth for peer=%s lockout=%ss", peer, lock)
                role = "companion" if companion else "device"
                await ws.send_json({"type": "auth_error", "error": f"Invalid or revoked {role} token"})
                await ws.close(code=4003, message=b"Unauthorized")
                return ws

            rate_limiter.record_success(peer)

        if companion:
            return await companion_loop(record, ws, auth)

        raw_proto = auth.get("protocol_version")
        if raw_proto is not None:
            try:
                proto_num = int(raw_proto) if not isinstance(raw_proto, bool) else -1
            except (TypeError, ValueError):
                proto_num = -1
            if proto_num != PROTOCOL_VERSION:
                await ws.send_json(
                    {
                        "type": "auth_error",
                        "error": (
                            f"Unsupported protocol_version {raw_proto!r} "
                            f"(Hub expects {PROTOCOL_VERSION}). Please update the C-Thru extension."
                        ),
                    }
                )
                await ws.close(code=4002, message=b"Unsupported protocol version")
                return ws

        conn = await hub.register_device(
            record,
            ws,
            safety_mode=str(auth.get("safety_mode") or "work_strict")[:32],
            paused=bool(auth.get("paused", False)),
            extension_version=str(auth.get("extension_version") or "0.1.0")[:32],
            publish=False,
        )
        # At most 1 active chat task per agent on this device socket
        chat_tasks_by_agent: dict[str, asyncio.Task[Any]] = {}

        def _cancel_all_chat_tasks() -> None:
            for t in list(chat_tasks_by_agent.values()):
                if not t.done():
                    t.cancel()

        hub.register_chat_cancel_hook(conn.device_id, ws, _cancel_all_chat_tasks)
        try:
            chat_scope = store.get_device_chat_scope(conn.device_id)
            await asyncio.to_thread(store.prune_past_chats)
            chat_history = (
                store.load_chat_history(conn.device_id, scope=chat_scope)
                if conn.record.allow_chat
                else {}
            )
            agents = await asyncio.to_thread(hub.list_agents)
            await ws.send_str(
                json.dumps(
                    {
                        "type": "auth_ok",
                        "device_id": conn.device_id,
                        "label": conn.record.label,
                        "allow_chat": conn.record.allow_chat,
                        "allow_mcp": conn.record.allow_mcp,
                        "protocol_version": PROTOCOL_VERSION,
                        "hub_version": __version__,
                        "agents": agents,
                        "chat_history_scope": chat_scope,
                        "chat_history": chat_history,
                        "site_notes": store.list_site_notes(),
                        "trusted_sites": store.list_trusted_sites(),
                        "site_habits": store.list_site_habits(),
                        "automations": hub.automations.snapshot(conn.device_id),
                    }
                )
            )
            if not await hub.publish_device(conn):
                return ws
            logger.info("Browser device connected: %s (mode=%s)", conn.device_id, conn.safety_mode)

            async for msg in ws:
                if not hub.is_current_socket(conn.device_id, ws):
                    break
                if msg.type == WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(data, dict):
                        continue
                    mtype = data.get("type")
                    if mtype == "rpc_result":
                        hub.resolve_rpc(conn.device_id, data, ws=ws)
                    elif mtype == "state_update":
                        hub.update_device_state(conn.device_id, data, ws=ws)
                    elif mtype == "ping":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        conn.last_heartbeat = time.time()
                        store.record_device_seen(conn.record)
                        await ws.send_str(
                            json.dumps(
                                {
                                    "type": "pong",
                                    "ts": data.get("ts"),
                                    "allow_chat": conn.record.allow_chat,
                                    "allow_mcp": conn.record.allow_mcp,
                                }
                            )
                        )
                    elif mtype == "set_chat_scope":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        if not conn.record.allow_chat:
                            await ws.send_json(
                                {
                                    "type": "chat_scope_error",
                                    "error": "Side-panel chat is disabled for this device on the Pi.",
                                }
                            )
                            continue
                        try:
                            new_scope = store.set_device_chat_scope(
                                conn.device_id, str(data.get("scope") or "device")
                            )
                        except ValueError as exc:
                            await ws.send_json({"type": "chat_scope_error", "error": str(exc)})
                            continue
                        synced_history = store.load_chat_history(conn.device_id, scope=new_scope)
                        await ws.send_json(
                            {
                                "type": "chat_history_sync",
                                "scope": new_scope,
                                "history": synced_history,
                            }
                        )
                    elif mtype == "chat_send":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        error = {
                            "type": "chat_event",
                            "request_id": data.get("request_id"),
                            "event": "error",
                        }
                        try:
                            aid = normalize_agent_id(data.get("agent_id"))
                        except ValueError as exc:
                            await ws.send_json({**error, "error": str(exc)})
                            continue
                        error["agent_id"] = aid
                        if not conn.record.allow_chat or chat_handler is None:
                            await ws.send_json({
                                **error, "error": "Side-panel chat is disabled for this device on the Pi."
                            })
                        else:
                            existing = chat_tasks_by_agent.get(aid)
                            if existing and not existing.done():
                                await ws.send_json({
                                    **error, "error": f"{aid} is already handling a request. Click Stop first."
                                })
                                continue
                            task = asyncio.create_task(
                                chat_handler.handle_chat_send(conn.device_id, ws, data)
                            )
                            chat_tasks_by_agent[aid] = task
                            task.add_done_callback(
                                lambda t, a=aid: chat_tasks_by_agent.pop(a, None)
                                if chat_tasks_by_agent.get(a) is t
                                else None
                            )
                            # Allow admission before consuming any queued chat_cancel frame.
                            await asyncio.sleep(0)
                    elif mtype == "chat_cancel":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        has_active_chat = any(not t.done() for t in chat_tasks_by_agent.values())
                        if not conn.record.allow_chat and not has_active_chat:
                            await ws.send_json(
                                {
                                    "type": "chat_event",
                                    "event": "error",
                                    "error": "Side-panel chat is disabled for this device on the Pi.",
                                }
                            )
                            continue
                        if chat_handler is not None:
                            raw_target = str(data.get("request_id") or data.get("session_id") or "")
                            raw_aid = data.get("agent_id")
                            try:
                                target_aid = normalize_agent_id(raw_aid) if raw_aid else None
                            except ValueError:
                                target_aid = None
                            await chat_handler.handle_chat_cancel(
                                conn.device_id, raw_target, agent_id=target_aid
                            )
                    elif mtype == "chat_reset":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        if not conn.record.allow_chat:
                            await ws.send_json(
                                {
                                    "type": "chat_event",
                                    "event": "error",
                                    "error": "Side-panel chat is disabled for this device on the Pi.",
                                }
                            )
                            continue
                        if chat_handler is not None:
                            raw_aid = data.get("agent_id")
                            if not isinstance(raw_aid, str) or not raw_aid.strip():
                                await ws.send_json(
                                    {
                                        "type": "chat_event",
                                        "event": "error",
                                        "error": "Missing agent_id for chat_reset.",
                                    }
                                )
                                continue
                            try:
                                aid = normalize_agent_id(raw_aid)
                            except ValueError:
                                await ws.send_json(
                                    {
                                        "type": "chat_event",
                                        "event": "error",
                                        "error": "Invalid agent_id for chat_reset.",
                                    }
                                )
                                continue
                            try:
                                await chat_handler.handle_chat_reset(
                                    conn.device_id, aid, discard=data.get("discard") is True
                                )
                            except OSError:
                                # Not saved, so nothing was cleared either: put the chat back in the panel.
                                logger.exception("Could not move the %s chat to past chats", aid)
                                scope = store.get_device_chat_scope(conn.device_id)
                                history = store.load_chat_history(conn.device_id, scope=scope)
                                await ws.send_json({"type": "chat_history_sync", "scope": scope, "history": history})
                    elif mtype == "past_chats":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        reply = {"type": "site_notes_ack", "id": data.get("id"), "ok": True}
                        try:
                            if not conn.record.allow_chat or chat_handler is None:
                                raise ValueError("Side-panel chat is disabled for this device on the Pi.")
                            reply["result"] = await chat_handler.handle_past_chats(conn.device_id, data.get("op"), data)
                        except (ValueError, OSError) as exc:
                            reply.update(ok=False, error=str(exc))
                        await ws.send_json(reply)
                    elif mtype == "site_notes_set":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        req_id = data.get("id")
                        raw_dom = data.get("domain")
                        raw_note = data.get("note")
                        ok = False
                        err_msg = ""
                        if not isinstance(raw_dom, str) or not isinstance(raw_note, str):
                            err_msg = "Domain and note must be strings."
                        else:
                            try:
                                dom = store.normalize_site_domain(raw_dom)
                                allowed, reason = check_url_allowed(
                                    f"https://{dom}", tuple(store.config.extra_blocked_domains)
                                )
                                if not allowed:
                                    err_msg = f"Blocked by security policy: {reason}"
                                else:
                                    store.set_site_note(dom, raw_note)
                                    await hub.broadcast_site_notes()
                                    ok = True
                            except ValueError as exc:
                                err_msg = str(exc)
                        if isinstance(req_id, str) and req_id:
                            await ws.send_json({"type": "site_notes_ack", "id": req_id, "ok": ok, **({"error": err_msg} if err_msg else {})})
                    elif mtype == "automation":
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        reply = {"type": "site_notes_ack", "id": data.get("id"), "ok": True}
                        try:
                            await hub.automations.handle(conn.device_id, data.get("op"), data.get("item"))
                        except ValueError as exc:
                            reply.update(ok=False, error=str(exc))
                        await ws.send_json(reply)
                    elif mtype in ("site_notes_delete", "site_notes_tip_delete", "trusted_site_set", "site_habits_clear"):
                        if not await hub.enforce_live_device_validity(conn.device_id):
                            break
                        req_id = data.get("id")
                        raw_dom = data.get("domain")
                        ok = False
                        err_msg = ""
                        if not isinstance(raw_dom, str):
                            err_msg = "Domain must be a string."
                        else:
                            try:
                                if mtype == "site_habits_clear":
                                    store.clear_site_habits()
                                elif mtype == "trusted_site_set":
                                    trusted = data.get("trusted") is True
                                    store.set_site_trusted(raw_dom, trusted)
                                    hub._audit(
                                        "site_trusted" if trusted else "site_untrusted",
                                        device_id=conn.device_id,
                                        site=raw_dom[:253],
                                    )
                                elif mtype == "site_notes_tip_delete":
                                    store.delete_site_tip(raw_dom, str(data.get("tip") or ""))
                                else:
                                    store.delete_site_note(raw_dom)
                                await hub.broadcast_site_notes()
                                ok = True
                            except ValueError as exc:
                                err_msg = str(exc)
                        if isinstance(req_id, str) and req_id:
                            await ws.send_json({"type": "site_notes_ack", "id": req_id, "ok": ok, **({"error": err_msg} if err_msg else {})})
                elif msg.type in {WSMsgType.ERROR, WSMsgType.CLOSE}:
                    break
        finally:
            hub.unregister_chat_cancel_hook(conn.device_id, ws)
            _cancel_all_chat_tasks()
            if chat_tasks_by_agent:
                await asyncio.gather(*chat_tasks_by_agent.values(), return_exceptions=True)
            hub.unregister_device(conn.device_id, ws)
            logger.info("Browser device disconnected: %s", conn.device_id)

        return ws

    app.router.add_get("/health", health)
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/companion", ws_handler)
    return app
