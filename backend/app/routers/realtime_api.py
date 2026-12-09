import asyncio
import json
import time
import uuid

import redis.asyncio as aioredis
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from jwt import PyJWTError as JWTError
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app.config import Settings
from app.db import SessionLocal
from app.models import User
from app.permissions import has_permission
from app.realtime import DEFAULT_CHANNELS, MAX_SUBSCRIPTIONS, REDIS_CHANNEL, channel_allowed
from app.security import decode_token
from app.sessions import is_revoked, redeem_ticket

router = APIRouter()
AUTH_TIMEOUT_SECONDS = 5
SESSION_EXPIRED_CODE = 4401


def _authenticate(first):
    """Accepts {"ticket": ...} from the browser or {"token": ...} from scripts. Returns (username, role, deadline)."""
    if not isinstance(first, dict):
        return None
    try:
        if isinstance(first.get("ticket"), str):
            uid = redeem_ticket(first["ticket"])
            if uid is None:
                return None
            user_id = uuid.UUID(uid)
            deadline = time.time() + Settings().access_token_minutes * 60
        elif isinstance(first.get("token"), str):
            payload = decode_token(first["token"])
            if payload.get("type") != "access" or is_revoked(payload.get("jti")):
                return None
            user_id = uuid.UUID(payload["sub"])
            deadline = float(payload["exp"])
        else:
            return None
    except (JWTError, KeyError, ValueError, TypeError):
        return None
    with SessionLocal() as db:
        user = db.scalar(select(User).options(joinedload(User.role)).where(User.id == user_id))
        if user is None or not user.is_active:
            return None
        return user.username, user.role.name, deadline


@router.websocket("/api/v1/ws")
async def realtime(websocket: WebSocket):
    await websocket.accept()
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=AUTH_TIMEOUT_SECONDS)
    except WebSocketDisconnect:
        return
    except Exception:
        first = None
    ident = await asyncio.to_thread(_authenticate, first)
    if ident is None or not has_permission(ident[1], "dashboards.view"):
        await websocket.send_json({"type": "error", "detail": "authentication failed"})
        await websocket.close(code=1008)
        return

    username, role, deadline = ident
    subs = {c for c in DEFAULT_CHANNELS if channel_allowed(role, c)}
    await websocket.send_json(
        {"type": "welcome", "user": username, "role": role, "subscriptions": sorted(subs),
         "expires_in": max(0, int(deadline - time.time()))}
    )

    client = aioredis.from_url(Settings().redis_url)
    pubsub = client.pubsub()
    await pubsub.subscribe(REDIS_CHANNEL)

    async def pump():
        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue
            try:
                data = json.loads(message["data"])
            except (TypeError, ValueError):
                continue
            if data.get("channel") in subs:
                await websocket.send_json(data)

    async def receive():
        while True:
            try:
                request = json.loads(await websocket.receive_text())
            except ValueError:
                await websocket.send_json({"type": "error", "detail": "invalid JSON"})
                continue
            if not isinstance(request, dict):
                continue
            wanted = request.get("subscribe") or []
            dropped = request.get("unsubscribe") or []
            rejected = []
            for ch in wanted if isinstance(wanted, list) else []:
                if isinstance(ch, str) and channel_allowed(role, ch) and len(subs) < MAX_SUBSCRIPTIONS:
                    subs.add(ch)
                else:
                    rejected.append(ch)
            for ch in dropped if isinstance(dropped, list) else []:
                subs.discard(ch)
            await websocket.send_json(
                {"type": "subscriptions", "subscriptions": sorted(subs), "rejected": rejected}
            )

    async def expire():
        await asyncio.sleep(max(0.0, deadline - time.time()))
        await websocket.send_json({"type": "error", "detail": "session expired"})
        await websocket.close(code=SESSION_EXPIRED_CODE)

    tasks = [asyncio.create_task(pump()), asyncio.create_task(receive()), asyncio.create_task(expire())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            if not t.cancelled():
                t.exception()
    finally:
        for t in tasks:
            t.cancel()
        try:
            await pubsub.unsubscribe(REDIS_CHANNEL)
            await pubsub.aclose()
            await client.aclose()
        except Exception:
            pass
