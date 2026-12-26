import asyncio
import hmac
import json
import time
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)

from receiver.dashboard_auth import (
    DASHBOARD_SESSION_COOKIE,
    DASHBOARD_SESSION_MAX_AGE,
    DashboardLoginIn,
    _dashboard_config,
    _dashboard_session_value,
    _has_dashboard_session,
    require_dashboard_session,
)
from receiver.db import (
    get_dashboard_events,
    get_dashboard_summary,
    get_recent_dashboard_events,
)


DASHBOARD_STATIC_DIR = Path(__file__).resolve().parent / "static"
DASHBOARD_POLL_INTERVAL_SEC = 0.5
router = APIRouter()


@router.get("/", include_in_schema=False)
async def dashboard_home():
    return RedirectResponse("/login")


@router.get("/login", include_in_schema=False)
async def dashboard_login_page():
    return FileResponse(
        DASHBOARD_STATIC_DIR / "login.html",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/api/login")
async def dashboard_login(credentials: DashboardLoginIn, request: Request):
    username, password, secret = _dashboard_config()
    if not (
        hmac.compare_digest(
            credentials.username.encode("utf-8"), username.encode("utf-8")
        )
        and hmac.compare_digest(
            credentials.password.encode("utf-8"), password.encode("utf-8")
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    expires_at = int(time.time()) + DASHBOARD_SESSION_MAX_AGE
    response = JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        DASHBOARD_SESSION_COOKIE,
        _dashboard_session_value(secret, expires_at),
        max_age=DASHBOARD_SESSION_MAX_AGE,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return response


@router.post("/api/logout", dependencies=[Depends(require_dashboard_session)])
async def dashboard_logout(request: Request):
    response = JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})
    response.delete_cookie(
        DASHBOARD_SESSION_COOKIE,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return response


@router.get("/dashboard", include_in_schema=False)
async def dashboard_page(request: Request):
    if not _has_dashboard_session(request):
        return RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    return FileResponse(
        DASHBOARD_STATIC_DIR / "dashboard.html",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/events", dependencies=[Depends(require_dashboard_session)])
async def dashboard_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
):
    return JSONResponse(
        {
            "events": await get_recent_dashboard_events(
                request.app.state.db, limit=limit
            )
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/api/summary", dependencies=[Depends(require_dashboard_session)])
async def dashboard_summary(request: Request):
    return JSONResponse(
        await get_dashboard_summary(request.app.state.db),
        headers={"Cache-Control": "no-store"},
    )


async def dashboard_event_stream(conn, request: Request, after_id: int):
    cursor = after_id
    last_heartbeat = asyncio.get_running_loop().time()
    while not await request.is_disconnected():
        events = await get_dashboard_events(conn, after_id=cursor, limit=100)
        if events:
            for event in events:
                cursor = event["id"]
                yield (
                    f"id: {cursor}\n"
                    "event: event\n"
                    f"data: {json.dumps(event, separators=(',', ':'))}\n\n"
                )
            continue

        now = asyncio.get_running_loop().time()
        if now - last_heartbeat >= 15:
            yield ": keep-alive\n\n"
            last_heartbeat = now
        await asyncio.sleep(DASHBOARD_POLL_INTERVAL_SEC)


async def _create_dashboard_stream(
    conn,
    request: Request,
    after_id: int,
    last_event_id: Optional[str],
):
    cursor = after_id
    if last_event_id is not None:
        try:
            cursor = int(last_event_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Last-Event-ID must be a non-negative integer.",
            ) from exc
        if cursor < 0 or cursor > 9_223_372_036_854_775_807:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Last-Event-ID must be a non-negative integer.",
            )

    return StreamingResponse(
        dashboard_event_stream(conn, request, cursor),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/api/stream", dependencies=[Depends(require_dashboard_session)])
async def dashboard_stream(
    request: Request,
    after_id: int = Query(default=0, ge=0, le=9_223_372_036_854_775_807),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
):
    return await _create_dashboard_stream(
        request.app.state.db, request, after_id, last_event_id
    )
