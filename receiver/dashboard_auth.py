import base64
import hashlib
import hmac
import os
import time
from typing import Tuple

from fastapi import HTTPException, Request, status
from pydantic import BaseModel


DASHBOARD_SESSION_COOKIE = "siem_dashboard_session"
DASHBOARD_SESSION_MAX_AGE = 8 * 60 * 60


class DashboardLoginIn(BaseModel):
    username: str
    password: str


def _dashboard_config() -> Tuple[str, str, str]:
    username = os.getenv("SIEM_DASHBOARD_USERNAME", "")
    password = os.getenv("SIEM_DASHBOARD_PASSWORD", "")
    secret = os.getenv("SIEM_DASHBOARD_SESSION_SECRET", "")
    if not username or not password or not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dashboard authentication is not configured.",
        )
    return username, password, secret


def _dashboard_session_value(secret: str, expires_at: int) -> str:
    payload = str(expires_at)
    signature = hmac.new(
        secret.encode("utf-8"), payload.encode("ascii"), hashlib.sha256
    ).hexdigest()
    value = f"{payload}.{signature}".encode("ascii")
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _has_dashboard_session(request: Request) -> bool:
    try:
        _, _, secret = _dashboard_config()
    except HTTPException:
        return False

    token = request.cookies.get(DASHBOARD_SESSION_COOKIE, "")
    try:
        token_bytes = token.encode("ascii")
        decoded = base64.urlsafe_b64decode(
            token_bytes + b"=" * (-len(token_bytes) % 4)
        )
        expires_text, _ = decoded.decode("ascii").split(".", 1)
        expires_at = int(expires_text)
    except (ValueError, UnicodeDecodeError, UnicodeEncodeError):
        return False

    if expires_at <= int(time.time()):
        return False
    expected = _dashboard_session_value(secret, expires_at)
    return hmac.compare_digest(token_bytes, expected.encode("ascii"))


def require_dashboard_session(request: Request) -> None:
    if not _has_dashboard_session(request):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A valid dashboard login is required.",
        )
