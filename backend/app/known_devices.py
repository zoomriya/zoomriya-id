"""Devices a member signed in on before, so strangers can't lock them out.

After a sign-in the browser keeps a signed cookie that says "this member
signed in here". It opens nothing. Its only use is in app.sign_in_lock: wrong
passwords from this device are counted on their own, so someone else guessing
at the member's password doesn't keep the member's own devices out.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Request
from zoomriya_identity import identity

from app.models import User
from app.security import sign, verify_own

COOKIE_NAME = "zoomriya_known_device"
AUDIENCE = "zoomriya-id:known-device"
DAYS = 365


def create(user: User) -> str:
    now = datetime.now(UTC)
    return sign(
        {
            "iss": identity.ISSUER,
            "aud": AUDIENCE,
            "sub": str(user.id),
            "jti": secrets.token_hex(8),
            "iat": now,
            "exp": now + timedelta(days=DAYS),
        }
    )


def device_of(request: Request, user: User) -> str | None:
    """This device's id, when ``user`` signed in on it before."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        claims = verify_own(token, AUDIENCE)
    except jwt.InvalidTokenError:
        return None
    return str(claims.get("jti")) if claims.get("sub") == str(user.id) else None
