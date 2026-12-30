"""Who is signed in, for ZOOMRIYA ID's own routes (it checks its own tokens)."""

from __future__ import annotations

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from zoomriya_identity.identity import AUTH_COOKIE_NAME, SESSION_COOKIE_NAME

from app.config import settings
from app.db import get_db
from app.models import SignedIn, User
from app.security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)

#: What a read-only token (Myira's, app.routes.read_tokens) may ask ZOOMRIYA
#: ID itself: who the member is, and the family's names. Nothing else, and
#: never a change.
READ_ONLY_PATHS = frozenset(
    {f"{settings.api_prefix}/auth/me", f"{settings.api_prefix}/users/directory"}
)

__all__ = [
    "AUTH_COOKIE_NAME",
    "SESSION_COOKIE_NAME",
    "bearer_scheme",
    "get_current_user",
    "get_optional_user",
    "require_admin",
]


def _get_token(
    credentials: HTTPAuthorizationCredentials | None,
    request: Request,
) -> str:
    if credentials is not None:
        return credentials.credentials

    token = request.cookies.get(AUTH_COOKIE_NAME)
    if token:
        return token

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    token = _get_token(credentials, request)
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
        token_version = int(payload.get("ver", 0))
    except (jwt.InvalidTokenError, KeyError, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        ) from None

    # Any token with a scope is for less than everything.
    if payload.get("scope") is not None and not (
        request.method == "GET" and request.url.path in READ_ONLY_PATHS
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This sign-in only reads")

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        ) from None

    if user.token_version != token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked"
        )

    # Signed out on that device: its last token ends here too. (The apps hear
    # only of ``token_version``; see app.sessions.)
    sid = payload.get("sid")
    if sid is not None:
        session = db.get(SignedIn, str(sid))
        if session is None or session.ended_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked"
            )
    request.state.session_id = sid

    return user


def get_optional_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """The signed-in member, or None when the token is missing or no longer valid."""
    try:
        return get_current_user(request, credentials, db)
    except HTTPException:
        return None


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role.lower() != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return current_user
