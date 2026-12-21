"""Myira's read-only tokens, for its digest in the box's free time.

Myira's server keeps each member's digest ready before they ask (what is on
today, their reminders, the lists): in the background, while the box is
quiet, it calls the family's apps' tools that read, as the member. For that
it trades its own secret (``MYIRA_SERVICE_KEY_FILE``, readable only by it and
ZOOMRIYA ID) for a 15-minute token as the member, marked read-only
(``scope: read``). Every app refuses such a token for anything but listing
and calling tools that change nothing (``zoomriya_common.members``): Myira
can look, never change. Only for a member who has Myira, and is active.
"""

from __future__ import annotations

import hmac
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import accounts as identity
from app.config import settings
from app.db import get_db
from app.models import User
from app.security import create_access_token

router = APIRouter()

MYIRA = "myira"
READ_ONLY = "read"


def _service_secret() -> str | None:
    try:
        secret = Path(settings.MYIRA_SERVICE_KEY_FILE).read_text().strip()
    except OSError:
        return None
    return secret if len(secret) >= 32 else None


class ReadTokenRequest(BaseModel):
    member_id: int = Field(ge=1)


class ReadToken(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    scope: str = READ_ONLY


@router.post("/read-token", response_model=ReadToken)
def read_token(
    payload: ReadTokenRequest,
    x_zoomriya_service: str = Header(default=""),
    db: Session = Depends(get_db),
) -> ReadToken:
    """Myira's trade: its secret, for a read-only token as one member."""
    secret = _service_secret()
    if secret is None or not hmac.compare_digest(x_zoomriya_service, secret):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Only Myira's service")
    user = db.get(User, payload.member_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="No such member")
    apps = identity.apps_for(db, user)
    if MYIRA not in apps:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Myira is off for this member")
    token = create_access_token(
        user_id=user.id,
        token_version=user.token_version,
        role=user.role,
        apps=apps,
        scope=READ_ONLY,
    )
    return ReadToken(access_token=token, expires_in=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60)
