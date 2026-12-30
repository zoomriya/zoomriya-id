"""Where a member is signed in: one row (``models.SignedIn``) for each session
cookie ZOOMRIYA ID gave out, so a member sees their devices, signs out of one
of them, and an ordinary sign-out ends only the device it's pressed on.

A session is on while its row isn't ended or too old **and** the row's
``ver`` is the member's ``token_version``. Whatever raises ``token_version``
(a new password, the account turned off, a change of role) therefore still
ends every session, without knowing about this table.

- ``end``: this session renews no more tokens. Its access token is dropped by
  the device that signed out, and runs out by itself within 15 minutes.
- ``end_now``: for another device, which can't be trusted to drop its token.
  ``token_version`` goes up, so every app refuses the tokens out there at
  once, and the member's other sessions move along to the new version: those
  devices renew their token by themselves and stay signed in.

A session from before this table has no row: it gets one at its next renewal.
An ended row is kept until the session would have run out, so its cookie
can't make a new one.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime, timedelta

from fastapi import Request
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from zoomriya_identity.identity import SESSION_COOKIE_NAME

from app.activity import address_of
from app.config import settings
from app.models import SignedIn, User

#: What Box Desktop puts before the browser's own words in User-Agent.
BOX_DESKTOP = "ZOOMRIYA-Box-Desktop"
BOX_SCREEN = "ZOOMRIYA-Box-Screen"
_AGENT_LENGTH = 400
#: ``POST /auth/logout?idle=true`` leaves a session used this lately alone.
IDLE = timedelta(minutes=20)


def session_id(token: str) -> str:
    """A session's id, from its cookie: what the database holds can't be
    turned back into the cookie."""
    return hashlib.sha256(token.encode()).hexdigest()[:32]


def _now() -> datetime:
    return datetime.now(UTC)


def _agent(request: Request | None) -> str | None:
    if request is None:
        return None
    return request.headers.get("user-agent", "").strip()[:_AGENT_LENGTH] or None


def start(
    db: Session,
    user: User,
    token: str,
    request: Request | None,
    *,
    expires_at: datetime | None = None,
) -> SignedIn | None:
    """The row for a new session (or one from before the table)."""
    now = _now()
    db.execute(delete(SignedIn).where(SignedIn.expires_at < now))
    sid = session_id(token)
    db.execute(
        insert(SignedIn)
        .values(
            id=sid,
            user_id=user.id,
            ver=user.token_version,
            user_agent=_agent(request),
            address=address_of(request),
            created_at=now,
            last_used_at=now,
            expires_at=expires_at or now + timedelta(days=settings.JWT_SESSION_EXPIRE_DAYS),
        )
        # Two renewals at once from one browser: the first makes it.
        .on_conflict_do_nothing()
    )
    db.commit()
    return db.get(SignedIn, sid)


def is_on(row: SignedIn, user: User) -> bool:
    return (
        row.user_id == user.id
        and row.ended_at is None
        and row.ver == user.token_version
        and row.expires_at > _now()
    )


def used(db: Session, row: SignedIn, request: Request) -> None:
    """The session renewed a token: when, from where, and with which browser."""
    row.last_used_at = _now()
    row.address = address_of(request) or row.address
    agent = _agent(request)
    # An app's page in Box Desktop's window renews the same session: it stays
    # Box Desktop's in the list.
    if agent and not (row.user_agent or "").startswith((BOX_DESKTOP, BOX_SCREEN)):
        row.user_agent = agent
    db.commit()


def end(db: Session, sid: str, *, only_idle: bool = False) -> None:
    """This session renews nothing any more; the others go on."""
    query = update(SignedIn).where(SignedIn.id == sid, SignedIn.ended_at.is_(None))
    if only_idle:
        query = query.where(SignedIn.last_used_at < _now() - IDLE)
    db.execute(query.values(ended_at=_now()))
    db.commit()


def end_now(db: Session, user: User, row: SignedIn) -> None:
    """End it and the tokens it gave out; the caller publishes USER_REVOKED."""
    # Locked, so two of these at once can't leave a session behind.
    db.refresh(user, with_for_update=True)
    old = user.token_version
    row.ended_at = _now()
    user.token_version = old + 1
    db.flush()
    db.execute(
        update(SignedIn)
        .where(SignedIn.user_id == user.id, SignedIn.ver == old, SignedIn.ended_at.is_(None))
        .values(ver=old + 1)
    )
    db.commit()
    db.refresh(user)


def end_others(db: Session, user: User, sid: str | None) -> None:
    """Sign the member out everywhere but in the session ``sid``, which renews
    its token by itself. The caller commits, and publishes USER_REVOKED."""
    old = user.token_version
    user.token_version = old + 1
    if sid is not None:
        db.execute(
            update(SignedIn)
            .where(SignedIn.id == sid, SignedIn.user_id == user.id, SignedIn.ver == old)
            .values(ver=old + 1)
        )


def asking(request: Request) -> str | None:
    """The session asking: its token's, or the cookie's for an older token."""
    cookie = request.cookies.get(SESSION_COOKIE_NAME)
    return getattr(request.state, "session_id", None) or (session_id(cookie) if cookie else None)


def everyone(db: Session) -> list[tuple[User, SignedIn]]:
    """Every member's devices signed in now, the last used first: for the
    admins, who must know what reaches the box."""
    rows = db.execute(
        select(SignedIn, User)
        .join(User, User.id == SignedIn.user_id)
        .where(SignedIn.ended_at.is_(None))
        .order_by(SignedIn.last_used_at.desc(), SignedIn.id)
    ).all()
    return [(user, row) for row, user in rows if is_on(row, user)]


def list_of(db: Session, user: User) -> list[SignedIn]:
    """Where the member is signed in now, the last used first."""
    rows = db.execute(
        select(SignedIn)
        .where(SignedIn.user_id == user.id, SignedIn.ended_at.is_(None))
        .order_by(SignedIn.last_used_at.desc(), SignedIn.id)
    ).scalars()
    return [row for row in rows if is_on(row, user)]


# --- what the list says -------------------------------------------------------

# In this order: Edge and Opera also say Chrome, and Chrome also says Safari.
_BROWSERS = (
    (r"\bEdg(e|A|iOS)?/", "Edge"),
    (r"\b(OPR|Opera)/", "Opera"),
    (r"\bSamsungBrowser/", "Samsung Internet"),
    (r"\b(Firefox|FxiOS)/", "Firefox"),
    (r"\b(Chrome|Chromium|CriOS)/", "Chrome"),
    (r"\bVersion/[\d.]+.*\bSafari/", "Safari"),
)
_SYSTEMS = (
    (r"\biPhone\b", "iPhone"),
    (r"\biPad\b", "iPad"),
    (r"\bAndroid\b", "Android"),
    (r"\bCrOS\b", "ChromeOS"),
    (r"\bWindows\b", "Windows"),
    (r"\b(Macintosh|Mac OS X)\b", "Mac"),
    (r"\bLinux\b", "Linux"),
)


def _first(names: tuple[tuple[str, str], ...], agent: str) -> str | None:
    return next((name for pattern, name in names if re.search(pattern, agent)), None)


def describe(agent: str | None) -> dict[str, str | None]:
    """The browser and the system in a User-Agent, as people call them, and
    the app: ``box-desktop`` (from another device), ``box-screen`` (Box
    Desktop on the box's own screen) or None (a browser). Each page puts them
    in words."""
    agent = agent or ""
    if agent.startswith(BOX_SCREEN):
        return {"app": "box-screen", "browser": None, "system": None}
    return {
        "app": "box-desktop" if agent.startswith(BOX_DESKTOP) else None,
        "browser": _first(_BROWSERS, agent),
        "system": _first(_SYSTEMS, agent),
    }


def in_words(row: SignedIn) -> str:
    """For the family's activity (English, as its other lines)."""
    about = describe(row.user_agent)
    if about["app"] == "box-screen":
        return "Box Desktop at the box"
    where = " on ".join(part for part in (about["browser"], about["system"]) if part)
    if about["app"] == "box-desktop":
        return f"Box Desktop, {where}" if where else "Box Desktop"
    return where or "a device"


def online(row: SignedIn) -> bool:
    """In use now: an open page renews its token shortly before the token
    runs out, so a session renewed within one token's life is on a screen
    somewhere. Closed, it stays online until that time is up."""
    window = timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES + 1)
    return row.last_used_at > _now() - window


def view(row: SignedIn, current: str | None) -> dict[str, object]:
    # Through the box itself (ZOOMRIYA Connect) there's no address to show.
    own = row.address in (None, "127.0.0.1", "::1", "unknown")
    return {
        "id": row.id,
        **describe(row.user_agent),
        "address": None if own else row.address,
        "signed_in_at": row.created_at.isoformat(),
        "last_used_at": row.last_used_at.isoformat(),
        "current": row.id == current,
        "online": online(row),
    }
