"""Signing in and out, and your own account: ``/id/api/v1/auth/...``."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from functools import cache

import jwt
from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from zoomriya_identity import identity as id_format
from zoomriya_identity import levels

from app import accounts as identity
from app import (
    activity,
    avatars,
    known_devices,
    mail,
    password_rules,
    second_step,
    sessions,
    sign_in_lock,
)
from app.config import settings
from app.db import get_db
from app.deps import (
    AUTH_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    get_current_user,
    get_optional_user,
)
from app.models import SignedIn, User
from app.password_rules import MIN_PASSWORD_LENGTH
from app.security import (
    create_access_token,
    create_session_token,
    decode_session_token,
    hash_password,
    needs_rehash,
    public_keys,
    verify_password,
)

# Must match the themes the apps offer (packages/ui/src/types/theme.ts);
# "system" follows the device's light or dark setting.
THEMES = frozenset(
    {"system", "daylight", "midnight", "nightshade", "fjord", "graphite", "skylight", "linen"}
)
# The languages a member may choose: English and French for now, as on the
# box (ZOOMRIYA OS, box-desktop.md §5, decided 13 November 2026). The others
# come one at a time, after a native speaker's check.
LANGUAGES = frozenset({"en", "fr"})
DEFAULT_LANGUAGE = "en"

router = APIRouter()


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1)
    # The trusted-device token from an earlier code, for a client that keeps
    # its own (Box Desktop); browsers send the cookie instead.
    trusted_device: str | None = Field(default=None, max_length=2048)


class NewPasswordRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1)
    trusted_device: str | None = Field(default=None, max_length=2048)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


#: Login's answer when the password is temporary: the sign-in page asks for a
#: new one and sends both to ``/auth/login/new-password``.
NEW_PASSWORD_NEEDED = "new_password_needed"
#: Login's answer once the password is right but the emailed code comes first
#: (app.second_step): with a ticket for ``/auth/login/second-step`` and the
#: address the code went to, partly hidden. A trusted device skips it.
SECOND_STEP_NEEDED = "second_step_needed"
#: The cookie that trusts a device for the second step (thirty days). It goes
#: to ZOOMRIYA ID's sign-in routes only, as the session cookie does.
TRUST_COOKIE_NAME = "zoomriya_trusted_device"
NOT_SENT = "We couldn't send your sign-in code. Try again in a few minutes, or ask an admin."


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    # Seconds until the access token expires; renew it with POST /auth/refresh.
    expires_in: int


@cache
def _no_one() -> str:
    """A hash no password matches, made once, to check a name that isn't
    anyone's against."""
    return hash_password(secrets.token_urlsafe(32))


def _checked_login(db: Session, username: str, password: str, request: Request) -> User:
    user = identity.by_username(db, username)
    # Counted before it's checked. Locked after too many wrong passwords:
    # refused even with the right one, so guessing stays slow. A name that
    # isn't anyone's locks the same way, so that doesn't tell either.
    if user is not None:
        device = known_devices.device_of(request, user)
        attempt = sign_in_lock.signing_in(db, user, request, device)
    else:
        attempt = sign_in_lock.for_nobody(username.strip())
    # A name that isn't anyone's takes as long as a wrong password for one
    # that is (the same slow hash), so the wait doesn't tell which names exist.
    checked = verify_password(password, user.hashed_password if user is not None else _no_one())
    right = user is not None and checked
    if not right or user is None or not user.is_active:
        # Admins see wrong passwords for a member; a name that isn't one is
        # left out (never write down what someone typed by mistake).
        if user is not None:
            activity.record(
                db,
                activity.SIGN_IN_FAILED,
                "Wrong password" if user.is_active else "Tried to sign in to a turned-off account",
                member=user,
                request=request,
            )
        if right:
            attempt.give_back()
        else:
            attempt.was_wrong()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if user.has_second_step:
        # The count clears at the right code instead (routes.second_step):
        # otherwise each right password would wipe the wrong codes counted so
        # far, and codes could be guessed without end.
        attempt.give_back()
    else:
        attempt.was_right()
    return user


def password_again(db: Session, user: User, password: str, request: Request) -> bool:
    """Someone signed in types their password again. Wrong ones are counted and
    written in the activity; 429 after too many (app.sign_in_lock)."""
    attempt = sign_in_lock.signed_in(db, user, request)
    if verify_password(password, user.hashed_password):
        attempt.was_right()
        return True
    activity.record(
        db,
        activity.SIGN_IN_FAILED,
        "Wrong password, while signed in",
        member=user,
        request=request,
    )
    attempt.was_wrong()
    return False


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse | JSONResponse:
    user = _checked_login(db, payload.username, payload.password, request)
    if user.password_temporary:
        # No token for a temporary password: they choose their own first.
        return JSONResponse(
            {
                "detail": "Choose your own password to finish signing in",
                "code": NEW_PASSWORD_NEEDED,
            },
            status_code=status.HTTP_403_FORBIDDEN,
        )

    # An older hash is replaced now, while the password is at hand.
    if needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(payload.password)
        db.add(user)
        db.commit()
    return _after_password(response, user, db, request, payload.trusted_device)


@router.post("/login/new-password", response_model=TokenResponse)
def login_with_new_password(
    payload: NewPasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """The first sign-in after an admin set a temporary password: the
    temporary one, and the member's own, which replaces it. Rate-limited
    with ``/auth/login``."""
    user = _checked_login(db, payload.username, payload.password, request)
    if not user.password_temporary:
        raise HTTPException(status_code=400, detail="Sign in with your password")
    if payload.new_password == payload.password:
        raise HTTPException(status_code=400, detail="Choose a password you are not using now")
    password_rules.check(payload.new_password, user.username, user.display_name)
    user.hashed_password = hash_password(payload.new_password)
    user.password_temporary = False
    db.add(user)
    db.commit()
    db.refresh(user)
    activity.record(db, activity.PASSWORD, "Chose their own password", member=user, request=request)
    return _after_password(response, user, db, request, payload.trusted_device)


def _after_password(
    response: Response,
    user: User,
    db: Session,
    request: Request,
    trusted_device: str | None = None,
) -> TokenResponse | JSONResponse:
    """The password was right: signed in, or the emailed code first (not on
    a device that passed it lately)."""
    if user.has_second_step:
        token = trusted_device or request.cookies.get(TRUST_COOKIE_NAME)
        if not second_step.is_trusted(user, token):
            return _send_code(db, user)
        # Signed in with the password alone on a trusted device: that clears
        # the count of wrong tries, as the right code would.
        sign_in_lock.clear(user)
        db.commit()
    activity.record(db, activity.SIGN_IN, "Signed in", member=user, request=request)
    return new_session(response, user, db, request)


def _send_code(db: Session, user: User) -> JSONResponse:
    address = user.second_step_email or ""
    try:
        second_step.send_code(db, user, second_step.CHECK, address)
    except second_step.TooSoon:
        pass  # The code sent moments ago still works.
    except mail.MailError:
        return JSONResponse(
            {"detail": NOT_SENT},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return JSONResponse(
        {
            "detail": "Enter the code we sent to your email",
            "code": SECOND_STEP_NEEDED,
            "ticket": second_step.create_ticket(user.id, user.token_version),
            "sent_to": second_step.masked(address),
        },
        status_code=status.HTTP_403_FORBIDDEN,
    )


def new_session(response: Response, user: User, db: Session, request: Request) -> TokenResponse:
    """Signed in: a session for this device (app.sessions), in the place of
    the one this browser had, and its first access token."""
    before = request.cookies.get(SESSION_COOKIE_NAME)
    if before:
        sessions.end(db, sessions.session_id(before))
    session = create_session_token(user.id, user.token_version)
    sessions.start(db, user, session, request)
    _set_session_cookie(response, session, settings.JWT_SESSION_EXPIRE_DAYS * 86400)
    # Strangers' wrong passwords don't keep this device out (app.known_devices).
    if known_devices.device_of(request, user) is None:
        _set_cookie(
            response,
            known_devices.COOKIE_NAME,
            known_devices.create(user),
            known_devices.DAYS * 86400,
            SESSION_COOKIE_PATH,
        )
    return _issue_token(response, user, db, sessions.session_id(session))


def _issue_token(response: Response, user: User, db: Session, session_id: str) -> TokenResponse:
    """A fresh access token, in the body and in the shared cookie.

    Both cookies are HttpOnly, so page scripts can't read them. The access
    token's has ``Path=/``, so it reaches every app behind the gateway; the
    page also keeps the body's token and sends it as ``Authorization:
    Bearer``. The session's goes to ZOOMRIYA ID alone (``SESSION_COOKIE_PATH``).
    """
    lifetime = settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
    token = create_access_token(
        user_id=user.id,
        token_version=user.token_version,
        role=user.role,
        apps=identity.apps_for(db, user),
        session=session_id,
    )
    _set_cookie(response, AUTH_COOKIE_NAME, token, lifetime)
    return TokenResponse(access_token=token, expires_in=lifetime)


#: Where the browser sends the session cookie: ZOOMRIYA ID's sign-in routes
#: (``/auth/refresh``, ``/auth/logout``) and nowhere else. It renews tokens
#: for every app for 30 days, so no app's server may ever be handed it; the
#: apps get the 15-minute access token only.
SESSION_COOKIE_PATH = f"{settings.api_prefix}/auth"


def _set_cookie(response: Response, name: str, value: str, max_age: int, path: str = "/") -> None:
    response.set_cookie(
        key=name,
        value=value,
        max_age=max_age,
        httponly=True,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite="lax",
        path=path,
    )


def _delete_cookie(response: Response, name: str, path: str = "/") -> None:
    response.delete_cookie(
        key=name, path=path, secure=settings.AUTH_COOKIE_SECURE, httponly=True, samesite="lax"
    )


def _set_session_cookie(response: Response, session: str, max_age: int) -> None:
    """The session cookie, for ZOOMRIYA ID's sign-in routes only. One from
    before, which every app was sent (``Path=/``), is taken away."""
    _set_cookie(response, SESSION_COOKIE_NAME, session, max_age, SESSION_COOKIE_PATH)
    _delete_cookie(response, SESSION_COOKIE_NAME)


def set_trust_cookie(response: Response, token: str) -> None:
    _set_cookie(
        response, TRUST_COOKIE_NAME, token, second_step.TRUST_DAYS * 86400, SESSION_COOKIE_PATH
    )


def _clear_cookies(response: Response) -> None:
    _delete_cookie(response, AUTH_COOKIE_NAME)
    _delete_cookie(response, SESSION_COOKIE_NAME, SESSION_COOKIE_PATH)
    # And a session cookie from before it had its own path.
    _delete_cookie(response, SESSION_COOKIE_NAME)


def _session_user(db: Session, token: str, request: Request) -> tuple[User, SignedIn] | None:
    """The member a session that is still on belongs to, and its row."""
    try:
        claims = decode_session_token(token)
        user = db.get(User, int(claims["sub"]))
        version = int(claims.get("ver", 0))
        until = datetime.fromtimestamp(int(claims["exp"]), UTC)
    except (jwt.InvalidTokenError, KeyError, ValueError, TypeError):
        return None
    if user is None or not user.is_active:
        return None
    row = db.get(SignedIn, sessions.session_id(token))
    if row is None:
        # From before sessions had rows (its own version says whether it's
        # still on), or a database restored from an earlier backup.
        if user.token_version != version:
            return None
        row = sessions.start(db, user, token, request, expires_at=until)
    if row is None or not sessions.is_on(row, user):
        return None
    sessions.used(db, row, request)
    return user, row


@router.post("/refresh", response_model=TokenResponse)
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse | JSONResponse:
    """Renew the 15-minute access token from the session cookie.

    Only the session cookie ZOOMRIYA ID signed renews a token. The old HS256
    tokens from before ZOOMRIYA ID are no longer traded for a session: anyone
    holding Photos' old shared secret could have signed one for any member.
    """
    session = request.cookies.get(SESSION_COOKIE_NAME)
    if session:
        found = _session_user(db, session, request)
        if found is not None:
            user, row = found
            seconds_left = max(int((row.expires_at - datetime.now(UTC)).total_seconds()), 1)
            # The same session, for as long as it had left, at its own path:
            # a browser signed in before the cookie had one moves over here,
            # with nobody signing in again.
            _set_session_cookie(response, session, seconds_left)
            return _issue_token(response, user, db, row.id)

    # Returned, not raised: a raised error drops the injected response, and
    # its cookie deletions with it. A dead cookie left behind makes the web
    # app's /login send the browser back to / forever.
    expired = JSONResponse({"detail": "Session expired"}, status_code=status.HTTP_401_UNAUTHORIZED)
    _clear_cookies(expired)
    return expired


@router.get("/jwks.json")
def jwks(response: Response) -> dict[str, object]:
    """The public key every app checks ZOOMRIYA ID tokens with. Public by design."""
    response.headers["Cache-Control"] = "public, max-age=300"
    return public_keys()


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    idle: bool = False,
    current_user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Sign out on this device; the member's others stay signed in
    (``DELETE /auth/me/sessions`` ends them all). The session is the cookie's,
    so it works with an expired token too, or else the token's. This device
    is no longer trusted to skip the emailed code.

    ``idle``: only if nothing renewed the session lately. Box Desktop asks
    this when its own sign-in ran out, as an app open in the same browser may
    still be using the session."""
    cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie:
        sessions.end(db, sessions.session_id(cookie), only_idle=idle)
    elif current_user is not None and request.state.session_id:
        sessions.end(db, request.state.session_id, only_idle=idle)
    _clear_cookies(response)
    _delete_cookie(response, TRUST_COOKIE_NAME, SESSION_COOKIE_PATH)
    return {"message": "Logged out"}


@router.get("/me/sessions")
def my_sessions(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, object]]:
    """Where you're signed in, the last used first; ``current`` is this device."""
    this = sessions.asking(request)
    return [sessions.view(row, this) for row in sessions.list_of(db, current_user)]


@router.delete("/me/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def end_my_session(
    session_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Sign out another of your devices, at once. Your other devices renew
    their token by themselves and stay signed in."""
    row = db.get(SignedIn, session_id)
    if row is None or not sessions.is_on(row, current_user):
        raise HTTPException(status_code=404, detail="That device is already signed out")
    device = sessions.in_words(row)
    sessions.end_now(db, current_user, row)
    identity.publish(db, id_format.USER_REVOKED, current_user)
    activity.record(
        db, activity.SIGN_IN, f"Signed out a device: {device}", member=current_user, request=request
    )


@router.delete("/me/sessions", status_code=status.HTTP_204_NO_CONTENT)
def end_all_my_sessions(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Sign out everywhere, this device too."""
    current_user.token_version += 1
    db.add(current_user)
    db.commit()
    identity.publish(db, id_format.USER_REVOKED, current_user)
    activity.record(
        db, activity.SIGN_IN, "Signed out everywhere", member=current_user, request=request
    )
    _clear_cookies(response)
    _delete_cookie(response, TRUST_COOKIE_NAME, SESSION_COOKIE_PATH)


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=128)


class PreferencesUpdateRequest(BaseModel):
    # Send a field to change it; null goes back to the app default.
    theme: str | None = Field(default=None, max_length=32)
    language: str | None = Field(default=None, max_length=16)


class PlaceRequest(BaseModel):
    # "CA-AB"; None: the family's again.
    place: str | None = Field(default=None, max_length=8)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


#: How far back a child's General Settings shows their guardians' changes.
CHANGES_SHOWN_DAYS = 14


def _as_child(user: User, db: Session) -> dict[str, object]:
    if identity.level_of(user) == levels.ADULT:
        return {}
    since = datetime.now(UTC) - timedelta(days=CHANGES_SHOWN_DAYS)
    return {
        "guardians": [g.shown_name for g in identity.guardians_of(db, user)],
        "guardian_changes": [
            change
            for change in identity.recent_changes(db, user, limit=5)
            if datetime.fromisoformat(change["at"]) >= since
        ],
    }


def _serialize_me(user: User, db: Session) -> dict[str, object]:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.shown_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "avatar_version": user.avatar_ref,
        # The apps this member may open (the app switcher reads this).
        "apps": identity.apps_for(db, user),
        # Child, teen or adult; and the children whose pages General Settings'
        # sidebar lists for a guardian.
        "level": identity.level_of(user),
        "children": [
            {
                "id": child.id,
                "display_name": child.shown_name,
                "avatar_version": child.avatar_ref,
                "unseen": identity.unseen_changes(db, user, child),
            }
            for child in identity.children_of(db, user)
        ],
        # A child's or teen's own: who their guardians are, and what they
        # changed lately (they're told, decision H6).
        **_as_child(user, db),
        # Their province or state (Myira, holidays, time zone), and the family's.
        "place": identity.place_view(user),
        # The second sign-in step: on or not, its address, and whether the
        # family's email is set up so it can be turned on.
        "second_step": second_step.view(db, user),
        "preferences": {
            # None: the app default, or what this browser last used.
            "theme": user.theme,
            "language": user.language or DEFAULT_LANGUAGE,
        },
    }


@router.get("/me")
def me(
    db: Session = Depends(get_db), current_user: User = Depends(get_current_user)
) -> dict[str, object]:
    return _serialize_me(current_user, db)


@router.patch("/me")
def update_me(
    payload: ProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    """Change your own display name (empty falls back to the username)."""
    current_user.display_name = (payload.display_name or "").strip() or None
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    identity.publish(db, id_format.USER_UPDATED, current_user)
    return _serialize_me(current_user, db)


@router.patch("/me/preferences")
def update_my_preferences(
    payload: PreferencesUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    """Save your theme and language on your account (they follow you to every device)."""
    sent = payload.model_fields_set
    if "theme" in sent:
        if payload.theme is not None and payload.theme not in THEMES:
            raise HTTPException(status_code=400, detail="Unknown theme")
        current_user.theme = payload.theme
    if "language" in sent:
        if payload.language is not None and payload.language not in LANGUAGES:
            raise HTTPException(status_code=400, detail="Unsupported language")
        current_user.language = payload.language
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    return _serialize_me(current_user, db)


@router.get("/places")
def place_choices(_: User = Depends(get_current_user)) -> dict[str, object]:
    """The countries and their provinces or states a member may choose."""
    return identity.place_choices()


@router.put("/me/place")
def set_my_place(
    payload: PlaceRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    """Where you live, when not with the family (at university elsewhere);
    null: the family's again. A child's is set by a parent, on their page."""
    if identity.level_of(current_user) == levels.CHILD:
        raise HTTPException(status_code=403, detail="A parent sets where a child lives")
    try:
        current_user.place = identity.checked_place(payload.place)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    # Every app's member list hears it (Myira, Family Planner).
    identity.publish(db, id_format.USER_UPDATED, current_user)
    return _serialize_me(current_user, db)


@router.post("/me/password", response_model=TokenResponse)
def change_my_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TokenResponse:
    """Change your own password. Every other session is signed out; this one
    gets a fresh token so it stays signed in."""
    if not password_again(db, current_user, payload.current_password, request):
        raise HTTPException(status_code=400, detail="Your current password is not correct")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="Choose a password you are not using now")
    password_rules.check(payload.new_password, current_user.username, current_user.display_name)
    current_user.hashed_password = hash_password(payload.new_password)
    current_user.password_temporary = False
    current_user.token_version += 1
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    identity.publish(db, id_format.USER_REVOKED, current_user)
    activity.record(
        db, activity.PASSWORD, "Changed their password", member=current_user, request=request
    )
    # The old session cookie carries the old version, so this one gets a new one.
    return new_session(response, current_user, db, request)


@router.post("/me/avatar")
def upload_my_avatar(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    """Set your profile photo (the browser sends the square you cropped)."""
    # A plain ``def``: resizing runs in a worker thread, and nobody waits for it.
    data = file.file.read(avatars.MAX_UPLOAD_BYTES + 1)
    try:
        webp = avatars.render_avatar(data)
    except avatars.AvatarError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    old_path = current_user.avatar_path
    current_user.avatar_path = avatars.save_avatar(int(current_user.id), webp)
    current_user.avatar_version += 1
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    avatars.delete_avatar_file(old_path)
    identity.publish(db, id_format.USER_UPDATED, current_user)
    return _serialize_me(current_user, db)


@router.delete("/me/avatar")
def remove_my_avatar(
    db: Session = Depends(get_db), current_user: User = Depends(get_current_user)
) -> dict[str, object]:
    """Go back to initials."""
    old_path = current_user.avatar_path
    current_user.avatar_path = None
    current_user.avatar_version += 1
    db.add(current_user)
    db.commit()
    db.refresh(current_user)
    avatars.delete_avatar_file(old_path)
    identity.publish(db, id_format.USER_UPDATED, current_user)
    return _serialize_me(current_user, db)
