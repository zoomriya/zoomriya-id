"""A person's sign-in locks after too many wrong passwords.

Five wrong passwords in a row for one person (SIGN_IN_LOCK_TRIES) lock their
sign-in for fifteen minutes (SIGN_IN_LOCK_MINUTES), wherever the tries come
from. While locked, even the right password is refused, so guessing stays
slow from any number of devices. This sits beside the limit per address in
app.main: that one stops one device trying many people; this one stops many
devices trying one person.

**Each try is counted before it is checked**, in one database step, and given
back when it was right. Tries that arrive together can't all slip in before
the first one is counted.

Three counts, so nobody can keep someone else out:

| Who is trying | Counted | Locks |
| --- | --- | --- |
| A device this person never signed in on | on their account | every such device |
| A device they signed in on before (a cookie) | for that device | that device |
| Someone signed in, typing the password again | for that person's pages | those pages |

Wrong codes at the second step count the same way, toward the same lock:
someone who has the password can't keep guessing six-digit codes either.

A name that isn't anyone's locks too, with the same words, so the answer
doesn't tell which names exist.

A wrong try older than the lock's length is forgotten, so a slip now and
then never adds up. Signing in clears the count: the right password, and for
someone with a second step, the right code after it (the password alone
doesn't, or it would wipe the count of wrong codes each time). An admin
setting a new password, or letting an admin back in at the box, clears the lock.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, status
from sqlalchemy import case, func, or_, update
from sqlalchemy.orm import Session

from app import activity
from app.config import settings
from app.models import User
from app.shared.rate_limit import RateLimitConfig, RateLimiter

#: Tries by known devices, by people already signed in, and at names that
#: aren't anyone's. In memory: ZOOMRIYA ID is one process.
tries = RateLimiter()


@dataclass(frozen=True)
class Try:
    """One try, already counted. Say how it went: ``was_right``, ``was_wrong``
    or ``give_back`` (right, but more is asked before signing in)."""

    was_right: Callable[[], None]
    was_wrong: Callable[[], None]
    give_back: Callable[[], None]


def _length() -> timedelta:
    return timedelta(minutes=settings.SIGN_IN_LOCK_MINUTES)


def _aware(moment: datetime | None) -> datetime | None:
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment


def _locked(seconds: int, what: str) -> HTTPException:
    minutes = max(1, math.ceil(seconds / 60))
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=(
            f"Too many wrong {what}. "
            f"Try again in {minutes} minute{'s' if minutes != 1 else ''}, "
            "or ask an admin to set a new password."
        ),
        headers={"Retry-After": str(max(1, seconds))},
    )


def _seconds_left(user: User) -> int:
    until = _aware(user.sign_in_locked_until)
    if until is None:
        return 0
    return max(0, math.ceil((until - datetime.now(UTC)).total_seconds()))


def _note_lock(db: Session, user: User, request: Request | None, what: str, where: str) -> None:
    activity.record(
        db,
        activity.SIGN_IN_FAILED,
        f"{where} locked for {settings.SIGN_IN_LOCK_MINUTES} minutes after "
        f"{settings.SIGN_IN_LOCK_TRIES} wrong {what}",
        member=user,
        request=request,
    )


# --- in memory: known devices, people signed in, names that aren't anyone's -----


def _rule() -> RateLimitConfig:
    return RateLimitConfig(
        requests=settings.SIGN_IN_LOCK_TRIES,
        window_seconds=settings.SIGN_IN_LOCK_MINUTES * 60,
        prefix="",
    )


def _in_memory(key: str, what: str, locked: Callable[[], None]) -> Try:
    rule = _rule()
    if tries.is_rate_limited(key, rule):
        raise _locked(tries.seconds_left(key, rule), what)

    def wrong() -> None:
        if tries.is_blocked(key, requests=rule.requests, window_seconds=rule.window_seconds):
            locked()
            raise _locked(tries.seconds_left(key, rule), what)

    return Try(
        was_right=lambda: tries.forget(key),
        was_wrong=wrong,
        give_back=lambda: tries.take_back(key),
    )


def for_nobody(username: str) -> Try:
    """A name that isn't anyone's: only a hash of what was typed is kept."""
    typed = hashlib.sha256(username.lower().encode()).hexdigest()
    return _in_memory(f"nobody:{typed}", "passwords", lambda: None)


def signed_in(db: Session, user: User, request: Request, *, what: str = "passwords") -> Try:
    """Someone signed in types their password again (or a code): five wrong
    ones, and these pages refuse for a while. Strangers trying to sign in as
    them don't count here, so they can't get in the way."""
    return _in_memory(
        f"signed-in:{user.id}",
        what,
        lambda: _note_lock(db, user, request, what, "Asking for the password again"),
    )


# --- the account's own count, in the database -----------------------------------


def _on_account(db: Session, user: User, request: Request | None, what: str) -> Try:
    now = datetime.now(UTC)
    count = case(
        (
            or_(User.last_failed_sign_in.is_(None), User.last_failed_sign_in <= now - _length()),
            1,
        ),
        else_=User.failed_sign_ins + 1,
    )
    counted = db.execute(
        update(User)
        .where(
            User.id == user.id,
            or_(User.sign_in_locked_until.is_(None), User.sign_in_locked_until <= now),
        )
        .values(
            failed_sign_ins=count,
            last_failed_sign_in=now,
            sign_in_locked_until=case(
                (count >= settings.SIGN_IN_LOCK_TRIES, now + _length()), else_=None
            ),
        )
        .returning(User.failed_sign_ins)
        .execution_options(synchronize_session=False)
    ).scalar_one_or_none()
    db.commit()
    db.refresh(user)
    if counted is None:
        raise _locked(_seconds_left(user), what)

    def right() -> None:
        clear(user)
        db.add(user)
        db.commit()

    def wrong() -> None:
        if counted >= settings.SIGN_IN_LOCK_TRIES:
            _note_lock(db, user, request, what, "Sign-in")
            db.refresh(user)
            raise _locked(_seconds_left(user), what)

    def give_back() -> None:
        db.execute(
            update(User)
            .where(User.id == user.id)
            .values(
                failed_sign_ins=func.greatest(User.failed_sign_ins - 1, 0),
                sign_in_locked_until=None,
            )
            .execution_options(synchronize_session=False)
        )
        db.commit()
        db.refresh(user)

    return Try(was_right=right, was_wrong=wrong, give_back=give_back)


def signing_in(
    db: Session,
    user: User,
    request: Request | None,
    device: str | None,
    *,
    what: str = "passwords",
) -> Try:
    """A try at signing in as ``user``; 429 with Retry-After when there are
    none left. ``device`` is the known device's id (app.known_devices), or
    None. ``what`` names what is tried, for the message."""
    if device is None:
        return _on_account(db, user, request, what)
    return _in_memory(
        f"device:{user.id}:{device}",
        what,
        lambda: _note_lock(db, user, request, what, "Sign-in on a known device"),
    )


def clear(user: User) -> None:
    """Forget wrong passwords and lift the lock (the caller commits)."""
    user.failed_sign_ins = 0
    user.last_failed_sign_in = None
    user.sign_in_locked_until = None
    tries.forget_all(f"device:{user.id}:")
    tries.forget(f"signed-in:{user.id}")
