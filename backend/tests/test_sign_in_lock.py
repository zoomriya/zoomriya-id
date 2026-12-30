"""A person's sign-in locks for 15 minutes after 5 wrong passwords
(app.sign_in_lock), and an admin or the box can lift it."""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.config import settings
from app.db import SessionLocal
from app.main import app
from app.models import Activity, User
from app.recover_admin import recover_admin
from tests.helpers import API, TEST_PASSWORD, auth_headers, build_user

WRONG = "not-the-password"


@pytest.fixture
def make_user() -> Iterator:
    created: list[int] = []

    def _make(*, role: str = "family") -> User:
        db = SessionLocal()
        try:
            user = build_user(f"pytest-lock-{uuid.uuid4().hex[:12]}", role=role)
            db.add(user)
            db.commit()
            db.refresh(user)
            created.append(int(user.id))
            db.expunge(user)
            return user
        finally:
            db.close()

    yield _make
    db = SessionLocal()
    try:
        db.execute(delete(Activity).where(Activity.member_id.in_(created)))
        db.execute(delete(Activity).where(Activity.by_id.in_(created)))
        db.execute(delete(User).where(User.id.in_(created)))
        db.commit()
    finally:
        db.close()


def _login(client: TestClient, user: User, password: str):
    return client.post(f"{API}/auth/login", json={"username": user.username, "password": password})


def _set(user: User, **values) -> None:
    db = SessionLocal()
    try:
        row = db.get(User, user.id)
        for name, value in values.items():
            setattr(row, name, value)
        db.commit()
    finally:
        db.close()


def _row(user: User) -> User:
    db = SessionLocal()
    try:
        row = db.get(User, user.id)
        db.expunge(row)
        return row
    finally:
        db.close()


def test_the_defaults_are_five_tries_and_fifteen_minutes() -> None:
    assert settings.SIGN_IN_LOCK_TRIES == 5
    assert settings.SIGN_IN_LOCK_MINUTES == 15


def test_four_wrong_then_the_right_password_signs_in_and_forgets_them(make_user) -> None:
    user = make_user()
    client = TestClient(app)
    for _ in range(4):
        assert _login(client, user, WRONG).status_code == 401
    assert _login(client, user, TEST_PASSWORD).status_code == 200
    assert _row(user).failed_sign_ins == 0


def test_the_fifth_wrong_password_locks_even_the_right_one_out(make_user) -> None:
    user = make_user()
    client = TestClient(app)
    for _ in range(4):
        assert _login(client, user, WRONG).status_code == 401
    fifth = _login(client, user, WRONG)
    assert fifth.status_code == 429
    assert "Try again in 15 minutes" in fifth.json()["detail"]
    assert 0 < int(fifth.headers["Retry-After"]) <= 15 * 60
    refused = _login(client, user, TEST_PASSWORD)
    assert refused.status_code == 429


def test_the_lock_counts_tries_from_every_device(make_user) -> None:
    user = make_user()
    for _ in range(4):
        assert _login(TestClient(app), user, WRONG).status_code == 401
    assert _login(TestClient(app), user, WRONG).status_code == 429


def test_the_lock_ends_after_its_time(make_user) -> None:
    user = make_user()
    _set(user, sign_in_locked_until=datetime.now(UTC) - timedelta(seconds=1))
    assert _login(TestClient(app), user, TEST_PASSWORD).status_code == 200
    assert _row(user).sign_in_locked_until is None


def test_old_wrong_passwords_are_forgotten(make_user) -> None:
    user = make_user()
    _set(
        user,
        failed_sign_ins=4,
        last_failed_sign_in=datetime.now(UTC) - timedelta(minutes=16),
    )
    assert _login(TestClient(app), user, WRONG).status_code == 401
    assert _row(user).failed_sign_ins == 1


def test_the_lock_is_written_in_the_familys_activity(make_user) -> None:
    user = make_user()
    client = TestClient(app)
    for _ in range(5):
        _login(client, user, WRONG)
    db = SessionLocal()
    try:
        lines = (
            db.execute(select(Activity.what).where(Activity.member_id == user.id)).scalars().all()
        )
    finally:
        db.close()
    assert "Sign-in locked for 15 minutes after 5 wrong passwords" in lines


def test_a_name_that_isnt_a_member_answers_the_same(make_user) -> None:
    """Which names exist doesn't show, not even by which ones lock."""

    def answers(name: str) -> list[tuple[int, str]]:
        client = TestClient(app)
        got = [
            client.post(
                f"{API}/auth/login",
                json={"username": name, "password": WRONG},
                headers={"X-Forwarded-For": f"10.0.1.{n}"},
            )
            for n in range(6)
        ]
        return [(r.status_code, r.json()["detail"]) for r in got]

    nobody = answers(f"pytest-nobody-{uuid.uuid4().hex[:8]}")
    assert nobody == answers(make_user().username)
    assert [code for code, _ in nobody] == [401] * 4 + [429] * 2


def test_tries_that_arrive_together_are_all_counted(make_user, monkeypatch) -> None:
    user = make_user()
    checked = []
    monkeypatch.setattr(
        "app.routes.auth.verify_password", lambda *_: (checked.append(1), time.sleep(0.05))[0]
    )
    client = TestClient(app)
    codes: list[int] = []

    def try_one(number: int) -> None:
        answer = client.post(
            f"{API}/auth/login",
            json={"username": user.username, "password": WRONG},
            headers={"X-Forwarded-For": f"10.0.0.{number}"},
        )
        codes.append(answer.status_code)

    threads = [threading.Thread(target=try_one, args=(n,)) for n in range(24)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(checked) == 5, "only five passwords were looked at"
    assert sorted(codes) == [401] * 4 + [429] * 20


def test_strangers_cant_lock_out_a_device_signed_in_on_before(make_user) -> None:
    user = make_user()
    own = TestClient(app)
    assert _login(own, user, TEST_PASSWORD).status_code == 200
    stranger = TestClient(app)
    for _ in range(5):
        last = _login(stranger, user, WRONG)
    assert last.status_code == 429
    assert _login(TestClient(app), user, TEST_PASSWORD).status_code == 429
    # Their own device still gets in, and still has only five tries itself.
    assert _login(own, user, TEST_PASSWORD).status_code == 200
    for _ in range(5):
        last = _login(own, user, WRONG)
    assert last.status_code == 429
    assert _login(own, user, TEST_PASSWORD).status_code == 429


def test_another_members_device_isnt_known(make_user) -> None:
    client = TestClient(app)
    assert _login(client, make_user(), TEST_PASSWORD).status_code == 200
    victim = make_user()
    for _ in range(5):
        _login(client, victim, WRONG)
    assert _row(victim).sign_in_locked_until is not None


@pytest.mark.parametrize(
    ("path", "body", "refused"),
    [
        ("/auth/me/confirm-password", {"password": WRONG}, 401),
        ("/auth/me/second-step/off", {"password": WRONG}, 400),
        ("/auth/second-step/setup", {"password": WRONG, "email": "a@b.example"}, 400),
        (
            "/auth/me/password",
            {"current_password": WRONG, "new_password": "another-pass-88"},
            400,
        ),
    ],
)
def test_wrong_passwords_while_signed_in_are_counted(make_user, path, body, refused) -> None:
    user = make_user()
    client = TestClient(app)
    codes = [client.post(API + path, json=body, headers=auth_headers(user)).status_code]
    codes += [
        client.post(API + path, json=body, headers=auth_headers(user)).status_code for _ in range(4)
    ]
    assert codes == [refused] * 4 + [429]
    right = client.post(
        f"{API}/auth/me/confirm-password",
        json={"password": TEST_PASSWORD},
        headers=auth_headers(user),
    )
    assert right.status_code == 429
    # Only these pages: signing in has its own count.
    assert _login(TestClient(app), user, TEST_PASSWORD).status_code == 200


def test_a_wrong_password_says_so_while_signed_in(make_user) -> None:
    answer = TestClient(app).post(
        f"{API}/auth/me/confirm-password",
        json={"password": WRONG},
        headers=auth_headers(make_user()),
    )
    assert answer.status_code == 401 and answer.json()["code"] == "wrong_password"


def test_an_admin_setting_a_new_password_lifts_the_lock(make_user) -> None:
    admin = make_user(role="admin")
    member = make_user()
    _set(member, sign_in_locked_until=datetime.now(UTC) + timedelta(minutes=10))
    client = TestClient(app)
    changed = client.patch(
        f"{API}/users/{member.id}",
        json={"password": "new-pass-5678"},
        headers=auth_headers(admin),
    )
    assert changed.status_code == 200, changed.text
    assert _row(member).sign_in_locked_until is None
    # A password set by an admin is temporary: the member chooses their own.
    assert _login(client, member, "new-pass-5678").status_code == 403


def test_letting_an_admin_back_in_at_the_box_lifts_the_lock(make_user) -> None:
    admin = make_user(role="admin")
    _set(
        admin,
        failed_sign_ins=3,
        sign_in_locked_until=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert recover_admin(admin.username, "back-in-5678")
    row = _row(admin)
    assert row.sign_in_locked_until is None
    assert row.failed_sign_ins == 0
