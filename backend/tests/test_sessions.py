"""Where a member is signed in (app.sessions): the list, signing out of one
device, and everywhere."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete
from zoomriya_identity import identity as id_format

from app import sessions
from app.db import SessionLocal
from app.main import app
from app.models import SignedIn, User
from tests.helpers import API, TEST_PASSWORD, bearer, build_user

WINDOWS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/143.0.0.0 Safari/537.36"
)
IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1"
)


@pytest.fixture
def member() -> Iterator[User]:
    with SessionLocal() as db:
        user = build_user(f"pytest-sessions-{uuid.uuid4().hex[:10]}", role="family")
        db.add(user)
        db.commit()
        db.refresh(user)
        db.expunge(user)
    yield user
    with SessionLocal() as db:
        db.execute(delete(User).where(User.id == user.id))
        db.commit()


def _device(user: User, agent: str, address: str = "192.168.2.20") -> tuple[TestClient, dict]:
    """A browser signed in as the member, and its bearer headers."""
    client = TestClient(app, headers={"User-Agent": agent, "X-Forwarded-For": address})
    answer = client.post(
        f"{API}/auth/login", json={"username": user.username, "password": TEST_PASSWORD}
    )
    assert answer.status_code == 200, answer.text
    return client, bearer(answer.json()["access_token"])


def _row(client: TestClient) -> SignedIn:
    with SessionLocal() as db:
        row = db.get(
            SignedIn, sessions.session_id(client.cookies.get(id_format.SESSION_COOKIE_NAME))
        )
        assert row is not None
        db.expunge(row)
        return row


def test_the_list_names_each_device_and_this_one(member) -> None:
    laptop, laptop_headers = _device(member, WINDOWS)
    phone, _ = _device(member, IPHONE, "192.168.2.31")
    listed = laptop.get(f"{API}/auth/me/sessions", headers=laptop_headers).json()
    assert [(s["browser"], s["system"], s["address"], s["current"]) for s in listed] == [
        ("Safari", "iPhone", "192.168.2.31", False),
        ("Chrome", "Windows", "192.168.2.20", True),
    ]
    # Nothing in it could sign anyone in.
    assert phone.cookies.get(id_format.SESSION_COOKIE_NAME) not in str(listed)


def test_one_device_is_signed_out_at_once_and_the_others_go_on(member) -> None:
    laptop, laptop_headers = _device(member, WINDOWS)
    phone, phone_headers = _device(member, IPHONE)
    tablet, _ = _device(member, "Mozilla/5.0 (iPad; CPU OS 19_1) Version/19.1 Safari/604.1")
    gone = _row(phone).id
    assert (
        laptop.delete(f"{API}/auth/me/sessions/{gone}", headers=laptop_headers).status_code == 204
    )

    assert phone.get(f"{API}/auth/me", headers=phone_headers).status_code == 401
    assert phone.post(f"{API}/auth/refresh").status_code == 401
    # The others' tokens are refused too (every app was told), and they renew.
    for client in (laptop, tablet):
        renewed = client.post(f"{API}/auth/refresh")
        assert renewed.status_code == 200
        headers = bearer(renewed.json()["access_token"])
        assert client.get(f"{API}/auth/me", headers=headers).status_code == 200
    listed = client.get(f"{API}/auth/me/sessions", headers=headers).json()
    assert gone not in [s["id"] for s in listed] and len(listed) == 2
    again = client.delete(f"{API}/auth/me/sessions/{gone}", headers=headers)
    assert again.status_code == 404


def test_nobody_signs_out_someone_elses_device(member) -> None:
    laptop, _ = _device(member, WINDOWS)
    with SessionLocal() as db:
        admin = build_user(f"pytest-sessions-{uuid.uuid4().hex[:10]}")
        db.add(admin)
        db.commit()
        db.refresh(admin)
        db.expunge(admin)
    try:
        other, headers = _device(admin, WINDOWS)
        answer = other.delete(f"{API}/auth/me/sessions/{_row(laptop).id}", headers=headers)
        assert answer.status_code == 404
        assert laptop.post(f"{API}/auth/refresh").status_code == 200
    finally:
        with SessionLocal() as db:
            db.execute(delete(User).where(User.id == admin.id))
            db.commit()


def test_everywhere(member) -> None:
    laptop, headers = _device(member, WINDOWS)
    phone, _ = _device(member, IPHONE)
    answer = laptop.delete(f"{API}/auth/me/sessions", headers=headers)
    assert answer.status_code == 204
    assert id_format.SESSION_COOKIE_NAME not in laptop.cookies
    assert phone.post(f"{API}/auth/refresh").status_code == 401


def test_a_new_password_ends_the_others(member) -> None:
    laptop, headers = _device(member, WINDOWS)
    phone, _ = _device(member, IPHONE)
    changed = laptop.post(
        f"{API}/auth/me/password",
        headers=headers,
        json={"current_password": TEST_PASSWORD, "new_password": "another-pass-123"},
    )
    assert phone.post(f"{API}/auth/refresh").status_code == 401
    listed = laptop.get(
        f"{API}/auth/me/sessions", headers=bearer(changed.json()["access_token"])
    ).json()
    assert [s["current"] for s in listed] == [True]


def test_signing_in_again_replaces_this_browsers_session(member) -> None:
    laptop, _ = _device(member, WINDOWS)
    first = _row(laptop).id
    answer = laptop.post(
        f"{API}/auth/login", json={"username": member.username, "password": TEST_PASSWORD}
    )
    listed = laptop.get(
        f"{API}/auth/me/sessions", headers=bearer(answer.json()["access_token"])
    ).json()
    assert len(listed) == 1 and listed[0]["id"] != first


def test_a_session_from_before_the_list_joins_it_once(member) -> None:
    laptop, _ = _device(member, WINDOWS)
    sid = _row(laptop).id
    with SessionLocal() as db:
        db.execute(delete(SignedIn).where(SignedIn.id == sid))
        db.commit()
    assert laptop.post(f"{API}/auth/refresh").status_code == 200
    assert _row(laptop).id == sid
    # Signed out, its cookie can't make a row again.
    cookie = laptop.cookies.get(id_format.SESSION_COOKIE_NAME)
    laptop.post(f"{API}/auth/logout")
    laptop.cookies.set(id_format.SESSION_COOKIE_NAME, cookie)
    assert laptop.post(f"{API}/auth/refresh").status_code == 401


def test_logout_with_the_token_alone(member) -> None:
    """A client that keeps no cookies still ends its own session only."""
    laptop, headers = _device(member, WINDOWS)
    phone, _ = _device(member, IPHONE)
    TestClient(app).post(f"{API}/auth/logout", headers=headers)
    assert laptop.post(f"{API}/auth/refresh").status_code == 401
    assert phone.post(f"{API}/auth/refresh").status_code == 200


def test_an_idle_logout_leaves_a_session_in_use(member) -> None:
    """Box Desktop's sign-in ran out, with General Settings open in that browser."""
    laptop, _ = _device(member, WINDOWS)
    cookie = laptop.cookies.get(id_format.SESSION_COOKIE_NAME)

    def idle_logout() -> None:
        desktop = TestClient(app)
        desktop.cookies.set(id_format.SESSION_COOKIE_NAME, cookie)
        desktop.post(f"{API}/auth/logout?idle=true")

    idle_logout()
    assert laptop.post(f"{API}/auth/refresh").status_code == 200
    with SessionLocal() as db:
        db.get(SignedIn, _row(laptop).id).last_used_at = datetime.now(UTC) - timedelta(minutes=30)
        db.commit()
    idle_logout()
    assert laptop.post(f"{API}/auth/refresh").status_code == 401


def test_box_desktop_stays_box_desktop_in_the_list(member) -> None:
    desktop, headers = _device(member, f"{sessions.BOX_DESKTOP} {WINDOWS}")
    desktop.post(f"{API}/auth/refresh", headers={"User-Agent": WINDOWS})
    [only] = desktop.get(f"{API}/auth/me/sessions", headers=headers).json()
    assert (only["app"], only["browser"], only["system"]) == ("box-desktop", "Chrome", "Windows")


@pytest.mark.parametrize(
    ("agent", "browser", "system"),
    [
        (WINDOWS, "Chrome", "Windows"),
        (WINDOWS + " Edg/143.0.0.0", "Edge", "Windows"),
        (IPHONE, "Safari", "iPhone"),
        (IPHONE.replace("Version/19.1", "CriOS/143.0"), "Chrome", "iPhone"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Firefox/145.0", "Firefox", "Mac"),
        (
            "Mozilla/5.0 (Linux; Android 16; Pixel 9) Chrome/143.0 Mobile Safari/537.36",
            "Chrome",
            "Android",
        ),
        ("curl/8.14", None, None),
        (None, None, None),
    ],
)
def test_the_browser_and_system(agent, browser, system) -> None:
    about = sessions.describe(agent)
    assert (about["browser"], about["system"]) == (browser, system)


@pytest.fixture
def admin() -> Iterator[User]:
    with SessionLocal() as db:
        user = build_user(f"pytest-sessions-admin-{uuid.uuid4().hex[:10]}", role="admin")
        db.add(user)
        db.commit()
        db.refresh(user)
        db.expunge(user)
    yield user
    with SessionLocal() as db:
        db.execute(delete(User).where(User.id == user.id))
        db.commit()


def test_an_admin_sees_every_members_devices(member, admin) -> None:
    _device(member, WINDOWS)
    _device(member, IPHONE, "192.168.2.31")
    console, console_headers = _device(admin, WINDOWS, "192.168.2.5")
    listed = console.get(f"{API}/users/sessions", headers=console_headers).json()
    theirs = [s for s in listed if s["member"]["id"] == member.id]
    assert [(s["browser"], s["system"], s["address"]) for s in theirs] == [
        ("Safari", "iPhone", "192.168.2.31"),
        ("Chrome", "Windows", "192.168.2.20"),
    ]
    assert theirs[0]["member"]["display_name"] == member.shown_name
    mine = [s for s in listed if s["member"]["id"] == admin.id]
    assert [s["current"] for s in mine] == [True]
    # Nothing in it could sign anyone in.
    assert "token" not in str(listed).lower()


def test_a_device_in_use_is_online(member, admin) -> None:
    laptop, _ = _device(member, WINDOWS)
    _device(member, IPHONE, "192.168.2.31")
    console, console_headers = _device(admin, WINDOWS, "192.168.2.5")
    # The laptop's page closed: no renewal for longer than a token lives.
    with SessionLocal() as db:
        db.get(SignedIn, _row(laptop).id).last_used_at = datetime.now(UTC) - timedelta(minutes=30)
        db.commit()
    listed = console.get(f"{API}/users/sessions", headers=console_headers).json()
    theirs = {s["system"]: s["online"] for s in listed if s["member"]["id"] == member.id}
    assert theirs == {"iPhone": True, "Windows": False}


def test_only_admins_see_every_device(member) -> None:
    laptop, headers = _device(member, WINDOWS)
    assert laptop.get(f"{API}/users/sessions", headers=headers).status_code == 403
