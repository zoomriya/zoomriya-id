"""The family's activity, for admins (decision 28): what ZOOMRIYA ID writes
down itself, what apps report, and who may read it."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app.db import SessionLocal
from app.main import app
from app.models import Activity, User
from tests.helpers import API, TEST_PASSWORD, auth_headers, build_user


@pytest.fixture
def make_user() -> Iterator:
    created: list[int] = []

    def _make(*, role: str = "family") -> User:
        with SessionLocal() as db:
            user = build_user(f"pytest-act-{uuid.uuid4().hex[:12]}", role=role)
            db.add(user)
            db.commit()
            db.refresh(user)
            created.append(int(user.id))
            db.expunge(user)
            return user

    yield _make
    with SessionLocal() as db:
        db.execute(delete(Activity).where(Activity.member_id.in_(created)))
        db.execute(delete(User).where(User.id.in_(created)))
        db.commit()


def _lines(client: TestClient, admin: User, **query: object) -> list[dict]:
    answer = client.get(f"{API}/users/activity", params=query, headers=auth_headers(admin))
    assert answer.status_code == 200, answer.text
    return answer.json()["activity"]


def test_sign_ins_and_wrong_passwords_are_written_down(make_user) -> None:
    admin, member = make_user(role="admin"), make_user()
    with closing(TestClient(app)) as client:
        login = {"username": member.username, "password": TEST_PASSWORD}
        assert client.post(f"{API}/auth/login", json=login).status_code == 200
        wrong = {"username": member.username, "password": "not it at all"}
        assert client.post(f"{API}/auth/login", json=wrong).status_code == 401
        # A name that isn't a member's is never written down.
        nobody = {"username": "nobody-" + uuid.uuid4().hex, "password": "x"}
        assert client.post(f"{API}/auth/login", json=nobody).status_code == 401
        mine = _lines(client, admin, member=member.id)
        everyone = _lines(client, admin)
    assert [(line["kind"], line["what"]) for line in mine] == [
        ("sign-in-failed", "Wrong password"),
        ("sign-in", "Signed in"),
    ]
    assert mine[0]["member"] == member.username and mine[0]["source"] == "ZOOMRIYA ID"
    assert all(nobody["username"] not in line["what"] for line in everyone)


def test_account_changes_name_the_admin(make_user) -> None:
    admin, member = make_user(role="admin"), make_user()
    with closing(TestClient(app)) as client:
        headers = auth_headers(admin)
        client.patch(f"{API}/users/{member.id}", json={"role": "admin"}, headers=headers)
        client.patch(
            f"{API}/users/{member.id}",
            json={"password": "a temporary one", "temporary": True},
            headers=headers,
        )
        lines = _lines(client, admin, member=member.id)
    whats = [(line["kind"], line["what"], line["by"]) for line in lines]
    assert ("account", "Made an admin", admin.username) in whats
    assert ("password", "Password reset by an admin", admin.username) in whats


def test_apps_report_devices_and_share_links_only(make_user) -> None:
    admin, member = make_user(role="admin"), make_user()
    with closing(TestClient(app)) as client:
        headers = auth_headers(member)
        made = client.post(
            f"{API}/auth/me/activity",
            json={"kind": "share-link", "what": "Shared the album Trip", "app": "Family Photos"},
            headers=headers,
        )
        assert made.status_code == 204
        forged = client.post(
            f"{API}/auth/me/activity",
            json={"kind": "sign-in", "what": "Signed in", "app": "Family Photos"},
            headers=headers,
        )
        assert forged.status_code == 400
        [line] = _lines(client, admin, member=member.id, kind="share-link")
    assert (line["what"], line["source"]) == ("Shared the album Trip", "Family Photos")


def test_only_admins_read_it(make_user) -> None:
    member = make_user()
    with closing(TestClient(app)) as client:
        answer = client.get(f"{API}/users/activity", headers=auth_headers(member))
    assert answer.status_code == 403


def test_a_restore_from_a_backup_is_written_down(make_user) -> None:
    """The agent's line once the accounts are back: every admin reads it."""
    from app.restored import main

    admin = make_user(role="admin")
    assert main(["--date", "14 November 2026", "--by", "sarah"]) == 0
    with closing(TestClient(app)) as client:
        lines = _lines(client, admin)
    assert any(
        line["what"] == "This box was restored from the backup of 14 November 2026 by sarah"
        and line["source"] == "The box"
        for line in lines
    )


def test_a_line_written_many_times_in_a_day_comes_once(make_user) -> None:
    admin, member = make_user(role="admin"), make_user()
    noon = datetime.now(UTC).replace(hour=17, minute=0, second=0, microsecond=0)

    def line(what: str, at: datetime) -> Activity:
        return Activity(at=at, kind="sign-in", member_id=member.id, what=what, source="ZOOMRIYA ID")

    with SessionLocal() as db:
        db.add(line("Signed in", noon - timedelta(days=2)))
        db.flush()
        for n in range(3):
            db.add(line("Signed in", noon - timedelta(days=1, minutes=3 - n)))
            db.flush()
            db.add(line(f"Signed out a device: {n}", noon - timedelta(days=1)))
            db.flush()
        db.commit()
    with closing(TestClient(app)) as client:
        headers = auth_headers(admin)

        def page(number: int) -> dict:
            query = {"member": member.id, "page": number}
            answer = client.get(f"{API}/users/activity/days", params=query, headers=headers)
            assert answer.status_code == 200, answer.text
            return answer.json()

        first = page(1)
        assert [(one["what"], one["times"]) for one in first["activity"]] == [
            ("Signed out a device: 2", 1),
            ("Signed in", 3),
            ("Signed out a device: 1", 1),
            ("Signed out a device: 0", 1),
            ("Signed in", 1),
        ]
        assert first["total"] == 5
        with SessionLocal() as db:
            for n in range(18):
                db.add(line(f"Signed out a device: more {n}", noon))
            db.commit()
        assert len(page(1)["activity"]) == first["size"] == 20
        assert len(page(2)["activity"]) == 3
        # Fewer pages than asked for: the last one there is.
        assert page(9)["page"] == 2
        wrong = client.get(f"{API}/users/activity/days?kind=nothing", headers=headers)
        assert wrong.status_code == 400
        mine = client.get(f"{API}/users/activity/days", headers=auth_headers(member))
        assert mine.status_code == 403
