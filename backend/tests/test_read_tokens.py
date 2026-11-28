"""Myira's read-only tokens, for its digest in the box's free time."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app import accounts as identity
from app.config import settings
from app.db import SessionLocal
from app.main import app
from app.models import ROLE_FAMILY, User
from app.routes import read_tokens
from app.security import decode_access_token
from tests.helpers import API, build_user

client = TestClient(app)
SECRET = "m" * 40
URL = f"{API}/auth/read-token"


@pytest.fixture
def box(monkeypatch, tmp_path) -> Iterator[User]:
    """A box with Myira and Planner, Myira's secret, and one member."""
    secret = tmp_path / "myira-service.key"
    secret.write_text(SECRET)
    patched = replace(
        settings, INSTALLED_APPS=("planner", "myira"), MYIRA_SERVICE_KEY_FILE=str(secret)
    )
    monkeypatch.setattr(identity, "settings", patched)
    monkeypatch.setattr(read_tokens, "settings", patched)
    with SessionLocal() as db:
        user = build_user(f"pytest-read-{uuid.uuid4().hex[:10]}", role=ROLE_FAMILY)
        db.add(user)
        db.commit()
        db.refresh(user)
        db.expunge(user)
    yield user
    with SessionLocal() as db:
        db.execute(delete(User).where(User.id == user.id))
        db.commit()


def ask(member_id: int, secret: str = SECRET):
    return client.post(URL, json={"member_id": member_id}, headers={"X-Zoomriya-Service": secret})


def test_myira_gets_a_read_only_token_as_the_member(box) -> None:
    answer = ask(box.id)
    assert answer.status_code == 200, answer.text
    claims = decode_access_token(answer.json()["access_token"])
    assert claims["sub"] == str(box.id) and claims["scope"] == "read"
    assert claims["apps"] == ["planner", "myira"]


def test_only_myiras_service(box) -> None:
    assert ask(box.id, secret="wrong" * 10).status_code == 403
    assert client.post(URL, json={"member_id": box.id}).status_code == 403


def test_only_an_active_member_with_myira(box) -> None:
    assert ask(999_999_999).status_code == 404
    with SessionLocal() as db:
        identity.set_app_access(db, db.get(User, box.id), "myira", False)
        db.commit()
    assert ask(box.id).status_code == 403
    with SessionLocal() as db:
        identity.set_app_access(db, db.get(User, box.id), "myira", True)
        db.get(User, box.id).is_active = False
        db.commit()
    assert ask(box.id).status_code == 404


def test_no_secret_on_the_box_means_no_tokens(box, monkeypatch, tmp_path) -> None:
    patched = replace(read_tokens.settings, MYIRA_SERVICE_KEY_FILE=str(tmp_path / "none"))
    monkeypatch.setattr(read_tokens, "settings", patched)
    assert ask(box.id).status_code == 403
