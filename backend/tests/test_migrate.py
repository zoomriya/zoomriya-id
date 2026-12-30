"""Starting on a database a newer release changed (after Reset the system)."""

from __future__ import annotations

from sqlalchemy import text

from app import migrate
from app.db import engine


def _stamp(revision: str) -> str:
    with engine.begin() as connection:
        before = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        connection.execute(text("UPDATE alembic_version SET version_num = :r"), {"r": revision})
    return before


def test_a_newer_database_doesnt_stop_the_service() -> None:
    before = _stamp("9999_from_the_future")
    try:
        assert migrate.main() == 0
    finally:
        assert _stamp(before) == "9999_from_the_future", "left as it was"


def test_an_up_to_date_database_stays() -> None:
    assert migrate.main() == 0
