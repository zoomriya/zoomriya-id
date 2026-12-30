"""Bring the database up to date before the service starts (its unit runs this).

After Reset the system, or going back to a restore point, the box may have an
earlier ZOOMRIYA ID than the one that last changed the database, which stays as
it is. Then there is nothing to bring up to date: the service starts, so the
admins can sign in and install the update. Every change to the schema keeps
the release before working (columns are added first and removed later).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from app.db import engine

logger = logging.getLogger(__name__)
BACKEND = Path(__file__).resolve().parent.parent


def newer_than_us(current: tuple[str, ...], known: set[str]) -> bool:
    return any(revision not in known for revision in current)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "migrations"))
    known = {script.revision for script in ScriptDirectory.from_config(config).walk_revisions()}
    with engine.connect() as connection:
        current = MigrationContext.configure(connection).get_current_heads()
    if newer_than_us(current, known):
        logger.warning(
            "The accounts are from a newer ZOOMRIYA ID (%s): starting as it is. Update the box.",
            ", ".join(current),
        )
        return 0
    command.upgrade(config, "head")
    return 0


if __name__ == "__main__":
    sys.exit(main())
