"""Usernames are one whatever their capitals, and turning the second step off
ends every trusted device."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0014_usernames_and_trust"
down_revision: str | Sequence[str] | None = "0013_no_ai_keys"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # General Settings never allowed "Sarah" beside "sarah", so there should be
    # none. If there are, the oldest account keeps the name and the others get
    # their number after it: signing in must never have two answers.
    op.execute(
        """
        UPDATE users SET username = left(username, 100) || '-' || id
        WHERE EXISTS (
            SELECT 1 FROM users AS older
            WHERE lower(older.username) = lower(users.username) AND older.id < users.id
        )
        """
    )
    op.create_index("uq_users_username_lower", "users", [sa.text("lower(username)")], unique=True)
    op.add_column("users", sa.Column("second_step_mark", sa.String(32), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "second_step_mark")
    op.drop_index("uq_users_username_lower", table_name="users")
