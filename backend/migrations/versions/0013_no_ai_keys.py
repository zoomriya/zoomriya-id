"""Outside AI apps can no longer reach the family's apps: their keys go, and
each member's switch for them."""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0013_no_ai_keys"
down_revision: str | Sequence[str] | None = "0012_signed_in"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ix_ai_keys_user_id", table_name="ai_keys")
    op.drop_table("ai_keys")
    op.execute("DELETE FROM user_app_access WHERE app = 'mcp'")


def downgrade() -> None:
    """The table comes back, empty: the keys are gone."""
    op.create_table(
        "ai_keys",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column(
            "user_id",
            sa.BigInteger(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(60), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_ai_keys_user_id", "ai_keys", ["user_id"])
