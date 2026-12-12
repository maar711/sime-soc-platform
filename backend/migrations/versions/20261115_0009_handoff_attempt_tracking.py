"""Track webhook attempts separately from successful deliveries.

Revision ID: 0009_handoff_attempt_tracking
Revises: 0008_handoff_ack_api_key_scope
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_handoff_attempt_tracking"
down_revision: str | None = "0008_handoff_ack_api_key_scope"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "handoff_subscriptions",
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("handoff_subscriptions", "last_attempt_at")
