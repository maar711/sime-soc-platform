"""Allow repeated identical raw log lines.

Revision ID: 0006_raw_event_hash_nonunique
Revises: 0005_events
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_raw_event_hash_nonunique"
down_revision: str | None = "0005_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "raw_events",
        sa.Column("collector_type", sa.String(length=32), nullable=True),
    )
    op.drop_constraint("uq_raw_events_hash", "raw_events", type_="unique")
    op.create_index("ix_raw_events_hash", "raw_events", ["payload_hash"], unique=False)


def downgrade() -> None:
    duplicates = op.get_bind().execute(
        sa.text(
            "SELECT payload_hash FROM raw_events "
            "WHERE payload_hash IS NOT NULL "
            "GROUP BY payload_hash HAVING count(*) > 1 LIMIT 1"
        )
    ).first()
    if duplicates:
        raise RuntimeError(
            "Cannot restore uq_raw_events_hash: repeated raw payloads exist."
        )
    op.drop_index("ix_raw_events_hash", table_name="raw_events")
    op.create_unique_constraint("uq_raw_events_hash", "raw_events", ["payload_hash"])
    op.drop_column("raw_events", "collector_type")
