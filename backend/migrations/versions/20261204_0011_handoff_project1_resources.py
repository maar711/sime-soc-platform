"""Add Project 1 and per-resource handoff subscriptions.

Project 1 consumes unified events and initial alerts. Project 2 consumes
unified events and alerts. Project 3 consumes the same as Project 2 plus a
separate raw-events subscription. ``resource`` distinguishes those streams so
each one keeps an independent cursor.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_handoff_project1_resources"
down_revision: str | Sequence[str] | None = "0010_source_types_dns_dhcp_vpn"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSUMER_NEW = ("project_1", "project_2", "project_3")
_CONSUMER_OLD = ("project_2", "project_3")
_RESOURCES = ("events", "alerts", "raw_events")
_FORMATS_NEW = ("full", "core", "p2", "p3")
_FORMATS_OLD = ("full", "core")


def _enum_check(column: str, values: tuple[str, ...]) -> str:
    return "(" + column + ")::text = ANY (ARRAY[" + ", ".join(
        "'" + value + "'::character varying" for value in values
    ) + "]::text[])"


def upgrade() -> None:
    op.add_column(
        "handoff_subscriptions",
        sa.Column(
            "resource",
            sa.String(length=16),
            nullable=False,
            server_default="events",
            comment="events | alerts | raw_events — مجموعة البيانات المسلّمة",
        ),
    )
    op.create_index(
        "ix_handoff_subscriptions_resource",
        "handoff_subscriptions",
        ["resource"],
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_consumer"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions ADD CONSTRAINT "
        "ck_handoff_subscriptions_consumer CHECK ("
        + _enum_check("consumer", _CONSUMER_NEW)
        + ")"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_resource"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions ADD CONSTRAINT "
        "ck_handoff_subscriptions_resource CHECK ("
        + _enum_check("resource", _RESOURCES)
        + ")"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_format"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions ADD CONSTRAINT "
        "ck_handoff_subscriptions_format CHECK ("
        + _enum_check("format", _FORMATS_NEW)
        + ")"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_format"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions ADD CONSTRAINT "
        "ck_handoff_subscriptions_format CHECK ("
        + _enum_check("format", _FORMATS_OLD)
        + ")"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_resource"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions "
        "DROP CONSTRAINT IF EXISTS ck_handoff_subscriptions_consumer"
    )
    op.execute(
        "ALTER TABLE handoff_subscriptions ADD CONSTRAINT "
        "ck_handoff_subscriptions_consumer CHECK ("
        + _enum_check("consumer", _CONSUMER_OLD)
        + ")"
    )
    op.drop_index(
        "ix_handoff_subscriptions_resource",
        table_name="handoff_subscriptions",
    )
    op.drop_column("handoff_subscriptions", "resource")
