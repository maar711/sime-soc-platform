"""Add a consumer-only permission for acknowledging handoff cursors.

Revision ID: 0007_handoff_ack_permission
Revises: 0006_raw_event_hash_nonunique
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_handoff_ack_permission"
down_revision: str | None = "0006_raw_event_hash_nonunique"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PREVIOUS_CODES = (
    "'dashboard:read', 'events:read', 'events:write', 'events:export', "
    "'alerts:read', 'alerts:write', 'assets:read', 'assets:write', "
    "'sources:read', 'sources:write', 'rules:read', 'rules:write', "
    "'quality:read', 'quality:reprocess', 'health:read', 'health:write', "
    "'users:admin', 'audit:read', 'handoff:read', 'handoff:admin', 'system:admin'"
)


def upgrade() -> None:
    op.drop_constraint(op.f("ck_permissions_code"), "permissions", type_="check")
    op.create_check_constraint(
        op.f("ck_permissions_code"),
        "permissions",
        f"code IN ({_PREVIOUS_CODES}, 'handoff:ack')",
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            "DELETE FROM role_permissions WHERE permission_id IN "
            "(SELECT id FROM permissions WHERE code = 'handoff:ack')"
        )
    )
    op.execute(sa.text("DELETE FROM permissions WHERE code = 'handoff:ack'"))
    op.drop_constraint(op.f("ck_permissions_code"), "permissions", type_="check")
    op.create_check_constraint(
        op.f("ck_permissions_code"),
        "permissions",
        f"code IN ({_PREVIOUS_CODES})",
    )
