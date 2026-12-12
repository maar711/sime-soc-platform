"""Allow API keys to use the handoff cursor acknowledgment scope.

Revision ID: 0008_handoff_ack_api_key_scope
Revises: 0007_handoff_ack_permission
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_handoff_ack_api_key_scope"
down_revision: str | None = "0007_handoff_ack_permission"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PREVIOUS_PERMISSION_CODES = (
    "'dashboard:read', 'events:read', 'events:write', 'events:export', "
    "'alerts:read', 'alerts:write', 'assets:read', 'assets:write', "
    "'sources:read', 'sources:write', 'rules:read', 'rules:write', "
    "'quality:read', 'quality:reprocess', 'health:read', 'health:write', "
    "'users:admin', 'audit:read', 'handoff:read', 'handoff:admin', 'system:admin'"
)
_PERMISSION_CODES = _PREVIOUS_PERMISSION_CODES.replace(
    "'handoff:admin'", "'handoff:ack', 'handoff:admin'"
)


def upgrade() -> None:
    op.drop_constraint(op.f("ck_api_keys_scopes"), "api_keys", type_="check")
    op.create_check_constraint(
        op.f("ck_api_keys_scopes"),
        "api_keys",
        f"scopes <@ ARRAY[{_PERMISSION_CODES}]::text[]",
    )


def downgrade() -> None:
    uses_ack_scope = op.get_bind().execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM api_keys WHERE 'handoff:ack' = ANY(scopes))"
        )
    ).scalar_one()
    if uses_ack_scope:
        raise RuntimeError(
            "Cannot remove handoff:ack from API key scopes while a key uses it."
        )

    op.drop_constraint(op.f("ck_api_keys_scopes"), "api_keys", type_="check")
    op.create_check_constraint(
        op.f("ck_api_keys_scopes"),
        "api_keys",
        f"scopes <@ ARRAY[{_PREVIOUS_PERMISSION_CODES}]::text[]",
    )
