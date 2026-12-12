"""Drop unused event notes and saved views tables.

Both tables were feature placeholders that no UI or service consumed. Removing
them keeps the schema limited to the features the platform actually exposes.

Revision ID: 0012_drop_notes_saved_views
Revises: 0011_handoff_project1_resources
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012_drop_notes_saved_views"
down_revision: str | Sequence[str] | None = "0011_handoff_project1_resources"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ix_event_notes_user_id", table_name="event_notes")
    op.drop_index("ix_event_notes_event_created", table_name="event_notes")
    op.drop_table("event_notes")

    op.drop_index("ix_saved_views_user_name", table_name="saved_views")
    op.drop_table("saved_views")


def downgrade() -> None:
    op.create_table(
        "saved_views",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column(
            "filters",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            comment="معاملات البحث المحفوظة",
        ),
        sa.Column("is_shared", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
            comment="وقت الإنشاء (UTC) — يُضبط من قاعدة البيانات لا من التطبيق",
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
            comment="وقت آخر تعديل (UTC)",
        ),
        sa.CheckConstraint("length(btrim(name)) > 0", name=op.f("ck_saved_views_name")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_saved_views")),
        comment="رؤى البحث المحفوظة لكل محلل",
    )
    op.create_index(
        "ix_saved_views_user_name",
        "saved_views",
        ["user_id", "name"],
        unique=False,
    )

    op.create_table(
        "event_notes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
            comment="وقت الإضافة (UTC) — السجل مُضاف فقط ولا يُعدَّل بعد كتابته",
        ),
        sa.CheckConstraint("length(btrim(body)) > 0", name=op.f("ck_event_notes_body")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_event_notes")),
        comment="تعليقات المحللين على الأحداث — مُضاف فقط",
    )
    op.create_index(
        "ix_event_notes_event_created",
        "event_notes",
        ["event_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_event_notes_user_id",
        "event_notes",
        ["user_id"],
        unique=False,
    )
