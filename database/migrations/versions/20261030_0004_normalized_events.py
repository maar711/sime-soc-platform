"""التهجير الرابع — جدول الأحداث المركزية الموحّدة (SIME).

Revision ID: 0004_normalized_events
Revises: 0003_log_sources_uc03
Create Date: 2026-10-30

━━━ ما يضيفه هذا التهجير ━━━

جدول `normalized_events` — المخزن المركزي المستقل لمنصة SIME:

    event_id            المعرّف المستقر (فريد — للبحث وربط التنبيه)
    event_timestamp     زمن وقوع الحدث (عمود فهرس زمني)
    source_type         عائلة المصدر (windows/linux/firewall/router/web/dns/dhcp/vpn/...)
    source_name/source_ip/destination_ip/hostname/asset_id
    event_category/event_action/event_outcome
    severity (1-15) + severity_label
    username / rule_id
    quality_status (complete/partial/unparsed) + parser_name + dropped_fields
    payload (JSONB)     الحدث الموحّد كاملاً (normalized-event.v1)
    raw_message         الرسالة الأصلية كما وصلت — محفوظة دائماً

الجدول يخزّن **كل الأحداث** (مولّدة تنبيهاً أو لا) في PostgreSQL المحلية —
وهو قلب "المنصة تعمل باستقلالية وتخزّن في قاعدتها الخاصة".
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_normalized_events"
down_revision: str | None = "0003_log_sources_uc03"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "normalized_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("raw_ref", sa.String(length=255), nullable=True),
        sa.Column(
            "event_timestamp",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "source_type",
            sa.String(length=32),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("source_name", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=True),
        sa.Column("hostname", sa.String(length=128), nullable=True),
        sa.Column("asset_id", sa.String(length=64), nullable=True),
        sa.Column("event_category", sa.String(length=64), nullable=True),
        sa.Column("event_action", sa.String(length=96), nullable=True),
        sa.Column("event_outcome", sa.String(length=24), nullable=True),
        sa.Column(
            "severity",
            sa.SmallInteger(),
            server_default=sa.text("5"),
            nullable=False,
        ),
        sa.Column("severity_label", sa.String(length=24), nullable=True),
        sa.Column("username", sa.String(length=128), nullable=True),
        sa.Column("rule_id", sa.String(length=32), nullable=True),
        sa.Column(
            "quality_status",
            sa.String(length=16),
            server_default=sa.text("'complete'"),
            nullable=False,
        ),
        sa.Column("parser_name", sa.String(length=96), nullable=True),
        sa.Column("dropped_fields", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("raw_message", sa.Text(), nullable=True),
        sa.Column("collectors_ref", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.UniqueConstraint("event_id", name="uq_normalized_events_event_id"),
        sa.Index("ix_normalized_events_ts", "event_timestamp"),
        sa.Index("ix_normalized_events_source", "source_type", "event_timestamp"),
        sa.Index("ix_normalized_events_severity", "severity"),
        sa.Index("ix_normalized_events_asset", "asset_id"),
        sa.Index("ix_normalized_events_search", "source_ip", "hostname"),
        comment="الأحداث الموحّدة المركزية — مخزن SIME الأساسي",
    )


def downgrade() -> None:
    op.drop_table("normalized_events")
