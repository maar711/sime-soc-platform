"""add raw_events and normalized_events (SIME event storage)

Revision ID: 0005_events
Revises: 5637c15ca53a
Create Date: 2026-10-31

━━━ ما يضيفه هذا التهجير ━━━

جدولان لتخزين الأحداث المركزية المستقل (مخزن SIME الأساسي بلا اعتماد
على Elasticsearch):

1. raw_events — السجل الخام المحفوظ قبل أي تحليل/تطبيع:
   - raw_id (مستقر فريد، مُرجع من normalized_events.raw_ref)
   - raw_payload (الحمولة الأصلية حرفياً) — لا يُسقط أبداً حتى عند فشل المعالجة
   - received_at / original_timestamp (زمن الاستقبال ووقت الحدث)
   - payload_hash (SHA-256 — بصمة السلامة)
   - processing_status / processing_error (حالة المعالجة وإظهار الفشل)
   - normalized_event_id (العلاقة raw → normalized عند النجاح)

2. normalized_events — الحدث الموحّد بعد التطبيع والتحقق، بالمخطط المشترك:
   - event_id (مستقر فريد UUIDv7)
   - raw_ref ← raw_events.raw_id (العلاقة raw ↔ normalized)
   - event_timestamp، source_type، source_name، source_ip، destination_ip،
     hostname، asset_id، event_category، event_action، event_outcome،
     severity (1-15)، severity_label، username، rule_id
   - quality_status، parser_name، dropped_fields
   - payload (JSONB — الحدث كاملاً للمخطط المشترك والعرض)
   - raw_message (الرسالة الأصلية محفوظة دائماً)
   - collectors_ref (معلومات المُجمِّع)

الفهارس: زمنية، حسب المصدر، الخطورة، الأصل، المصدر/المضيف للبحث،
وبصمة الحمولة فريدة للسجلات الخام.

هذا التهجير يسير ضمن سلسلة backend/migrations (رأسها السابق
5637c15ca53a) — لا رأس جديد منفصل، ولا ينشئ سلسلة موازية.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_events"
down_revision: str | None = "5637c15ca53a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ── 1. raw_events ─────────────────────────────────────────────
    op.create_table(
        "raw_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("raw_id", sa.String(length=64), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=True),
        sa.Column("collector_id", sa.String(length=128), nullable=True),
        sa.Column("source_type", sa.String(length=32), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("source_name", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("source_hostname", sa.String(length=128), nullable=True),
        sa.Column("original_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("raw_payload", sa.Text(), nullable=False),
        sa.Column("payload_format", sa.String(length=24), server_default=sa.text("'plain'"), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=True),
        sa.Column("processing_status", sa.String(length=24), server_default=sa.text("'received'"), nullable=False),
        sa.Column("processing_error", sa.Text(), nullable=True),
        sa.Column("normalized_event_id", sa.String(length=64), nullable=True),
        sa.UniqueConstraint("raw_id", name="uq_raw_events_raw_id"),
        sa.Index("ix_raw_events_received", "received_at"),
        sa.Index("ix_raw_events_source", "source_type", "received_at"),
        sa.Index("ix_raw_events_status", "processing_status"),
        sa.UniqueConstraint("payload_hash", name="uq_raw_events_hash"),
        comment="السجل الخام المحفوظ — يُحفظ قبل التطبيع ولا يُسقط",
    )

    # ── 2. normalized_events ──────────────────────────────────────
    op.create_table(
        "normalized_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("raw_ref", sa.String(length=255), nullable=True),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_type", sa.String(length=32), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("source_name", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=True),
        sa.Column("hostname", sa.String(length=128), nullable=True),
        sa.Column("asset_id", sa.String(length=64), nullable=True),
        sa.Column("event_category", sa.String(length=64), nullable=True),
        sa.Column("event_action", sa.String(length=96), nullable=True),
        sa.Column("event_outcome", sa.String(length=24), nullable=True),
        sa.Column("severity", sa.SmallInteger(), server_default=sa.text("5"), nullable=False),
        sa.Column("severity_label", sa.String(length=24), nullable=True),
        sa.Column("username", sa.String(length=128), nullable=True),
        sa.Column("rule_id", sa.String(length=32), nullable=True),
        sa.Column("quality_status", sa.String(length=16), server_default=sa.text("'complete'"), nullable=False),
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

    # روابط: raw_events.normalized_event_id → normalized_events.event_id (ناعمة)
    op.create_index(
        "ix_raw_events_normalized", "raw_events", ["normalized_event_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_raw_events_normalized", table_name="raw_events")
    op.drop_table("normalized_events")
    op.drop_table("raw_events")
