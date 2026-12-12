"""التهجير الثالث — UC-03: Configure Log Source.

Revision ID: 0003_log_sources_uc03
Revises: 0002_assets_alerts_ops (assumed), 0003_audit_actions
Create Date: 2026-09-25

━━━ نطاق هذا التهجير ━━━

يضيف الأعمدة المطلوبة لـ UC-03 — Configure Log Source:

    asset_id              مفتاح أجنبي للأصل المرتبط
    collector_type        نوع المُجمِّع (WAZUH_AGENT, SYSLOG_NG, FILEBEAT, WINLOGBEAT)
    protocol             بروتوكول الاتصال (UDP, TCP, TLS)
    endpoint             عنوان الاتصال (hostname/IP)
    port                 منفذ الاتصال
    status               حالة المصدر (unverified/verified/failed/active/disabled)
    enabled              مفعّل/معطَّل
    last_seen            آخر مرة وصل منها حدث
    configuration_status حالة التحقق الشكلي (pending/validated/invalid)
    health_status        حالة الصحة (active/silent/degraded/offline/unknown)

الأعمدة الجديدة تُضاف بـ ALTER TABLE ADD COLUMN — لا حاجة لإنشاء جدول جديد.

⚠️ لا يُحرَّر هذا الملف بعد تطبيقه على بيئة مشتركة.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_log_sources_uc03"
# يجب أن يتبع آخر تهجير تم تطبيقه
# مراجعة: رابط التهجيرات السابقة لتحديد القيمة الصحيحة
down_revision: str | None = "0003_audit_actions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ─── asset_id ───────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
            comment="الأصل المرتبط — RESTRICT يمنع حذف أصل له مصادر مسجّلة",
        ),
    )
    op.create_index("ix_log_sources_asset_id", "log_sources", ["asset_id"])
    op.create_foreign_key(
        "fk_log_sources_asset_id_assets",
        "log_sources",
        "assets",
        ["asset_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    # ─── collector_type ─────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "collector_type",
            sa.String(length=32),
            server_default=sa.text("'syslog_ng'"),
            nullable=False,
            comment="WAZUH_AGENT | SYSLOG_NG | FILEBEAT | WINLOGBEAT",
        ),
    )
    op.execute(
        "ALTER TABLE log_sources ADD CONSTRAINT ck_log_sources_collector_type "
        "CHECK (collector_type IN ('wazuh_agent', 'syslog_ng', 'filebeat', "
        "'winlogbeat', 'api_push', 'manual'))"
    )

    # ─── protocol ──────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "protocol",
            sa.String(length=8),
            server_default=sa.text("'udp'"),
            nullable=False,
            comment="UDP | TCP | TLS",
        ),
    )
    op.execute(
        "ALTER TABLE log_sources ADD CONSTRAINT ck_log_sources_protocol "
        "CHECK (protocol IN ('udp', 'tcp', 'tls'))"
    )

    # ─── endpoint ──────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "endpoint",
            sa.String(length=255),
            nullable=True,
            comment="عنوان الاتصال — hostname أو IP للمصدر",
        ),
    )

    # ─── port ─────────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "port",
            sa.SmallInteger(),
            nullable=True,
            comment="منفذ الاتصال — NULL يعني المنفذ الافتراضي للنوع",
        ),
    )

    # ─── status (مع constraint) ────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'unverified'"),
            nullable=False,
            comment=(
                "unverified=لم يُختبر بعد، verified=اجتاز الاختبار، "
                "failed=فشل الاختبار، active=مفعّل، disabled=معطَّل"
            ),
        ),
    )
    op.execute(
        "ALTER TABLE log_sources ADD CONSTRAINT ck_log_sources_status "
        "CHECK (status IN ('unverified', 'verified', 'failed', 'active', 'disabled'))"
    )

    # ─── enabled ──────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "enabled",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
            comment="مفعّل/معطَّل — لا يُستقبل منه سجل ما لم يكن enabled AND status=active",
        ),
    )
    op.create_index("ix_log_sources_enabled", "log_sources", ["enabled"])

    # ─── last_seen ────────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "last_seen",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="آخر مرة وصل منها حدث من هذا المصدر",
        ),
    )
    op.create_index("ix_log_sources_last_seen", "log_sources", ["last_seen"])

    # ─── configuration_status ──────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "configuration_status",
            sa.String(length=16),
            server_default=sa.text("'pending'"),
            nullable=False,
            comment="pending=لم يُتحقّق، validated=نجح، invalid=فشل التحقق الشكلي",
        ),
    )
    op.execute(
        "ALTER TABLE log_sources ADD CONSTRAINT ck_log_sources_configuration_status "
        "CHECK (configuration_status IN ('pending', 'validated', 'invalid'))"
    )

    # ─── health_status ────────────────────────────────────────────────
    op.add_column(
        "log_sources",
        sa.Column(
            "health_status",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
            comment="active | silent | degraded | offline | unknown",
        ),
    )
    op.execute(
        "ALTER TABLE log_sources ADD CONSTRAINT ck_log_sources_health_status "
        "CHECK (health_status IN ('active', 'silent', 'degraded', 'offline', 'unknown'))"
    )


def downgrade() -> None:
    #_drop constraints first (in reverse order of creation)
    op.execute("ALTER TABLE log_sources DROP CONSTRAINT IF EXISTS ck_log_sources_health_status")
    op.execute("ALTER TABLE log_sources DROP CONSTRAINT IF EXISTS ck_log_sources_configuration_status")
    op.execute("ALTER TABLE log_sources DROP CONSTRAINT IF EXISTS ck_log_sources_status")
    op.execute("ALTER TABLE log_sources DROP CONSTRAINT IF EXISTS ck_log_sources_protocol")
    op.execute("ALTER TABLE log_sources DROP CONSTRAINT IF EXISTS ck_log_sources_collector_type")

    # drop indexes
    op.drop_index("ix_log_sources_last_seen", table_name="log_sources")
    op.drop_index("ix_log_sources_enabled", table_name="log_sources")
    op.drop_index("ix_log_sources_asset_id", table_name="log_sources")

    # drop foreign key
    op.drop_constraint(
        "fk_log_sources_asset_id_assets", "log_sources", type_="foreignkey"
    )

    # drop columns (in reverse order)
    op.drop_column("log_sources", "health_status")
    op.drop_column("log_sources", "configuration_status")
    op.drop_column("log_sources", "last_seen")
    op.drop_column("log_sources", "enabled")
    op.drop_column("log_sources", "status")
    op.drop_column("log_sources", "port")
    op.drop_column("log_sources", "endpoint")
    op.drop_column("log_sources", "protocol")
    op.drop_column("log_sources", "collector_type")
    op.drop_column("log_sources", "asset_id")