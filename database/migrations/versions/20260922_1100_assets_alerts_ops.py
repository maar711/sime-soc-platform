"""التهجير الثاني — الأصول والتنبيهات والتشغيل.

Revision ID: 0002_assets_alerts_ops
Revises: 0001_identity_and_config
Create Date: 2026-09-22

━━━ نطاق هذا التهجير ━━━

بقية المخطط: كل ما يشير إلى `assets` أو `users` أو إلى نفسه بشكل هرمي.

    asset_groups, assets, asset_identifiers, asset_group_members,
    role_data_scopes, collectors, log_sources, rules,
    alerts_state, alert_notes, fp_feedback, dlq_records,
    handoff_subscriptions

━━━ `role_data_scopes` هنا لا في التهجير الأول — وهذا مقصود ━━━

جدول نطاق بيانات الأدوار ينتمي منطقياً إلى «الهوية والصلاحيات»، وقد ورد
معه في `identity.py`. لكنه **يشير إلى `asset_groups`**، وهو جدول يُنشأ
في هذا الملف. فوضعه في التهجير الأول كان يعني إنشاء مفتاح أجنبي إلى جدول
غير موجود — أي تهجيراً يفشل عند التنفيذ.

وهذا المثال العملي هو ما يبرّر كلامنا في `0001` عن أن المراحل لا تصلح
ترتيباً للإنشاء: **اتّجاه المفاتيح الأجنبية لا يتّفق واتّجاه مراحل العمل.**
قسمة المخطط إلى تهجيرين جاءت من الرسم البياني للاعتماديات، لا من التقسيم
الوظيفي الذي اختاره الإنسان.

━━━ استثناء مقصود: القيم هنا مكتوبة نصاً ━━━

القاعدة المُلزَمة في المشروع: «لا تُكتب قيم `constants.py` نصاً في أي ملف
آخر». وهذان التهجيران **مستثنيان منها عمداً**، والسبب ليس تسهيلاً:

التهجير **وثيقة تاريخية غير قابلة للتعديل**. لو استوردت `SystemRole` من
`constants.py`، ثم أُضيف دور ثامن بعد سنة، لتغيّر بأثر رجعي **ما كان
التهجير القديم ينشئه** — فأصبح تهجيرٌ نُفِّذ على بيئة الأسبوع الماضي
يُنتج شيئاً مختلفاً اليوم، وسلسلة التهجيرات تتوقّف عن إعادة إنتاج نفس
المخطط. وهذه ليست مشكلة نظرية: هي الفرق بين مخطط قابل لإعادة الإنتاج
ومخطط يعتمد على ترتيب تشغيل لا يُعاد.

فالقاعدة الصحيحة هي: **الكود يقرأ من `constants.py`، والتهجير يجمّد قيمته
بتاريخه.** والقيد في قاعدة البيانات لا يُعدّ مصدر حقيقة ثانياً، بل تجميداً
للعقد لحظة التطبيق — والمصدر الحيّ يبقى `constants.py`، وتغييره يقتضي
تهجيراً جديداً يستبدل القيد. واختبار الانحراف في
`tests/integration/test_db_contract.py` هو ما يكشف أن التجميد تقادم.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_assets_alerts_ops"
down_revision: str | None = "0001_identity_and_config"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# ─── الحالات التي تعني «التنبيه ما زال مفتوحاً» ─────────────────────
# مكتوبة نصاً هنا للتجميد (راجع رأس الملف) — ومطابقتها لـ`AlertStatus`
# مفروضة باختبار الانحراف لا بالاستيراد.
_OPEN_STATUS_SQL = "'new', 'acknowledged', 'in_progress'"
_CLOSED_STATUS_SQL = "'closed', 'false_positive'"


def upgrade() -> None:
    # ═══════════════════════════════════════════════════════════════
    # asset_groups — مجموعات الأصول (هرمية)
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "asset_groups",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("parent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_system", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        # يمنع الحالة المباشرة فقط (أ يصبح أباً لنفسه). منع الحلقات العميقة
        # غير قابل للتعبير في CHECK — يتطلّب استعلاماً على الشجرة، ومسؤوليته
        # طبقة الخدمة (المرحلة 7). القيد محدود **ومعروف الحدّ**، لا تامّ.
        sa.CheckConstraint("id <> parent_id", name="ck_asset_groups_no_self_parent"),
        sa.ForeignKeyConstraint(
            ["parent_id"],
            ["asset_groups.id"],
            name="fk_asset_groups_parent_id_asset_groups",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_asset_groups_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_asset_groups_updated_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_asset_groups"),
        comment=(
            "مجموعات الأصول — أساس نطاق بيانات RBAC. "
            "المجموعة النظامية grp-all تمثّل المخزون كله"
        ),
    )
    op.create_index(
        "uq_asset_groups_name_active",
        "asset_groups",
        ["name"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_asset_groups_parent_id", "asset_groups", ["parent_id"])

    # ═══════════════════════════════════════════════════════════════
    # assets — مخزون الأصول
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=True),
        sa.Column("fqdn", sa.String(length=255), nullable=True),
        sa.Column(
            "asset_type",
            sa.String(length=32),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("subtype", sa.String(length=64), nullable=True),
        sa.Column(
            "criticality",
            sa.SmallInteger(),
            server_default=sa.text("'3'"),
            nullable=False,
        ),
        sa.Column(
            "exposure",
            sa.String(length=16),
            server_default=sa.text("'internal'"),
            nullable=True,
        ),
        sa.Column(
            "environment",
            sa.String(length=16),
            server_default=sa.text("'production'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "discovery_source",
            sa.String(length=16),
            server_default=sa.text("'manual'"),
            nullable=False,
        ),
        sa.Column("owner_name", sa.String(length=128), nullable=True),
        sa.Column("owner_email", sa.String(length=254), nullable=True),
        sa.Column("department", sa.String(length=128), nullable=True),
        sa.Column("business_unit", sa.String(length=128), nullable=True),
        sa.Column("site", sa.String(length=64), nullable=True),
        sa.Column("rack", sa.String(length=32), nullable=True),
        sa.Column("room", sa.String(length=64), nullable=True),
        sa.Column("network_zone", sa.String(length=32), nullable=True),
        sa.Column("vlan", sa.SmallInteger(), nullable=True),
        sa.Column("network_segment", postgresql.CIDR(), nullable=True),
        sa.Column("os_family", sa.String(length=32), nullable=True),
        sa.Column("os_distribution", sa.String(length=64), nullable=True),
        sa.Column("os_version", sa.String(length=32), nullable=True),
        sa.Column("os_kernel", sa.String(length=64), nullable=True),
        sa.Column("os_architecture", sa.String(length=16), nullable=True),
        sa.Column(
            "compliance_scope",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column(
            "tags",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column("logs_expected", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("expected_eps", sa.Numeric(10, 2), nullable=True),
        sa.Column(
            "silence_threshold_min",
            sa.Integer(),
            server_default=sa.text("30"),
            nullable=True,
        ),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "asset_type IN ('server', 'workstation', 'laptop', 'network_device', "
            "'firewall', 'web_server', 'database', 'application', 'container', 'unknown')",
            name="ck_assets_asset_type",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'inactive', 'maintenance', 'retired', 'unknown')",
            name="ck_assets_status",
        ),
        sa.CheckConstraint(
            "discovery_source IN ('agent', 'syslog', 'manual', 'csv_import', 'api')",
            name="ck_assets_discovery_source",
        ),
        sa.CheckConstraint(
            "environment IN ('production', 'staging', 'development', 'test')",
            name="ck_assets_environment",
        ),
        sa.CheckConstraint(
            "exposure IN ('internal', 'external', 'both')", name="ck_assets_exposure"
        ),
        # سلّم 1-5 — مضاعِف الخطورة في معادلة §4.3
        sa.CheckConstraint("criticality BETWEEN 1 AND 5", name="ck_assets_criticality"),
        sa.CheckConstraint(
            "silence_threshold_min > 0", name="ck_assets_silence_threshold_min"
        ),
        sa.CheckConstraint("expected_eps >= 0", name="ck_assets_expected_eps"),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_assets_created_by_users", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_assets_updated_by_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_assets"),
        comment=(
            "مخزون الأصول — first_seen هو created_at. "
            "لا أعمدة مشتقّة (risk_score, last_seen): تُحسب من التنبيهات والأحداث"
        ),
    )
    op.create_index(
        "uq_assets_name_active",
        "assets",
        ["name"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    # الفهرس الذي يخدم شاشة الأصول مباشرةً: الحيّ مرتَّباً بالخطورة.
    # جزئي — أصغر، فيبقى في الذاكرة مع نموّ المخزون.
    op.create_index(
        "ix_assets_active_criticality",
        "assets",
        ["criticality", "name"],
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_assets_type_status", "assets", ["asset_type", "status"])
    op.create_index("ix_assets_environment", "assets", ["environment"])
    op.create_index("ix_assets_updated_at", "assets", ["updated_at"])
    op.create_index("ix_assets_tags", "assets", ["tags"], postgresql_using="gin")

    # ═══════════════════════════════════════════════════════════════
    # asset_identifiers — الطريق الذي يربط الحدث بأصله
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "asset_identifiers",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identifier_type", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("is_primary", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "identifier_type IN ('ip', 'mac', 'hostname', 'fqdn')",
            name="ck_asset_identifiers_identifier_type",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"], ["assets.id"], name="fk_asset_identifiers_asset_id_assets",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_asset_identifiers"),
        comment=(
            "مُعرّفات الأصول — المفتاح الفريد على (النوع، القيمة) هو ما "
            "يجعل ربط الحدث بأصله استعلاماً واحداً بدل مسح للمخزون"
        ),
    )
    # ★ المفتاح الذي يجعل الإثراء استعلاماً واحداً — وهو ما يمنع أيضاً
    #   تسجيل نفس الـ IP على أصلين («أصلان لكل جهاز»)
    op.create_index(
        "uq_asset_identifiers_type_value",
        "asset_identifiers",
        ["identifier_type", "value"],
        unique=True,
    )
    op.create_index(
        "uq_asset_identifiers_primary",
        "asset_identifiers",
        ["asset_id", "identifier_type"],
        unique=True,
        postgresql_where=sa.text("is_primary"),
    )
    op.create_index("ix_asset_identifiers_asset_id", "asset_identifiers", ["asset_id"])

    # ═══════════════════════════════════════════════════════════════
    # asset_group_members — عضوية الأصل في المجموعة
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "asset_group_members",
        sa.Column("asset_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["asset_group_id"],
            ["asset_groups.id"],
            name="fk_asset_group_members_asset_group_id_asset_groups",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"], ["assets.id"], name="fk_asset_group_members_asset_id_assets",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("asset_group_id", "asset_id", name="pk_asset_group_members"),
        comment=(
            "عضوية الأصول في المجموعات — الوسيط الذي يُترجَم إلى شرط "
            "نطاق البيانات في كل استعلام (RBAC Data Scope)"
        ),
    )
    op.create_index("ix_asset_group_members_asset_id", "asset_group_members", ["asset_id"])

    # ═══════════════════════════════════════════════════════════════
    # role_data_scopes — نطاق بيانات الدور (راجع رأس الملف)
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "role_data_scopes",
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_group_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"], name="fk_role_data_scopes_role_id_roles", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["asset_group_id"],
            ["asset_groups.id"],
            name="fk_role_data_scopes_asset_group_id_asset_groups",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("role_id", "asset_group_id", name="pk_role_data_scopes"),
        comment="نطاق بيانات كل دور — فارغ يعني لا رؤية (فشل مُغلق)",
    )
    op.create_index("ix_role_data_scopes_asset_group_id", "role_data_scopes", ["asset_group_id"])

    # ═══════════════════════════════════════════════════════════════
    # collectors — آليات الجمع ونبضاتها
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "collectors",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("collector_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=True),
        sa.Column("version", sa.String(length=32), nullable=True),
        sa.Column(
            "expected_interval_sec",
            sa.Integer(),
            server_default=sa.text("300"),
            nullable=False,
        ),
        sa.Column("last_heartbeat", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "type IN ('wazuh_agent', 'syslog_ng', 'filebeat', 'winlogbeat', "
            "'api_push', 'manual')",
            name="ck_collectors_type",
        ),
        sa.CheckConstraint(
            "status IN ('active', 'silent', 'degraded', 'offline', 'unknown')",
            name="ck_collectors_status",
        ),
        sa.CheckConstraint(
            "expected_interval_sec > 0", name="ck_collectors_expected_interval_sec"
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_collectors_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_collectors_updated_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_collectors"),
        sa.UniqueConstraint("collector_id", name="uq_collectors_collector_id"),
        comment=(
            "سجل المُجمِّعات ونبضاتها — expected_interval_sec يحوّل "
            "«آخر نبضة» إلى حكم صمت/سليمة"
        ),
    )
    op.create_index("ix_collectors_status", "collectors", ["status"])
    # فهرس كشف الصمت: الاستعلام يبحث عمّن تجاوز مهلته
    op.create_index("ix_collectors_last_heartbeat", "collectors", ["last_heartbeat"])

    # ═══════════════════════════════════════════════════════════════
    # log_sources — المصدر المنطقي (منفصل عن آلية الجمع)
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "log_sources",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("collector_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("external_key", sa.String(length=255), nullable=True),
        sa.Column("host", sa.String(length=255), nullable=True),
        sa.Column("original_format", sa.String(length=32), nullable=False),
        sa.Column("parser_ref", sa.String(length=128), nullable=True),
        sa.Column(
            "environment",
            sa.String(length=16),
            server_default=sa.text("'production'"),
            nullable=False,
        ),
        sa.Column("expected_interval_sec", sa.Integer(), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "tags",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_type IN ('windows', 'linux', 'network_device', 'firewall', "
            "'web_server', 'application', 'database', 'unknown')",
            name="ck_log_sources_source_type",
        ),
        sa.CheckConstraint(
            "original_format IN ('json', 'syslog_rfc3164', 'syslog_rfc5424', 'cef', "
            "'leef', 'csv', 'windows_evtx', 'plain')",
            name="ck_log_sources_original_format",
        ),
        sa.CheckConstraint(
            "environment IN ('production', 'staging', 'development', 'test')",
            name="ck_log_sources_environment",
        ),
        sa.CheckConstraint(
            "expected_interval_sec > 0", name="ck_log_sources_expected_interval_sec"
        ),
        sa.ForeignKeyConstraint(
            ["collector_id"],
            ["collectors.id"],
            name="fk_log_sources_collector_id_collectors",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_log_sources_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_log_sources_updated_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_log_sources"),
        comment=(
            "مصادر السجلات — الأصل المنطقي المنتج للسجل، منفصل عن "
            "المُجمِّع الذي جلبه. external_key هو مفتاح التسجيل التلقائي"
        ),
    )
    op.create_index(
        "uq_log_sources_name_active",
        "log_sources",
        ["name"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    # ★ مفتاح التسجيل التلقائي — جزئي لأن NULL يعني «مصدر بلا مفتاح خارجي»
    op.create_index(
        "uq_log_sources_external_key",
        "log_sources",
        ["external_key"],
        unique=True,
        postgresql_where=sa.text("external_key IS NOT NULL"),
    )
    op.create_index("ix_log_sources_collector_id", "log_sources", ["collector_id"])
    op.create_index("ix_log_sources_source_type", "log_sources", ["source_type"])
    op.create_index("ix_log_sources_is_active", "log_sources", ["is_active"])
    op.create_index("ix_log_sources_last_event_at", "log_sources", ["last_event_at"])

    # ═══════════════════════════════════════════════════════════════
    # rules — بيانات القواعد من Wazuh + تعديلات محلل
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "rules",
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("level", sa.SmallInteger(), nullable=False),
        sa.Column(
            "groups",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column(
            "mitre_tactics",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column(
            "mitre_techniques",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column("decoder", sa.String(length=64), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=True),
        sa.Column(
            "source", sa.String(length=16), server_default=sa.text("'wazuh'"), nullable=False
        ),
        sa.Column("is_enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("severity_override", sa.String(length=16), nullable=True),
        sa.Column(
            "last_synced_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity_override IS NULL OR severity_override IN "
            "('info', 'low', 'medium', 'high', 'critical')",
            name="ck_rules_severity_override",
        ),
        # مستوى Wazuh 0-15، والحد الأعلى 16 للقواعد المخصّصة
        sa.CheckConstraint("level BETWEEN 0 AND 16", name="ck_rules_level"),
        sa.CheckConstraint("source IN ('wazuh', 'custom')", name="ck_rules_source"),
        sa.PrimaryKeyConstraint("rule_id", name="pk_rules"),
        comment=(
            "بيانات القواعد من Wazuh + تعديلات محلل محلية. "
            "لا مفتاح أجنبي من التنبيهات إلى هنا عن قصد: تأخّر المزامنة "
            "يجب ألا يمنع تسجيل حادثة أمنية"
        ),
    )
    op.create_index("ix_rules_level", "rules", ["level"])
    op.create_index("ix_rules_is_enabled", "rules", ["is_enabled"])
    op.create_index("ix_rules_groups", "rules", ["groups"], postgresql_using="gin")
    op.create_index(
        "ix_rules_mitre_techniques", "rules", ["mitre_techniques"], postgresql_using="gin"
    )

    # ═══════════════════════════════════════════════════════════════
    # alerts_state — حالة التنبيه الأوّلي
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "alerts_state",
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=True),
        sa.Column(
            "related_event_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("rule_level", sa.SmallInteger(), nullable=True),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("severity_score", sa.SmallInteger(), nullable=True),
        sa.Column("risk_score", sa.SmallInteger(), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=True),
        sa.Column(
            "status", sa.String(length=16), server_default=sa.text("'new'"), nullable=False
        ),
        sa.Column("dedup_key", sa.String(length=255), nullable=False),
        sa.Column(
            "occurrence_count", sa.Integer(), server_default=sa.text("1"), nullable=False
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assignee_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assigned_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ack_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("ack_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ack_comment", sa.Text(), nullable=True),
        sa.Column("closed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("close_reason", sa.String(length=32), nullable=True),
        sa.Column("close_comment", sa.Text(), nullable=True),
        sa.Column("sla_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sla_breached", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "tags",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'::text[]"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_alerts_state_severity",
        ),
        sa.CheckConstraint(
            "status IN ('new', 'acknowledged', 'in_progress', 'closed', "
            "'false_positive', 'suppressed')",
            name="ck_alerts_state_status",
        ),
        sa.CheckConstraint(
            "close_reason IS NULL OR close_reason IN ("
            "'false_positive', 'true_positive_resolved', 'true_positive_escalated', "
            "'duplicate', 'accepted_risk', 'benign_activity')",
            name="ck_alerts_state_close_reason",
        ),
        sa.CheckConstraint(
            "severity_score IS NULL OR severity_score BETWEEN 1 AND 15",
            name="ck_alerts_state_severity_score",
        ),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_alerts_state_risk_score"),
        sa.CheckConstraint(
            "rule_level IS NULL OR rule_level BETWEEN 0 AND 16",
            name="ck_alerts_state_rule_level",
        ),
        sa.CheckConstraint("occurrence_count > 0", name="ck_alerts_state_occurrence_count"),
        # ─── آلة الحالة مُنفَّذة في قاعدة البيانات ──────────────────
        # تحوّل قاعدة عمل («المغلق له سبب ووقت») إلى حقيقة بنيوية لا
        # يمكن خرقها بخطأ في طبقة الخدمة ولا بكتابة مباشرة.
        sa.CheckConstraint("last_seen >= first_seen", name="ck_alerts_state_last_seen_after_first"),
        sa.CheckConstraint(
            f"status NOT IN ({_CLOSED_STATUS_SQL}) "
            "OR (closed_at IS NOT NULL AND close_reason IS NOT NULL)",
            name="ck_alerts_state_closed_requires_details",
        ),
        sa.CheckConstraint(
            f"closed_at IS NULL OR status IN ({_CLOSED_STATUS_SQL})",
            name="ck_alerts_state_close_details_only_when_closed",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"], ["assets.id"], name="fk_alerts_state_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assignee_id"], ["users.id"], name="fk_alerts_state_assignee_id_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["assigned_by"], ["users.id"], name="fk_alerts_state_assigned_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["ack_by"], ["users.id"], name="fk_alerts_state_ack_by_users", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["closed_by"], ["users.id"], name="fk_alerts_state_closed_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("alert_id", name="pk_alerts_state"),
        comment=(
            "حالة التنبيه الأوّلي — المصدر الحقيقي للحالة. "
            "المفتاح هو قيمة العقد المُسلَّم (alert_id) لا مُعرّف داخلي، "
            "ورقم risk_score مخزَّن لأنه يحفظ حقيقة القرار لحظة اتخاذه"
        ),
    )
    # ★ الفهرس الأهم: طابور التنبيهات المفتوحة في اللوحة.
    # جزئي (لا يحمل المُغلق) فيبقى صغيراً، ومرتَّب بـ risk_score لا
    # بـ severity: الأول رقم له سلّم حقيقي، والثاني نصّ ترتيبه أبجدي.
    op.create_index(
        "ix_alerts_state_open_queue",
        "alerts_state",
        ["risk_score", "last_seen"],
        postgresql_where=sa.text(f"status IN ({_OPEN_STATUS_SQL})"),
    )
    op.create_index("ix_alerts_state_dedup_key", "alerts_state", ["dedup_key"])
    op.create_index("ix_alerts_state_status_seen", "alerts_state", ["status", "last_seen"])
    op.create_index("ix_alerts_state_severity", "alerts_state", ["severity"])
    op.create_index("ix_alerts_state_asset_id", "alerts_state", ["asset_id", "last_seen"])
    op.create_index("ix_alerts_state_assignee", "alerts_state", ["assignee_id", "status"])
    op.create_index("ix_alerts_state_rule_id", "alerts_state", ["rule_id"])
    op.create_index("ix_alerts_state_first_seen", "alerts_state", ["first_seen"])
    op.create_index("ix_alerts_state_tags", "alerts_state", ["tags"], postgresql_using="gin")

    # ═══════════════════════════════════════════════════════════════
    # alert_notes — تعليقات المحللين
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "alert_notes",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("length(btrim(body)) > 0", name="ck_alert_notes_body"),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts_state.alert_id"],
            name="fk_alert_notes_alert_id_alerts_state",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_alert_notes_user_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_alert_notes"),
        comment="تعليقات المحللين على التنبيهات — مُضاف فقط، لا يُحرَّر ولا يُحذف",
    )
    op.create_index("ix_alert_notes_alert_created", "alert_notes", ["alert_id", "created_at"])
    op.create_index("ix_alert_notes_user_id", "alert_notes", ["user_id"])

    # ═══════════════════════════════════════════════════════════════
    # fp_feedback — وسم الإيجابية الكاذبة كبيانات منظّمة
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "fp_feedback",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=32), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("analyst_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("label", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "features",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "label IN ('false_positive', 'true_positive', 'uncertain')",
            name="ck_fp_feedback_label",
        ),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')", name="ck_fp_feedback_confidence"
        ),
        sa.CheckConstraint("length(btrim(reason)) > 0", name="ck_fp_feedback_reason"),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts_state.alert_id"],
            name="fk_fp_feedback_alert_id_alerts_state",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"], ["assets.id"], name="fk_fp_feedback_asset_id_assets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["analyst_id"], ["users.id"], name="fk_fp_feedback_analyst_id_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_fp_feedback"),
        comment=(
            "وسم الـ False Positive كبيانات منظّمة (القسم 4.3) — "
            "features في JSONB لأن قائمتها تُوسَّع وتُقلَّص، وlabel عمود "
            "لأنه هدف التحليل"
        ),
    )
    # ★ يخدم `GET /rules/{id}/fp-rate` مباشرةً
    op.create_index("ix_fp_feedback_rule_created", "fp_feedback", ["rule_id", "created_at"])
    op.create_index("ix_fp_feedback_asset_id", "fp_feedback", ["asset_id"])
    op.create_index("ix_fp_feedback_analyst_id", "fp_feedback", ["analyst_id"])
    op.create_index("ix_fp_feedback_label", "fp_feedback", ["label"])
    # jsonb_path_ops لا الافتراضي: أصغر وأسرع، وهو الأمثل لبحث الاحتواء
    # `features @> '{"...": ...}'` — وهو الاستخدام الوحيد المتوقَّع هنا.
    op.create_index(
        "ix_fp_feedback_features",
        "fp_feedback",
        ["features"],
        postgresql_using="gin",
        postgresql_ops={"features": "jsonb_path_ops"},
    )

    # ═══════════════════════════════════════════════════════════════
    # dlq_records — حجر الأحداث الفاسدة
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "dlq_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("raw_ref", sa.String(length=255), nullable=True),
        sa.Column("reason", sa.String(length=64), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column(
            "validation_status",
            sa.String(length=16),
            server_default=sa.text("'invalid'"),
            nullable=False,
        ),
        sa.Column("source_type", sa.String(length=32), nullable=True),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("schema_errors", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("retry_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("last_retry_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("resolved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "validation_status IN ('valid', 'partial', 'invalid')",
            name="ck_dlq_records_validation_status",
        ),
        sa.CheckConstraint(
            "source_type IS NULL OR source_type IN ("
            "'windows', 'linux', 'network_device', 'firewall', 'web_server', "
            "'application', 'database', 'unknown')",
            name="ck_dlq_records_source_type",
        ),
        sa.CheckConstraint("retry_count >= 0", name="ck_dlq_records_retry_count"),
        sa.CheckConstraint(
            "NOT resolved OR resolved_at IS NOT NULL", name="ck_dlq_records_resolved_requires_time"
        ),
        sa.ForeignKeyConstraint(
            ["resolved_by"], ["users.id"], name="fk_dlq_records_resolved_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_dlq_records"),
        sa.UniqueConstraint("event_id", name="uq_dlq_records_event_id"),
        comment=(
            "حجر الأحداث الفاسدة — يحمل حالة المعالجة (Transactional) "
            "بينما الحدث نفسه في soc-quarantine-*. UNIQUE(event_id) يجعل "
            "إعادة المعالجة آمنة التكرار"
        ),
    )
    # ★ فهرس الطابور: `/quality/quarantine` يعرض غير المُعالَج فقط.
    # جزئي — المُعالَج يتراكم بلا حدّ بينما الطابور يفرغ.
    op.create_index(
        "ix_dlq_records_pending", "dlq_records", ["created_at"], postgresql_where=sa.text("NOT resolved")
    )
    op.create_index("ix_dlq_records_reason", "dlq_records", ["reason"])
    op.create_index("ix_dlq_records_source_type", "dlq_records", ["source_type"])

    # ═══════════════════════════════════════════════════════════════
    # handoff_subscriptions — التسليم الآلي للمشروعين 2 و3
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "handoff_subscriptions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("consumer", sa.String(length=16), nullable=False),
        sa.Column(
            "channel",
            sa.String(length=16),
            server_default=sa.text("'pull_ndjson'"),
            nullable=False,
        ),
        sa.Column("target_url", sa.String(length=512), nullable=True),
        sa.Column("secret_hash", sa.String(length=128), nullable=False),
        sa.Column("secret_ref", sa.String(length=128), nullable=True),
        sa.Column(
            "filters",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "format", sa.String(length=8), server_default=sa.text("'full'"), nullable=False
        ),
        sa.Column("cursor", sa.String(length=255), nullable=True),
        sa.Column("cursor_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_delivery_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_status",
            sa.String(length=16),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("failures", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "consecutive_failures", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disabled_reason", sa.String(length=128), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "consumer IN ('project_2', 'project_3')", name="ck_handoff_subscriptions_consumer"
        ),
        sa.CheckConstraint(
            "channel IN ('pull_ndjson', 'webhook', 'kafka')",
            name="ck_handoff_subscriptions_channel",
        ),
        sa.CheckConstraint(
            "format IN ('full', 'core')", name="ck_handoff_subscriptions_format"
        ),
        sa.CheckConstraint(
            "last_status IN ('pending', 'delivered', 'failed', 'disabled')",
            name="ck_handoff_subscriptions_last_status",
        ),
        sa.CheckConstraint("failures >= 0", name="ck_handoff_subscriptions_failures"),
        sa.CheckConstraint(
            "consecutive_failures >= 0", name="ck_handoff_subscriptions_consecutive_failures"
        ),
        # يمنع اشتراكاً نصف مكتمل: قناة دفع بلا عنوان لا تكتشف عطلها إلا
        # عند أول تسليم — أي في وقت الحاجة إليه.
        sa.CheckConstraint(
            "(channel = 'pull_ndjson' AND target_url IS NULL) "
            "OR (channel <> 'pull_ndjson' AND target_url IS NOT NULL)",
            name="ck_handoff_subscriptions_target_url_matches_channel",
        ),
        sa.CheckConstraint(
            "disabled_at IS NULL OR consecutive_failures > 0",
            name="ck_handoff_subscriptions_disabled_requires_failures",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"],
            name="fk_handoff_subscriptions_created_by_users", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"],
            name="fk_handoff_subscriptions_updated_by_users", ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_handoff_subscriptions"),
        sa.UniqueConstraint("name", name="uq_handoff_subscriptions_name"),
        comment=(
            "اشتراكات التسليم للمشروعين 2 و3 — لكل مستهلك موضعه (cursor) "
            "وفلتره، وفشله لا يمسّ غيره. لا سرّ خام: هاش للتحقق "
            "واسم متغيّر بيئة للتوقيع"
        ),
    )
    op.create_index("ix_handoff_subscriptions_consumer", "handoff_subscriptions", ["consumer"])
    op.create_index("ix_handoff_subscriptions_is_active", "handoff_subscriptions", ["is_active"])


def downgrade() -> None:
    # الترتيب معاكس تماماً للإنشاء — كل جدول يُحذف بعد من يشير إليه
    op.drop_index("ix_handoff_subscriptions_is_active", table_name="handoff_subscriptions")
    op.drop_index("ix_handoff_subscriptions_consumer", table_name="handoff_subscriptions")
    op.drop_table("handoff_subscriptions")

    op.drop_index("ix_dlq_records_source_type", table_name="dlq_records")
    op.drop_index("ix_dlq_records_reason", table_name="dlq_records")
    op.drop_index("ix_dlq_records_pending", table_name="dlq_records")
    op.drop_table("dlq_records")

    op.drop_index("ix_fp_feedback_features", table_name="fp_feedback")
    op.drop_index("ix_fp_feedback_label", table_name="fp_feedback")
    op.drop_index("ix_fp_feedback_analyst_id", table_name="fp_feedback")
    op.drop_index("ix_fp_feedback_asset_id", table_name="fp_feedback")
    op.drop_index("ix_fp_feedback_rule_created", table_name="fp_feedback")
    op.drop_table("fp_feedback")

    op.drop_index("ix_alert_notes_user_id", table_name="alert_notes")
    op.drop_index("ix_alert_notes_alert_created", table_name="alert_notes")
    op.drop_table("alert_notes")

    op.drop_index("ix_alerts_state_tags", table_name="alerts_state")
    op.drop_index("ix_alerts_state_first_seen", table_name="alerts_state")
    op.drop_index("ix_alerts_state_rule_id", table_name="alerts_state")
    op.drop_index("ix_alerts_state_assignee", table_name="alerts_state")
    op.drop_index("ix_alerts_state_asset_id", table_name="alerts_state")
    op.drop_index("ix_alerts_state_severity", table_name="alerts_state")
    op.drop_index("ix_alerts_state_status_seen", table_name="alerts_state")
    op.drop_index("ix_alerts_state_dedup_key", table_name="alerts_state")
    op.drop_index("ix_alerts_state_open_queue", table_name="alerts_state")
    op.drop_table("alerts_state")

    op.drop_index("ix_rules_mitre_techniques", table_name="rules")
    op.drop_index("ix_rules_groups", table_name="rules")
    op.drop_index("ix_rules_is_enabled", table_name="rules")
    op.drop_index("ix_rules_level", table_name="rules")
    op.drop_table("rules")

    op.drop_index("ix_log_sources_last_event_at", table_name="log_sources")
    op.drop_index("ix_log_sources_is_active", table_name="log_sources")
    op.drop_index("ix_log_sources_source_type", table_name="log_sources")
    op.drop_index("ix_log_sources_collector_id", table_name="log_sources")
    op.drop_index("uq_log_sources_external_key", table_name="log_sources")
    op.drop_index("uq_log_sources_name_active", table_name="log_sources")
    op.drop_table("log_sources")

    op.drop_index("ix_collectors_last_heartbeat", table_name="collectors")
    op.drop_index("ix_collectors_status", table_name="collectors")
    op.drop_table("collectors")

    op.drop_index("ix_role_data_scopes_asset_group_id", table_name="role_data_scopes")
    op.drop_table("role_data_scopes")

    op.drop_index("ix_asset_group_members_asset_id", table_name="asset_group_members")
    op.drop_table("asset_group_members")

    op.drop_index("ix_asset_identifiers_asset_id", table_name="asset_identifiers")
    op.drop_index("uq_asset_identifiers_primary", table_name="asset_identifiers")
    op.drop_index("uq_asset_identifiers_type_value", table_name="asset_identifiers")
    op.drop_table("asset_identifiers")

    op.drop_index("ix_assets_tags", table_name="assets")
    op.drop_index("ix_assets_updated_at", table_name="assets")
    op.drop_index("ix_assets_environment", table_name="assets")
    op.drop_index("ix_assets_type_status", table_name="assets")
    op.drop_index("ix_assets_active_criticality", table_name="assets")
    op.drop_index("uq_assets_name_active", table_name="assets")
    op.drop_table("assets")

    op.drop_index("ix_asset_groups_parent_id", table_name="asset_groups")
    op.drop_index("uq_asset_groups_name_active", table_name="asset_groups")
    op.drop_table("asset_groups")
