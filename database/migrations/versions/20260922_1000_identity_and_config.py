"""التهجير الأول — الهوية والصلاحيات والإعدادات.

Revision ID: 0001_identity_and_config
Revises:
Create Date: 2026-09-22

━━━ نطاق هذا التهجير ━━━

أحد تهجيرين يُنشئان مخطط قاعدة البيانات الوصفية كاملاً. هذا الجزء يحمل
الجداول التي **لا تشير إلى أي جدول آخر خارج نفسها**، فيصلح أساساً:

    users, roles, permissions, role_permissions, user_roles,
    sessions, api_keys, login_audit, audit_log,
    system_settings, integrations

━━━ ولماذا قسّمنا المخطط إلى تهجيرين لا ستّة كما ورد في الخطة الأولى؟ ━━━

الخطة الأولى كانت تُنشئ كل جدول في مرحلة عمله: التنبيهات في المرحلة 6
والأصول في 7 والمستخدمون في 8. وهي **غير قابلة للتنفيذ كما هي**: جدول
`alerts_state` يشير إلى `assets` و`users` — أي إلى جدولين يُنشآن بعده.
فإمّا تُضاف المفاتيح الأجنبية لاحقاً بتهجير ثانٍ على نفس الجدول (تعقيد
بلا مقابل)، أو يُعاد ترتيب المراحل. اخترنا الثاني.

والتقسيم إلى **اثنين** لا واحد سببه هذا الملف نفسه: التهجير الأول لا يعتمد
على أي شيء، والثاني يعتمد عليه وحده. فصارت السلسلة قوساً واضحاً:

    (لا شيء) ──▶ 0001 الهوية ──▶ 0002 الأصول والتنبيهات والتشغيل

النتيجة العملية: `alembic downgrade` يستطيع التراجع نصف خطوة وإعادة تطبيقها
— وهذا ما نستفيد منه في اختبار سلامة السلسلة.

⚠️ لا يُحرَّر هذا الملف بعد تطبيقه على بيئة مشتركة. أي تعديل لاحق = تهجير جديد.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_identity_and_config"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ═══════════════════════════════════════════════════════════════
    # users — المستخدمون
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=128), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("is_locked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("mfa_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("mfa_secret", sa.String(length=255), nullable=True),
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
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.CheckConstraint(
            "char_length(username) BETWEEN 3 AND 64", name="ck_users_username_length"
        ),
        sa.CheckConstraint("failed_attempts >= 0", name="ck_users_failed_attempts"),
        # مرجعيّان إلى نفس الجدول: أول SuperAdmin ليس له سلف (NULL)
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_users_created_by_users", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_users_updated_by_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        comment="حسابات المستخدمين — الحذف ناعم، والحقول الحسّاسة تُحجب في طبقة الاستجابة",
    )
    # فهرس فريد **جزئي**: الاسم يتحرّر عند الحذف الناعم، ويبقى الصف للتدقيق
    op.create_index(
        "uq_users_username_active",
        "users",
        ["username"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "uq_users_email_active",
        "users",
        ["email"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_users_is_active", "users", ["is_active"])
    op.create_index("ix_users_is_locked", "users", ["is_locked"])

    # ═══════════════════════════════════════════════════════════════
    # roles — الأدوار
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_system", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("severity_max", sa.String(length=16), nullable=True),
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
        # أدوار النظام السبعة مقيَّدة بالكتالوج، والأدوار المخصّصة حرّة
        sa.CheckConstraint(
            "NOT is_system OR name IN ("
            "'SuperAdmin', 'SOC_Admin', 'SOC_Analyst_L2', 'SOC_Analyst_L1', "
            "'Auditor', 'ReadOnly', 'Integrator')",
            name="ck_roles_system_role_name",
        ),
        sa.CheckConstraint(
            "severity_max IS NULL OR severity_max IN "
            "('info', 'low', 'medium', 'high', 'critical')",
            name="ck_roles_severity_max",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
        sa.UniqueConstraint("name", name="uq_roles_name"),
        comment="الأدوار السبعة المُهيّأة + أدوار مخصّصة",
    )
    op.create_index("ix_roles_is_system", "roles", ["is_system"])

    # ═══════════════════════════════════════════════════════════════
    # permissions — كتالوج الصلاحيات
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("resource", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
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
            "code IN ("
            "'dashboard:read', 'events:read', 'events:export', 'alerts:read', "
            "'alerts:write', 'assets:read', 'assets:write', 'rules:read', "
            "'rules:write', 'quality:read', 'quality:reprocess', 'health:read', "
            "'health:write', 'users:admin', 'audit:read', 'handoff:read', "
            "'handoff:admin', 'system:admin')",
            name="ck_permissions_code",
        ),
        sa.CheckConstraint(
            "code = resource || ':' || action", name="ck_permissions_code_matches_resource_action"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
        sa.UniqueConstraint("code", name="uq_permissions_code"),
        comment="كتالوج الصلاحيات — يُزرع من constants.py ولا يُحرَّر من الواجهة",
    )
    op.create_index("ix_permissions_resource", "permissions", ["resource"])

    # ═══════════════════════════════════════════════════════════════
    # role_permissions — ربط الأدوار بالصلاحيات
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "role_permissions",
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"], name="fk_role_permissions_role_id_roles", ondelete="CASCADE"
        ),
        # RESTRICT: لا تُحذف صلاحية ما دام دور يستخدمها
        sa.ForeignKeyConstraint(
            ["permission_id"],
            ["permissions.id"],
            name="fk_role_permissions_permission_id_permissions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("role_id", "permission_id", name="pk_role_permissions"),
        comment="ربط الأدوار بالصلاحيات — مفتاح مركّب يمنع التسجيل المزدوج بنيوياً",
    )

    # ═══════════════════════════════════════════════════════════════
    # user_roles — منح الأدوار
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "user_roles",
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("granted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_user_roles_user_id_users", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["role_id"], ["roles.id"], name="fk_user_roles_role_id_roles", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["granted_by"],
            ["users.id"],
            name="fk_user_roles_granted_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("user_id", "role_id", name="pk_user_roles"),
        comment="منح الأدوار للمستخدمين — granted_at هو created_at، وكل منح يحمل من منحه",
    )
    op.create_index("ix_user_roles_user_id", "user_roles", ["user_id"])
    op.create_index("ix_user_roles_role_id", "user_roles", ["role_id"])

    # ═══════════════════════════════════════════════════════════════
    # sessions — جلسات الدخول
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=128), nullable=False),
        sa.Column("ip", postgresql.INET(), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.CheckConstraint("expires_at > created_at", name="ck_sessions_expires_after_issue"),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_sessions_revoked_after_issue",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_sessions_user_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_sessions"),
        sa.UniqueConstraint("refresh_token_hash", name="uq_sessions_refresh_token_hash"),
        comment="جلسات الدخول — issued_at هو created_at، والرمز يُخزَّن مُهشَّراً فقط",
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])
    op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"])

    # ═══════════════════════════════════════════════════════════════
    # api_keys — مفاتيح التسليم الآلي
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("prefix", sa.String(length=12), nullable=False),
        sa.Column("key_hash", sa.String(length=128), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("usage_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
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
        # القيد المزدوج: `<@` يمنع صلاحية خارج الكتالوج، و`cardinality`
        # يمنع المصفوفة الفارغة (وهي محتواة في كل شيء فتمرّ من `<@`)
        sa.CheckConstraint(
            "scopes <@ ARRAY["
            "'dashboard:read', 'events:read', 'events:export', 'alerts:read', "
            "'alerts:write', 'assets:read', 'assets:write', 'rules:read', "
            "'rules:write', 'quality:read', 'quality:reprocess', 'health:read', "
            "'health:write', 'users:admin', 'audit:read', 'handoff:read', "
            "'handoff:admin', 'system:admin']::text[]",
            name="ck_api_keys_scopes",
        ),
        sa.CheckConstraint("cardinality(scopes) > 0", name="ck_api_keys_scopes_non_empty"),
        sa.CheckConstraint("usage_count >= 0", name="ck_api_keys_usage_count"),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name="fk_api_keys_owner_id_users", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_api_keys"),
        sa.UniqueConstraint("key_hash", name="uq_api_keys_key_hash"),
        comment="مفاتيح الـ API — تُخزَّن مُهشَّرة ولا تُعرض بعد الإنشاء",
    )
    op.create_index("ix_api_keys_owner_id", "api_keys", ["owner_id"])

    # ═══════════════════════════════════════════════════════════════
    # login_audit — تدقيق الدخول (مُضاف فقط)
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "login_audit",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("username_attempted", sa.String(length=64), nullable=False),
        sa.Column("result", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=64), nullable=True),
        sa.Column("ip", postgresql.INET(), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("geo_country", sa.String(length=2), nullable=True),
        sa.Column("geo_city", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "result IN ('success', 'failed', 'locked', 'disabled', 'mfa_required')",
            name="ck_login_audit_result",
        ),
        # RESTRICT: سجل الدخول يمنع حذف المستخدم — وNULL لمحاولة باسم غير موجود
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_login_audit_user_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_login_audit"),
        comment=(
            "تدقيق الدخول (مطلب 19) — at هو created_at. مُضاف فقط: "
            "لا updated_at ولا deleted_at، فالتعديل مستحيل بنيوياً"
        ),
    )
    op.create_index("ix_login_audit_created_at", "login_audit", ["created_at"])
    op.create_index(
        "ix_login_audit_username_created", "login_audit", ["username_attempted", "created_at"]
    )
    op.create_index("ix_login_audit_result_created", "login_audit", ["result", "created_at"])
    op.create_index("ix_login_audit_ip", "login_audit", ["ip"])

    # ═══════════════════════════════════════════════════════════════
    # audit_log — تدقيق عمليات الكتابة (مُضاف فقط)
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_type", sa.String(length=16), server_default=sa.text("'user'"), nullable=False),
        sa.Column("api_key_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("before", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("after", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("ip", postgresql.INET(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "action IN ('create', 'update', 'delete', 'login', 'logout', 'export', "
            "'acknowledge', 'assign', 'close', 'reprocess', 'handoff_deliver')",
            name="ck_audit_log_action",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'api_key', 'system')", name="ck_audit_log_actor_type"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_audit_log_user_id_users", ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["api_key_id"], ["api_keys.id"], name="fk_audit_log_api_key_id_api_keys",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_log"),
        comment=(
            "تدقيق عمليات الكتابة — at هو created_at. before/after كاملان "
            "لا فرقاً بينهما: التحقيق يسأل عن القيمة لا عن التغيّر"
        ),
    )
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])
    op.create_index("ix_audit_log_user_created", "audit_log", ["user_id", "created_at"])
    op.create_index("ix_audit_log_resource", "audit_log", ["resource_type", "resource_id"])
    op.create_index("ix_audit_log_action_created", "audit_log", ["action", "created_at"])
    op.create_index("ix_audit_log_request_id", "audit_log", ["request_id"])

    # ═══════════════════════════════════════════════════════════════
    # system_settings — إعدادات سلوك المنصة
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_type", sa.String(length=16), server_default=sa.text("'string'"), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("secret_ref", sa.String(length=128), nullable=True),
        sa.Column("is_secret", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("category", sa.String(length=32), server_default=sa.text("'general'"), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_editable", sa.Boolean(), server_default=sa.text("true"), nullable=False),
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
            "value_type IN ('string', 'int', 'float', 'bool', 'json')",
            name="ck_system_settings_value_type",
        ),
        # مطابقة نوع القيمة لنوعها الفعلي في JSONB — يمنع إعداداً يقول
        # «رقم» وقيمته نصّ، وهو خطأ لا يظهر إلا عند القراءة
        sa.CheckConstraint(
            "(value_type = 'string' AND jsonb_typeof(value) IN ('string')) OR "
            "(value_type = 'int' AND jsonb_typeof(value) IN ('number')) OR "
            "(value_type = 'float' AND jsonb_typeof(value) IN ('number')) OR "
            "(value_type = 'bool' AND jsonb_typeof(value) IN ('boolean')) OR "
            "(value_type = 'json' AND jsonb_typeof(value) IN ('object', 'array'))",
            name="ck_system_settings_value_type_matches_json",
        ),
        sa.CheckConstraint("length(btrim(key)) > 0", name="ck_system_settings_key"),
        sa.CheckConstraint(
            "key ~ '^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$'", name="ck_system_settings_key_is_dotted"
        ),
        sa.CheckConstraint(
            "(is_secret AND secret_ref IS NOT NULL) "
            "OR (NOT is_secret AND secret_ref IS NULL)",
            name="ck_system_settings_secret_ref_matches_flag",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_system_settings_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_system_settings_updated_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("key", name="pk_system_settings"),
        comment="إعدادات سلوك المنصة — لا أسرار: is_secret يعني أن القيمة اسم متغيّر بيئة",
    )
    op.create_index("ix_system_settings_category", "system_settings", ["category"])

    # ═══════════════════════════════════════════════════════════════
    # integrations — الأنظمة الخارجية المتكاملة
    # ═══════════════════════════════════════════════════════════════
    op.create_table(
        "integrations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("secret_ref", sa.String(length=128), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'not_configured'"),
            nullable=False,
        ),
        sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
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
            "kind IN ('wazuh', 'elasticsearch', 'syslog_source', 'smtp', 'webhook', 'kafka')",
            name="ck_integrations_kind",
        ),
        sa.CheckConstraint(
            "status IN ('ok', 'degraded', 'unavailable', 'not_configured')",
            name="ck_integrations_status",
        ),
        # يرفض أي قيمة لا تبدو اسم متغيّر بيئة — فيمنع كتابة سرّ خام في العمود
        sa.CheckConstraint(
            "secret_ref IS NULL OR secret_ref ~ '^[A-Z][A-Z0-9_]*$'",
            name="ck_integrations_secret_ref_is_env_var_name",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_integrations_created_by_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name="fk_integrations_updated_by_users",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_integrations"),
        sa.UniqueConstraint("code", name="uq_integrations_code"),
        comment="الأنظمة الخارجية المتكاملة — config بلا أسرار، والسرّ اسم متغيّر بيئة",
    )
    op.create_index("ix_integrations_kind", "integrations", ["kind"])
    op.create_index("ix_integrations_enabled_status", "integrations", ["is_enabled", "status"])


def downgrade() -> None:
    # الترتيب معاكس للإنشاء: الجداول التابعة أولاً
    op.drop_index("ix_integrations_enabled_status", table_name="integrations")
    op.drop_index("ix_integrations_kind", table_name="integrations")
    op.drop_table("integrations")

    op.drop_index("ix_system_settings_category", table_name="system_settings")
    op.drop_table("system_settings")

    op.drop_index("ix_audit_log_request_id", table_name="audit_log")
    op.drop_index("ix_audit_log_action_created", table_name="audit_log")
    op.drop_index("ix_audit_log_resource", table_name="audit_log")
    op.drop_index("ix_audit_log_user_created", table_name="audit_log")
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    op.drop_table("audit_log")

    op.drop_index("ix_login_audit_ip", table_name="login_audit")
    op.drop_index("ix_login_audit_result_created", table_name="login_audit")
    op.drop_index("ix_login_audit_username_created", table_name="login_audit")
    op.drop_index("ix_login_audit_created_at", table_name="login_audit")
    op.drop_table("login_audit")

    op.drop_index("ix_api_keys_owner_id", table_name="api_keys")
    op.drop_table("api_keys")

    op.drop_index("ix_sessions_expires_at", table_name="sessions")
    op.drop_index("ix_sessions_user_id", table_name="sessions")
    op.drop_table("sessions")

    op.drop_index("ix_user_roles_role_id", table_name="user_roles")
    op.drop_index("ix_user_roles_user_id", table_name="user_roles")
    op.drop_table("user_roles")

    op.drop_table("role_permissions")

    op.drop_index("ix_permissions_resource", table_name="permissions")
    op.drop_table("permissions")

    op.drop_index("ix_roles_is_system", table_name="roles")
    op.drop_table("roles")

    op.drop_index("ix_users_is_locked", table_name="users")
    op.drop_index("ix_users_is_active", table_name="users")
    op.drop_index("uq_users_email_active", table_name="users")
    op.drop_index("uq_users_username_active", table_name="users")
    op.drop_table("users")
