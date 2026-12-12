"""جداول مخزون الأصول — المرحلة 7 في خارطة التنفيذ.

━━━ الفكرة التي تحكم هذا الملف ━━━

الأصل ليس صفاً في جدول، بل **جسر** بين ثلاثة أشياء: حدثٌ وقع، وجهازٌ وقع عليه،
ومجموعةٌ تُعرَّف صلاحية رؤيته بها. وكل جدول هنا يخدم إحدى هذه الثلاث:

    assets               بيانات الأصل الوصفية والتصنيفية
    asset_identifiers    كيف يُربَط الحدث بالأصل (IP، MAC، اسم مضيف)
    asset_groups         كيف تُعرَّف صلاحية الرؤية (نطاق بيانات الدور)
    asset_group_members  الربط بين الاثنين

━━━ قراران يظهران في المناقشة ━━━

**١. لا مصفوفات `ip_addresses`/`hostnames` في `assets`.** وثيقة المعمارية
(§9) تعرضها مصفوفات، ونحن فصلناها إلى جدول `asset_identifiers`. السبب ليس
التطبيع الأكاديمي بل مسألة عملية: الاستكشاف التلقائي يسأل «هل رأينا هذا
الـ IP؟» عند **كل حدث** يحمل IP — وهذا سؤال يحتاج فهرساً فريداً على
(النوع، القيمة). المصفوفة تحتاج فهرس GIN للبحث فيها، و**لا تستطيع** منع
تسجيل نفس الـ IP على أصلين مختلفين: وهو بالضبط الخطأ الذي يُنتج «أصلين
لكل جهاز» في أول أسبوع تشغيل.

**٢. لا أعمدة مشتقّة على `assets`.** وثيقة المعمارية (§9) تعرض
`risk: {score, open_alerts, critical_alerts, last_alert_at}` و`last_seen`.
**رفضنا تخزينها**، وهذا قرار مقصود: كلها تُحسب من `alerts_state` وأحداث
Elasticsearch. تخزينها يعني وجود **حالة ثانية** لنفس الحقيقة، تتباعد عند
أول عملية فشلت في منتصفها (تنبيه أُغلق ولم يُنقص العدّاد). وتكلفة كتابتها
أسوأ: `last_seen` يتغيّر مع كل حدث — أي كتابة في PostgreSQL لكل حدث، وهو
عكس قرار الفصل بين المخزنين في §4.1 نصاً.

الاستعلام عن «أعلى الأصول خطراً» يجري عبر الفهرس الجزئي على التنبيهات
المفتوحة — أرقام حقيقية دائماً، لا أرقام قد تكون صحيحة.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import (
    AssetCriticality,
    AssetIdentifierType,
    AssetStatus,
    AssetType,
    DiscoverySource,
    Environment,
    Exposure,
)
from app.db.base import Base, CreatedAtMixin, TimestampMixin
from app.db.mixins import (
    ActorMixin,
    BigIntPrimaryKey,
    SoftDeleteMixin,
    UUIDPrimaryKey,
    enum_check,
    int_range_check,
    non_negative_check,
    positive_check,
    server_default_empty_text_array,
)


# ═══════════════════════════════════════════════════════════════════
# مجموعات الأصول
# ═══════════════════════════════════════════════════════════════════
class AssetGroup(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """مجموعة أصول هرمية — الوحدة التي يُعرَّف بها نطاق بيانات الدور.

    الهرم (`parent_id`) مقصود: الأدوار تُمنح رؤية عقدة، فترى ما تحتها.
    فمصمِّم يمنح دوراً رؤية «خوادم الفرع» بلا تعداد عشرة أسماء لكل خادم.

    ⚠️ **قيد معروف:** منع الحلقات (أ يصبح جدّ نفسه) غير قابل للتعبير في
    `CHECK` — يتطلّب استعلاماً على الشجرة عند كل كتابة. القيد هنا يمنع
    الحالة المباشرة (`id <> parent_id`) فقط، ومنع الحلقات العميقة مسؤولية
    طبقة الخدمة (المرحلة 7). سُجِّل هنا بدل إخفائه: معرفة حدّ القيد جزء
    من الدفاع عنه.
    """

    __tablename__ = "asset_groups"
    __table_args__ = (
        CheckConstraint("id <> parent_id", name="no_self_parent"),
        Index(
            "uq_asset_groups_name_active",
            "name",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_asset_groups_parent_id", "parent_id"),
        {
            "comment": (
                "مجموعات الأصول — أساس نطاق بيانات RBAC. "
                "المجموعة النظامية grp-all تمثّل المخزون كله"
            )
        },
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("asset_groups.id", ondelete="RESTRICT"),
        nullable=True,
        comment="RESTRICT: لا تُحذف مجموعة لها فروع — وإلا بقيت فروع معلَّقة بلا أب",
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_system: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        server_default=text("false"),
        comment="مجموعة نظامية لا تُحذف — مثل grp-all التي تمثّل المخزون كله",
    )


# ═══════════════════════════════════════════════════════════════════
# الأصول
# ═══════════════════════════════════════════════════════════════════
class Asset(UUIDPrimaryKey, TimestampMixin, SoftDeleteMixin, ActorMixin, Base):
    """أصل — جهاز أو خدمة أو تطبيق وقع عليه حدث.

    `first_seen` في وثيقة المعمارية هو `created_at` هنا: لحظة إدخال الأصل
    إلى المخزون. لا نُخزّن عموداً ثانياً بنفس المعنى.
    """

    __tablename__ = "assets"
    __table_args__ = (
        enum_check("asset_type", AssetType),
        enum_check("status", AssetStatus),
        enum_check("discovery_source", DiscoverySource),
        enum_check("environment", Environment),
        enum_check("exposure", Exposure),
        int_range_check("criticality", AssetCriticality.MIN, AssetCriticality.MAX),
        positive_check("silence_threshold_min"),
        non_negative_check("expected_eps"),
        Index(
            "uq_assets_name_active",
            "name",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        # الفهرس الذي يخدم شاشة الأصول مباشرةً: الأصول الحيّة مرتَّبة
        # بالخطورة. الفهرس الجزئي أصغر من فهرس كامل (لا يحمل أصولاً محذوفة)
        # فيبقى في الذاكرة حتى مع نموّ المخزون.
        Index(
            "ix_assets_active_criticality",
            "criticality",
            "name",
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_assets_type_status", "asset_type", "status"),
        Index("ix_assets_environment", "environment"),
        Index("ix_assets_updated_at", "updated_at"),
        # GIN للتصنيف الحرّ (`tags`): يسمح بـ `tags @> ARRAY['pii']` بفهرس
        Index("ix_assets_tags", "tags", postgresql_using="gin"),
        {
            "comment": (
                "مخزون الأصول — first_seen هو created_at. "
                "لا أعمدة مشتقّة (risk_score, last_seen): تُحسب من التنبيهات والأحداث"
            )
        },
    )

    name: Mapped[str] = mapped_column(
        String(128), nullable=False, comment="الاسم المختصر الفريد — srv-db-01"
    )
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    asset_type: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text(f"'{AssetType.UNKNOWN.value}'")
    )
    subtype: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="تخصيص النوع — postgresql، nginx، iis"
    )

    # ─── مضاعِف الخطورة ─────────────────────────────────────────────
    # هذا العمود هو ما يجعل الأولوية المُسلَّمة للمشروع 2 ذات معنى:
    # risk_score = clamp( normalized(rule.level) × (criticality/5) × confidence )
    criticality: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        server_default=text(f"'{AssetCriticality.MEDIUM}'"),
        comment="سلّم 1-5 — مضاعِف خطورة التنبيه (القسم 4.3)",
    )
    exposure: Mapped[str | None] = mapped_column(
        String(16), nullable=True, server_default=text(f"'{Exposure.INTERNAL.value}'")
    )
    environment: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text(f"'{Environment.PRODUCTION.value}'")
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{AssetStatus.UNKNOWN.value}'"),
        comment="unknown = أصل مرشّح من استكشاف تلقائي لم يعتمده محلل بعد",
    )
    discovery_source: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text(f"'{DiscoverySource.MANUAL.value}'"),
        comment="يفرّق الأصل المُدار يدوياً عن المُستنتَج آلياً",
    )

    # ─── الملكية والموقع ────────────────────────────────────────────
    owner_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    owner_email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    business_unit: Mapped[str | None] = mapped_column(String(128), nullable=True)
    site: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rack: Mapped[str | None] = mapped_column(String(32), nullable=True)
    room: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # ─── الشبكة ─────────────────────────────────────────────────────
    network_zone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    vlan: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    # CIDR لا نص: «10.10.20.0/24» قطعة شبكة لها نوعها في PostgreSQL،
    # ونوعها يمنع كتابة «10.10.20.0/33» أو «أهلاً» في حقل شبكة.
    network_segment: Mapped[str | None] = mapped_column(CIDR, nullable=True)

    # ─── نظام التشغيل ───────────────────────────────────────────────
    os_family: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_distribution: Mapped[str | None] = mapped_column(String(64), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    os_kernel: Mapped[str | None] = mapped_column(String(64), nullable=True)
    os_architecture: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # ─── الحوكمة والمراقبة ──────────────────────────────────────────
    compliance_scope: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )
    tags: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, server_default=server_default_empty_text_array()
    )

    # ─── توقّعات المراقبة (إعداد لا قياس) ───────────────────────────
    # فرق جوهري: هذه **توقّعات** يضبطها المحلل، وليست قياسات محسوبة.
    # المقياس الفعلي يأتي من Elasticsearch. فوجودها هنا تخزين لإعداد،
    # ووجود `last_seen` كان سيكون تخزيناً لقياس — وهذا ما رفضناه.
    logs_expected: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    expected_eps: Mapped[float | None] = mapped_column(
        Numeric(10, 2), nullable=True, comment="معدّل الأحداث المتوقَّع في الثانية"
    )
    silence_threshold_min: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        server_default=text("30"),
        comment="بعد كم دقيقة بلا أحداث يُعدّ الأصل صامتاً",
    )


class AssetIdentifier(BigIntPrimaryKey, CreatedAtMixin, Base):
    """مُعرّف أصل — الطريق الذي يربط الحدث بأصله.

    ━━━ هذا هو الجدول الذي يجعل «المهمة 34» ممكنة ━━━

    الإثراء يسأل عند كل حدث يحمل IP: «أي أصل هذا؟». الجواب استعلام بمفتاح
    فريد واحد على (النوع، القيمة) — لا مسح جدول ولا بحث في مصفوفات.

    والقيد الفريد **عام لا محصور بأصل**: نفس الـ IP لا يمكن أن يُسجَّل
    على أصلين. بلا هذا القيد، يُنتج أول تعارض أصلين لكل جهاز، فيتوزّع
    تاريخ التنبيهات بينهما ويصبح حساب خطورة الأصل بلا معنى.

    ⚠️ **لا قيود على شكل القيمة.** أُغريَت الفكرة: قيد صيغة MAC، وصيغة IP.
    رُفضت لأن سطراً واحداً بصيغة مورّد غريبة كان سيُسقط تسجيل المُعرّف
    بصمت أثناء الاقتناص — تحقّق شكل أفضل من غياب بيانات. الشكل يُتحقَّق
    في طبقة التطبيع (المرحلة 3) حيث يُسجَّل الإسقاط في `dropped_fields`.
    """

    __tablename__ = "asset_identifiers"
    __table_args__ = (
        enum_check("identifier_type", AssetIdentifierType),
        # ★ المفتاح الفريد للاستكشاف التلقائي: (النوع، القيمة) → أصل واحد
        Index(
            "uq_asset_identifiers_type_value",
            "identifier_type",
            "value",
            unique=True,
        ),
        # مُعرّف أساسي واحد لكل نوع لكل أصل — وإلا صار للأصل عنوانان
        # «أساسيان» يتنازعان العرض في الواجهة والتقارير.
        Index(
            "uq_asset_identifiers_primary",
            "asset_id",
            "identifier_type",
            unique=True,
            postgresql_where=text("is_primary"),
        ),
        Index("ix_asset_identifiers_asset_id", "asset_id"),
        {
            "comment": (
                "مُعرّفات الأصول — المفتاح الفريد على (النوع، القيمة) هو ما "
                "يجعل ربط الحدث بأصله استعلاماً واحداً بدل مسح للمخزون"
            )
        },
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        comment="CASCADE: المُعرّف صفة للأصل — لا معنى له بدونه",
    )
    identifier_type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(
        String(255), nullable=False, comment="القيمة كما وصلت — التطبيع في المرحلة 3"
    )
    is_primary: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    source: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="من أين عُرف المُعرّف — agent، syslog، manual"
    )


class AssetGroupMember(CreatedAtMixin, Base):
    """عضوية أصل في مجموعة — علاقة متعدد إلى متعدد.

    المفتاح المركّب يعني استحالة التسجيل المزدوج: الأصل إمّا في المجموعة
    أو ليس فيها، ولا يوجد صف «فيها مرّتين» يضاعف نتائج الاستعلام.
    """

    __tablename__ = "asset_group_members"
    __table_args__ = (
        Index("ix_asset_group_members_asset_id", "asset_id"),
        {
            "comment": (
                "عضوية الأصول في المجموعات — الوسيط الذي يُترجَم إلى شرط "
                "نطاق البيانات في كل استعلام (RBAC Data Scope)"
            )
        },
    )

    asset_group_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("asset_groups.id", ondelete="CASCADE"),
        primary_key=True,
        comment="CASCADE: حذف مجموعة يُلغي عضوياتها — العضوية تتبع المجموعة",
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        primary_key=True,
    )
