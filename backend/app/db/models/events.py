"""جدول الأحداث المركزية (SIME) — التخزين المستقل في PostgreSQL المحلية.

━━━ دور هذا الجدول من بنية SIME ━━━

المنصة SIME مستقلة بذاتها: تستقبل السجلات الخام من كل المصادر (Windows,
Linux, Firewall, Router, Web, DNS, DHCP, VPN) عبر `/ingest/raw`، تطبّعها
إلى أحداث ECS موحّدة، ثم تخزّن **الحدث الموحّد كاملاً** هنا في PostgreSQL
المحلية — لا في خدمة خارجية.

هذا الجدول هو المخزن المركزي الذي تعرض منه اللوحة وبحث الأحداث، ويُسأل
بـ SQL مباشرة (لا JSONB كامل مفتوح فقط) — فحقول الفهرسة المهمة أعمدة
حقيقية لتسريع البحث والتصفية، بينما يبقى الحدث الكامل في `payload` للعرض.

━━━ لماذا `id` منفصل عن `event_id`؟ ━━━

`event_id` (UUIDv7 نصي) هو المعرّف المستقر الذي يمرّ عبر كل خط المعالجة
ويستخدم للبحث وربط التنبيه — فلا يتغيّر أبداً. و`id` (bigint تسلسلي) مفتاح
داخلي رخيص للترقيم. انفصالهما يتيح `INDEX(event_id)` فريداً دون أن يدفع
ثمن مفتاح أساسي نصي.

━━━ القرار الجديد المقصود: التخزين المزدوج الموثّق ━━━

عند توفر Elasticsearch (اختياري) يُكتب الحدث أيضاً إلى `soc-events-*`
لأدوات التحليل النصي العميق؛ وعند غيابه تبقى PostgreSQL **المخزن الوحيد
والمصدر الوحيد** للعرض — وهذا يحقق "المنصة تعمل باستقلالية تامة
بلا اعتماد على ES".

"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    DateTime,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, CreatedAtMixin
from app.db.mixins import BigIntPrimaryKey


class NormalizedEvent(BigIntPrimaryKey, CreatedAtMixin, Base):
    """حدث موحّد مخزَّن مركزياً — قلب منصة SIME.

    كل صف = حدث واحد بعد التطبيع، يحمل:
    - الحدث كاملاً في `payload` (JSONB) — بنية normalised-event.v1
    - حقول فهرسة قابلة للبحث كأعمدة (timestamp, source_type, severity, ...)
    - الرسالة الأصلية محفوظة داخل payload.message وevent.original
    - حالة جودة المعالجة (quality_status) وظهور فشل التحليل
    """

    __tablename__ = "normalized_events"
    __table_args__ = (
        # فهرس زمني متوافق مع استعلامات اللوحة (آخر N ساعة)
        Index("ix_normalized_events_ts", "event_timestamp"),
        # استعلامات "حسب المصدر" في اللوحة والبحث
        Index("ix_normalized_events_source", "source_type", "event_timestamp"),
        Index("ix_normalized_events_severity", "severity"),
        Index("ix_normalized_events_asset", "asset_id"),
        # البحث بالرسالة الأصلية / المطابقة النصية
        Index(
            "ix_normalized_events_search",
            "source_ip",
            "hostname",
        ),
        {"comment": "الأحداث الموحّدة المركزية — مخزن SIME الأساسي"},
    )

    # ─── المعرّفات ────────────────────────────────────────────────
    event_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        comment="المعرّف المستقر للحدث (UUIDv7) — يُستخدم للبحث وربط التنبيه",
    )
    raw_ref: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        comment="مرجع السجل الخام (raw_id في soc-raw-* إن وُجد)",
    )

    # ─── حقول الفهرسة القابلة للبحث ───────────────────────────────
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        comment="زمن وقوع الحدث (UTC) — عمود للفلاتر الزمنية",
    )
    source_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        server_default=text("'unknown'"),
        comment="عائلة المصدر: windows, linux, network_device, firewall, web_server, application, dns, dhcp, vpn",
    )
    source_name: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم المصدر (مثل sshd، nginx)"
    )
    source_ip: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="IP المصدر"
    )
    destination_ip: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="IP الوجهة"
    )
    hostname: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم المضيف"
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="معرّف الأصل المرتبط (إن وُجد)"
    )

    # ─── التصنيف والخطورة ─────────────────────────────────────────
    event_category: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="الفئة (authentication, network, ...)"
    )
    event_action: Mapped[str | None] = mapped_column(
        String(96), nullable=True, comment="الفعل (authentication_failure, ...)"
    )
    event_outcome: Mapped[str | None] = mapped_column(
        String(24), nullable=True, comment="النتيجة (success, failure, unknown)"
    )
    severity: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        server_default=text("5"),
        comment="خطورة 1-15 (نظام Wazuh-like)"
    )
    severity_label: Mapped[str | None] = mapped_column(
        String(24), nullable=True, comment="informational/low/medium/high/critical"
    )
    username: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="المستخدم المرتبط"
    )
    rule_id: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="معرّف القاعدة إن أنتج تنبيهاً"
    )

    # ─── جودة المعالجة ────────────────────────────────────────────
    quality_status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        server_default=text("'complete'"),
        comment="complete | partial | unparsed",
    )
    parser_name: Mapped[str | None] = mapped_column(
        String(96), nullable=True, comment="اسم المطبّع/القاعدة التي حللت السجل"
    )
    dropped_fields: Mapped[list[Any] | None] = mapped_column(
        JSONB, nullable=True, comment="الحقول التي سقطت أثناء التطبيع"
    )

    # ─── الحدث الكامل + الرسالة الأصلية ──────────────────────────
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        comment="الحدث الموحّد كاملاً (normalized-event.v1) — للعرض والتصدير",
    )
    raw_message: Mapped[str | None] = mapped_column(
        Text, nullable=True, comment="الرسالة الأصلية كما وصلت — لا تُعدَّل أبداً"
    )

    # ─── مسار مرجعي ───────────────────────────────────────────────
    collectors_ref: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True, comment="معلومات المُجمِّع: id, type, source_type"
    )


class RawEvent(BigIntPrimaryKey, CreatedAtMixin, Base):
    """سجل خام محفوظ — يُستمر قبل التحليل والتطبيع.

    كل صف = سجل خام كما وصل حرفياً من المصدر، مُحتفظاً به قبل أي فك/تطبيع.
    الغرض من هذا الجدول:
      - السجل الخام لا يُسقط أبداً حتى لو فشل التحليل (لا فقدان صامت).
      - يُربط بالحدث الموحّد عبر raw_ref في normalized_events.
      - يحمل بصمة المحتوى (hash) لإثبات السلامة وسلسلة الحشو.
      - يحمل حالة المعالجة لتمكين إعادة المعالجة والإظهار في اللوحة.

    العلاقة: raw_events.raw_id ← normalized_events.raw_ref (مرجع نصي مستقر).
    """

    __tablename__ = "raw_events"
    __table_args__ = (
        Index("ix_raw_events_received", "received_at"),
        Index("ix_raw_events_source", "source_type", "received_at"),
        Index("ix_raw_events_status", "processing_status"),
        Index("ix_raw_events_hash", "payload_hash"),
        {"comment": "السجل الخام المحفوظ — يُحفظ قبل التطبيع ولا يُسقط"},
    )

    raw_id: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True,
        comment="المعرّف المستقر للسجل الخام (raw-…، يحاكي ULID)",
    )
    source_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="معرّف المصدر (LogSource.id) إن وُجد"
    )
    collector_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="معرّف المُجمِّع/الوكيل الذي أرسل"
    )
    collector_type: Mapped[str | None] = mapped_column(
        String(32), nullable=True, comment="نوع المُجمِّع الذي التقط السجل"
    )
    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'unknown'"),
        comment="عائلة المصدر: windows, linux, network_device, firewall, web_server, application, dns, dhcp, vpn",
    )
    source_name: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم المصدر (sshd, nginx, …)"
    )
    source_ip: Mapped[str | None] = mapped_column(
        String(64), nullable=True, comment="IP المصدر"
    )
    source_hostname: Mapped[str | None] = mapped_column(
        String(128), nullable=True, comment="اسم المضيف المصدر"
    )
    original_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True,
        comment="زمن وقوع الحدث في المصدر إن توفر — وإلا null"
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()"),
        comment="زمن الاستقبال (UTC) — يُسجَّل لحظة الوصول"
    )
    raw_payload: Mapped[str] = mapped_column(
        Text, nullable=False, comment="الحمولة الخام حرفياً — تُحفظ قبل أي تطبيع"
    )
    payload_format: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'plain'"),
        comment="plain | json | syslog | xml"
    )
    payload_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="SHA-256 للحمولة — بصمة السلامة وسلسلة الحشو"
    )
    processing_status: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'received'"),
        comment="received | parsed | normalized | failed | quarantined"
    )
    processing_error: Mapped[str | None] = mapped_column(
        Text, nullable=True, comment="وصف الخطأ إن فشل التحليل/التطبيع — يُعرض في اللوحة"
    )
    normalized_event_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True,
        comment="مرجع الحدث الموحّد عند نجاح التطبيع — يمثل العلاقة raw→normalized"
    )

