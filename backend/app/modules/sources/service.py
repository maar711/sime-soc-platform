"""منطق إدارة مصادر السجلات — UC-03: Configure Log Source.

━━━ قواعد UC-03 ━━━

**الربط بالأصل:** كل مصدر يجب أن يكون مرتبطاً بأصل موجود.

**نطاق الصلاحيات:**
- `sources:write` — إنشاء/تعديل/حذف/تفعيل/تعطيل/اختبار الاتصال
- `sources:read` — عرض فقط

**قاعدة التمكين:** لا يمكن تفعيل مصدر (`enabled=true`) ما لم يكن `status=verified`.
مصدر `status=unverified` أو `status=failed` لا يمكن تفعيله.

**اختبار الاتصال:**
- يُجرى قبل التفعيل
- النجاح → `status=verified`
- الفشل → `status=failed` + diagnostics
- النتائج تُسجَّل في سجل التدقيق
"""

from __future__ import annotations

import asyncio
import errno
import socket
import ssl
import time
import uuid
from contextlib import suppress
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import (
    AssetType,
    AuditAction,
    CollectorHealth,
    CollectorType,
    ConfigurationStatus,
    SourceProtocol,
    SourceStatus,
    SourceType,
)
from app.core.context import RequestContext
from app.core.dependencies import Principal, now_utc
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models.assets import Asset
from app.db.models.sources import LogSource
from app.modules.assets.schemas import AssetCreate
from app.modules.assets.service import create_asset_service
from app.modules.discovery.scanner import detect_local_ip
from app.modules.sources import repository as repo
from app.modules.sources.profiles import (
    management_profiles_for,
    profiles_for,
    recommended_profile,
)
from app.modules.sources.schemas import (
    ConnectivityTestDiagnostics,
    ConnectivityTestResult,
    LogSourceConnectivityTest,
    LogSourceCreate,
    LogSourceDetailOut,
    LogSourceListResponse,
    LogSourceOut,
    LogSourceUpdate,
    QuickSourceCreate,
    SourceDiscoveryRequest,
    SourceDiscoveryResult,
    SourcePortProbe,
)


# ═══════════════════════════════════════════════════════════════════
# قواعد العمل
# ═══════════════════════════════════════════════════════════════════
def _validate_activation(source: LogSource, *, enabled: bool) -> None:
    """يرفض تفعيل مصدر لم يجتز اختبار الاتصال.

    ━━━ القاعدة ━━━

    `enabled=true` requires `status=verified`.
    Unverified or failed sources cannot be activated.
    """
    if not enabled:
        return
    if source.status != str(SourceStatus.VERIFIED):
        raise ValidationFailedError(
            f"لا يمكن تفعيل المصدر — يجب اجتياز اختبار الاتصال أولاً. "
            f"الحالة الحالية: {source.status}"
        )


def _build_out(source: LogSource) -> LogSourceOut:
    """يبني LogSourceOut من صفّ — نقطة البناء الوحيدة."""
    return LogSourceOut(
        id=source.id,
        name=source.name,
        source_type=source.source_type,
        collector_type=source.collector_type,
        protocol=source.protocol,
        endpoint=source.endpoint,
        port=source.port,
        status=source.status,
        enabled=source.enabled,
        asset_id=source.asset_id,
        configuration_status=source.configuration_status,
        health_status=source.health_status,
        last_seen=source.last_seen,
        last_event_at=source.last_event_at,
        is_active=source.is_active,
        tags=source.tags,
        created_at=source.created_at,
        updated_at=source.updated_at,
    )


def _snapshot(source: LogSource) -> dict:
    """لقطة قابلة للتدقيق من صفّ المصدر."""
    return {
        "id": str(source.id),
        "name": source.name,
        "source_type": source.source_type,
        "collector_type": source.collector_type,
        "protocol": source.protocol,
        "endpoint": source.endpoint,
        "port": source.port,
        "status": source.status,
        "enabled": source.enabled,
        "configuration_status": source.configuration_status,
        "health_status": source.health_status,
        "asset_id": str(source.asset_id) if source.asset_id else None,
    }


# ═══════════════════════════════════════════════════════════════════
# اختبار الاتصال — التنفيذ الفعلي
# ═══════════════════════════════════════════════════════════════════
async def _test_tcp_connectivity(
    endpoint: str,
    port: int,
    timeout_sec: float = 5.0,
    *,
    use_tls: bool = False,
) -> tuple[bool, float | None, ConnectivityTestDiagnostics]:
    """اختبار اتصال TCP — يُعيد النجاح/الفشل + زمن الاستجابة + التشخيص."""
    diagnostics = ConnectivityTestDiagnostics(
        connection_attempted=f"{endpoint}:{port}",
        port_reachable=None,
        host_resolvable=None,
    )
    latency_ms: float | None = None

    # التحقق من حلّ الاسم
    try:
        await asyncio.get_event_loop().getaddrinfo(endpoint, None)
        diagnostics.host_resolvable = True
    except (socket.gaierror, OSError):
        diagnostics.host_resolvable = False
        diagnostics.error_code = "HOST_UNRESOLVABLE"
        diagnostics.error_message = f"لا يمكن حلّ اسم المضيف: {endpoint}"
        diagnostics.suggestion = "تحقق من صحة اسم المضيف/IP"
        return False, None, diagnostics

    # محاولة الاتصال TCP — قياس زمن حقيقي لا قيمة ثابتة
    try:
        started = time.perf_counter()
        connection = (
            asyncio.open_connection(
                endpoint,
                port,
                ssl=ssl.create_default_context(),
                server_hostname=endpoint,
            )
            if use_tls
            else asyncio.open_connection(endpoint, port)
        )
        _reader, writer = await asyncio.wait_for(
            connection,
            timeout=timeout_sec,
        )
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        writer.close()
        await writer.wait_closed()
        diagnostics.port_reachable = True
        return True, latency_ms, diagnostics
    except TimeoutError:
        diagnostics.port_reachable = False
        diagnostics.error_code = "CONNECTION_TIMEOUT"
        diagnostics.error_message = f"انتهت مهلة الاتصال بـ {endpoint}:{port}"
        diagnostics.suggestion = "تحقق من أن المنفذ مفتوح وأن الجدار يسمح بالاتصال"
        return False, None, diagnostics
    except ssl.SSLError as e:
        diagnostics.port_reachable = True
        diagnostics.error_code = "TLS_HANDSHAKE_FAILED"
        diagnostics.error_message = str(e)
        diagnostics.suggestion = "تحقق من إعداد TLS وشهادة الخادم وسلسلة الثقة"
        return False, None, diagnostics
    except ConnectionRefusedError:
        diagnostics.port_reachable = False
        diagnostics.error_code = "CONNECTION_REFUSED"
        diagnostics.error_message = f"تم رفض الاتصال بـ {endpoint}:{port}"
        diagnostics.suggestion = "تحقق من أن الخدمة تعمل على المنفذ المستهدف"
        return False, None, diagnostics
    except OSError as e:
        diagnostics.port_reachable = False
        diagnostics.error_code = f"OS_ERROR_{e.errno}"
        diagnostics.error_message = str(e)
        if e.errno == errno.EHOSTUNREACH:
            diagnostics.suggestion = "المضيف غير قابل للوصول — تحقق من الشبكة"
        elif e.errno == errno.ENETUNREREACH:
            diagnostics.suggestion = "الشبكة غير قابلة للوصول"
        else:
            diagnostics.suggestion = "راجع رسالة الخطأ أعلاه للتشخيص"
        return False, None, diagnostics


async def _test_udp_connectivity(
    endpoint: str,
    port: int,
    timeout_sec: float = 5.0,
) -> tuple[bool, float | None, ConnectivityTestDiagnostics]:
    """يرسل مسبار UDP — لكنه لا يستطيع تأكيد أن الخادم يستقبل.

    ``connect()`` على UDP يثبت فقط أن نظام التشغيل قبل المسار، لا أن هناك
    خدمة تستمع. لذلك لا نعيد ``success=True`` هنا: المصدر يبقى غير موثّق حتى
    يصل سجل حقيقي منه (أو يُختبر عبر TCP/TLS). هذا هو معنى «اتصال حقيقي
    بتأكيد» الذي تطلبه UC-03.
    """
    diagnostics = ConnectivityTestDiagnostics(
        connection_attempted=f"{endpoint}:{port}/UDP",
        port_reachable=None,
        host_resolvable=None,
    )

    # التحقق من حلّ الاسم
    try:
        await asyncio.get_event_loop().getaddrinfo(endpoint, None)
        diagnostics.host_resolvable = True
    except (socket.gaierror, OSError):
        diagnostics.host_resolvable = False
        diagnostics.error_code = "HOST_UNRESOLVABLE"
        diagnostics.error_message = f"لا يمكن حلّ اسم المضيف: {endpoint}"
        diagnostics.suggestion = "تحقق من صحة اسم المضيف/IP"
        return False, None, diagnostics

    # إرسال مسبار UDP: يثبت المسار فقط، ولا يثبت وجود مستقبل
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        loop = asyncio.get_event_loop()
        await asyncio.wait_for(
            loop.sock_connect(sock, (endpoint, port)),
            timeout=timeout_sec,
        )
        with suppress(OSError):
            sock.send(b"<14>SIME connectivity probe")
        diagnostics.port_reachable = None
        diagnostics.error_code = "UDP_UNCONFIRMED"
        diagnostics.error_message = (
            f"أُرسل مسبار UDP إلى {endpoint}:{port} لكن لا يمكن تأكيد الاستقبال."
        )
        diagnostics.suggestion = (
            "UDP لا يعطي تأكيداً بالوصول. استخدم TCP/TLS للتحقق، أو انتظر "
            "وصول سجل حقيقي من المصدر قبل اعتباره موثّقاً."
        )
        return False, None, diagnostics
    except TimeoutError:
        diagnostics.port_reachable = None  # Unknown — UDP doesn't give connection refused
        diagnostics.error_code = "UDP_TIMEOUT"
        diagnostics.error_message = f"انتهت مهلة UDP لـ {endpoint}:{port}"
        diagnostics.suggestion = (
            "UDP لا يعطي تأكيداً بالوصول. تأكد من أن المنفذ مفتوح "
            "والمخدم يستقبل — جرب TCP إذا كان ممكناً"
        )
        return False, None, diagnostics
    except OSError as e:
        diagnostics.port_reachable = None
        diagnostics.error_code = f"UDP_ERROR_{e.errno}"
        diagnostics.error_message = str(e)
        diagnostics.suggestion = "راجع رسالة الخطأ للتشخيص"
        return False, None, diagnostics
    finally:
        if sock is not None:
            sock.close()


async def _test_wazuh_agent_connectivity(
    endpoint: str,
    port: int | None,
    timeout_sec: float = 5.0,
) -> tuple[bool, float | None, ConnectivityTestDiagnostics]:
    """اختبار اتصال وكيل Wazuh.

    Wazuh Agent typically communicates on port 1514/UDP (or 1515/TCP for enrollment).
    We test if the Wazuh manager port is reachable.
    """
    target_port = port if port else 1514
    return await _test_tcp_connectivity(endpoint, target_port, timeout_sec)


async def _test_syslog_connectivity(
    protocol: str,
    endpoint: str,
    port: int | None,
    timeout_sec: float = 5.0,
) -> tuple[bool, float | None, ConnectivityTestDiagnostics]:
    """اختبار اتصال Syslog."""
    target_port = _resolve_connection_port(
        str(CollectorType.SYSLOG_NG.value), protocol, port
    )

    if protocol == str(SourceProtocol.UDP.value):
        return await _test_udp_connectivity(endpoint, target_port, timeout_sec)
    if protocol == str(SourceProtocol.TLS.value):
        return await _test_tcp_connectivity(
            endpoint, target_port, timeout_sec, use_tls=True
        )
    else:
        return await _test_tcp_connectivity(endpoint, target_port, timeout_sec)


def _resolve_connection_port(
    collector_type: str,
    protocol: str,
    port: int | None,
) -> int:
    """Returns the configured port or the listener default for this collector."""
    if port is not None:
        return port
    if collector_type == str(CollectorType.WAZUH_AGENT.value):
        return 1514
    if collector_type == str(CollectorType.SYSLOG_NG.value):
        if protocol == str(SourceProtocol.UDP.value):
            return 514
        if protocol == str(SourceProtocol.TLS.value):
            return 6514
        return 601
    if collector_type in (
        str(CollectorType.FILEBEAT.value),
        str(CollectorType.WINLOGBEAT.value),
    ):
        return 5044
    return 80


async def _test_filebeat_connectivity(
    endpoint: str,
    port: int | None,
    timeout_sec: float = 5.0,
) -> tuple[bool, float | None, ConnectivityTestDiagnostics]:
    """اختبار اتصال Filebeat/Winlogbeat.

    Filebeat typically uses Beats input on a configurable port (e.g., 5044).
    """
    target_port = port if port else 5044
    return await _test_tcp_connectivity(endpoint, target_port, timeout_sec)


async def _test_connectivity_impl(
    collector_type: str,
    protocol: str,
    endpoint: str | None,
    port: int | None,
    timeout_sec: float = 5.0,
) -> ConnectivityTestResult:
    """ينفّذ اختبار الاتصال الفعلي بناءً على نوع المُجمِّع."""
    start = datetime.now(UTC)
    target_port = _resolve_connection_port(collector_type, protocol, port)

    if not endpoint:
        return ConnectivityTestResult(
            success=False,
            latency_ms=None,
            tested_at=start,
            protocol=protocol,
            endpoint=None,
            port=target_port,
            collector_type=collector_type,
            diagnostics=ConnectivityTestDiagnostics(
                error_code="NO_ENDPOINT",
                error_message="لم يُحدَّد عنوان الاتصال",
                suggestion="أدخل عنوان endpoint أو hostname للمصدر",
            ),
        )

    if collector_type == str(CollectorType.WAZUH_AGENT.value):
        success, latency, diagnostics = await _test_wazuh_agent_connectivity(
            endpoint, port, timeout_sec
        )
    elif collector_type == str(CollectorType.SYSLOG_NG.value):
        success, latency, diagnostics = await _test_syslog_connectivity(
            protocol, endpoint, port, timeout_sec
        )
    elif collector_type in (
        str(CollectorType.FILEBEAT.value),
        str(CollectorType.WINLOGBEAT.value),
    ):
        success, latency, diagnostics = await _test_filebeat_connectivity(
            endpoint, target_port, timeout_sec
        )
    else:
        success, latency, diagnostics = await _test_tcp_connectivity(
            endpoint, target_port, timeout_sec
        )

    elapsed_ms = (
        (datetime.now(UTC) - start).total_seconds() * 1000 if success else None
    )

    return ConnectivityTestResult(
        success=success,
        latency_ms=latency if latency is not None else elapsed_ms,
        tested_at=start,
        protocol=protocol,
        endpoint=endpoint,
        port=target_port,
        collector_type=collector_type,
        diagnostics=diagnostics,
    )


# ═══════════════════════════════════════════════════════════════════
# CRUD — نقاط الدخول العامة
# ═══════════════════════════════════════════════════════════════════
async def list_log_sources(
    session: AsyncSession,
    *,
    search: str | None = None,
    source_type: str | None = None,
    status: str | None = None,
    enabled: bool | None = None,
    asset_id: uuid.UUID | None = None,
    collector_type: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> LogSourceListResponse:
    """قائمة مصادر مع الترقيم والمرشّحات."""
    rows, total = await repo.list_log_sources(
        session,
        search=search,
        source_type=source_type,
        status=status,
        enabled=enabled,
        asset_id=asset_id,
        collector_type=collector_type,
        offset=(page - 1) * page_size,
        limit=page_size,
    )
    return LogSourceListResponse(
        items=[_build_out(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        has_next=page * page_size < total,
    )


async def get_log_source(
    session: AsyncSession,
    log_source_id: uuid.UUID,
) -> LogSourceDetailOut:
    """مصدر سجل بتفاصيله."""
    source = await repo.get_log_source(session, log_source_id)
    if source is None:
        raise NotFoundError("مصدر السجل غير موجود")
    out = LogSourceDetailOut(
        id=source.id,
        name=source.name,
        source_type=source.source_type,
        collector_type=source.collector_type,
        protocol=source.protocol,
        endpoint=source.endpoint,
        port=source.port,
        status=source.status,
        enabled=source.enabled,
        asset_id=source.asset_id,
        configuration_status=source.configuration_status,
        health_status=source.health_status,
        last_seen=source.last_seen,
        last_event_at=source.last_event_at,
        is_active=source.is_active,
        tags=source.tags,
        created_at=source.created_at,
        updated_at=source.updated_at,
        notes=source.notes,
        original_format=source.original_format,
        expected_interval_sec=source.expected_interval_sec,
        environment=source.environment,
        collector_id=source.collector_id,
        external_key=source.external_key,
        host=source.host,
        last_connectivity_test=None,
    )
    return out


async def create_log_source(
    session: AsyncSession,
    *,
    principal: Principal,
    payload: LogSourceCreate,
    context: RequestContext | None = None,
) -> LogSourceOut:
    """ينشئ مصدر سجل جديد مرتبط بأصل موجود.

    ━━ التحققات ━━

    1. الأصل موجود: `asset_id` يجب أن يُشير لأصل موجود وغير محذوف
    2. لا تكرار: نفس `name` للأصل نفسه
    3. التمكين مشروط: لا يمكن تفعيل مصدر لم يجتز الاختبار
    """
    # 1. التحقق من وجود الأصل
    asset = await repo.get_asset(session, payload.asset_id)
    if asset is None:
        raise NotFoundError(f"الأصل {payload.asset_id} غير موجود")

    # 2. التحقق من عدم تكرار الاسم للأصل نفسه
    existing = await repo.list_log_sources(
        session,
        asset_id=payload.asset_id,
        search=payload.name,
        offset=0,
        limit=1,
    )
    if existing[0]:  # إذا وجدت مصادر بنفس الاسم
        raise ConflictError(
            f"يوجد مصدر بنفس الاسم '{payload.name}' للأصل ذاته"
        )

    # 3. قاعدة التمكين: لا تفعيل بدون تحقق
    status = str(SourceStatus.UNVERIFIED.value)
    enabled = False  #Always start disabled — must pass connectivity test first

    # Create
    source = await repo.create_log_source(
        session,
        name=payload.name,
        source_type=payload.source_type,
        asset_id=payload.asset_id,
        collector_type=payload.collector_type,
        protocol=payload.protocol,
        endpoint=payload.endpoint,
        port=payload.port,
        configuration_status=str(ConfigurationStatus.PENDING.value),
        status=status,
        enabled=enabled,
        environment=payload.environment,
        original_format=payload.original_format,
        expected_interval_sec=payload.expected_interval_sec,
        tags=payload.tags,
        notes=payload.notes,
        created_by=principal.user_id,
    )

    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="log_source",
        resource_id=source.id,
        actor=principal,
        after=_snapshot(source),
        context=context,
    )
    out = _build_out(source)
    await session.commit()
    return out


async def update_log_source(
    session: AsyncSession,
    *,
    principal: Principal,
    log_source_id: uuid.UUID,
    payload: LogSourceUpdate,
    context: RequestContext | None = None,
) -> LogSourceOut:
    """يُعدّل إعدادات مصدر سجل.

    ━━ قاعدة التمكين ━━

    إذا كان `enabled=True` (التعديل يُفعّله) و`status != verified` → 422.
    """
    source = await repo.get_log_source(session, log_source_id)
    if source is None:
        raise NotFoundError("مصدر السجل غير موجود")

    before = _snapshot(source)

    # التفعيل/التعطيل لهما نقطتا نهاية مستقلتان؛ التحديث هنا لا يغيّر enabled.
    updated = await repo.update_log_source(
        session,
        source,
        name=payload.name,
        source_type=payload.source_type,
        collector_type=payload.collector_type,
        protocol=payload.protocol,
        endpoint=payload.endpoint,
        port=payload.port,
        environment=payload.environment,
        original_format=payload.original_format,
        expected_interval_sec=payload.expected_interval_sec,
        tags=payload.tags,
        notes=payload.notes,
        updated_by=principal.user_id,
    )

    # تغيير الحالة إلى unverified عند تغيير الإعدادات
    config_changed = (
        payload.protocol is not None
        or payload.endpoint is not None
        or payload.port is not None
        or payload.collector_type is not None
    )
    if config_changed and updated.status == str(SourceStatus.VERIFIED):
        updated.status = str(SourceStatus.UNVERIFIED.value)
        updated.enabled = False

    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="log_source",
        resource_id=source.id,
        actor=principal,
        before=before,
        after=_snapshot(updated),
        context=context,
    )
    out = _build_out(updated)
    await session.commit()
    return out


async def delete_log_source(
    session: AsyncSession,
    *,
    principal: Principal,
    log_source_id: uuid.UUID,
    context: RequestContext | None = None,
) -> None:
    """حذف ناعم لمصدر سجل — الصفّ يبقى للتدقيق."""
    source = await repo.get_log_source(session, log_source_id)
    if source is None:
        raise NotFoundError("مصدر السجل غير موجود")

    before = _snapshot(source)
    now = now_utc()
    await repo.soft_delete(session, source, now=now)

    await record_audit(
        session,
        action=AuditAction.DELETE,
        resource_type="log_source",
        resource_id=source.id,
        actor=principal,
        before=before,
        after={"deleted_at": str(now), "is_active": False},
        context=context,
    )
    await session.commit()


async def enable_log_source(
    session: AsyncSession,
    *,
    principal: Principal,
    log_source_id: uuid.UUID,
    context: RequestContext | None = None,
) -> LogSourceOut:
    """تفعيل مصدر سجل.

    ━━ القاعدة ━━

    لا يمكن التفعيل إلا إذا `status = verified`.
    """
    source = await repo.get_log_source(session, log_source_id)
    if source is None:
        raise NotFoundError("مصدر السجل غير موجود")

    if source.status != str(SourceStatus.VERIFIED):
        if source.status == str(SourceStatus.UNVERIFIED):
            raise ValidationFailedError(
                "لا يمكن التفعيل — يجب اجتياز اختبار الاتصال أولاً"
            )
        raise ValidationFailedError(
            f"لا يمكن التفعيل — حالة المصدر: {source.status}"
        )

    before = _snapshot(source)
    source.enabled = True
    source.status = str(SourceStatus.ACTIVE.value)
    source.updated_by = principal.user_id

    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="log_source",
        resource_id=source.id,
        actor=principal,
        before=before,
        after=_snapshot(source),
        context=context,
    )
    out = _build_out(source)
    await session.commit()
    return out


async def disable_log_source(
    session: AsyncSession,
    *,
    principal: Principal,
    log_source_id: uuid.UUID,
    context: RequestContext | None = None,
) -> LogSourceOut:
    """تعطيل مصدر سجل."""
    source = await repo.get_log_source(session, log_source_id)
    if source is None:
        raise NotFoundError("مصدر السجل غير موجود")

    before = _snapshot(source)
    source.enabled = False
    source.status = str(SourceStatus.DISABLED.value)
    source.updated_by = principal.user_id

    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="log_source",
        resource_id=source.id,
        actor=principal,
        before=before,
        after=_snapshot(source),
        context=context,
    )
    out = _build_out(source)
    await session.commit()
    return out


# ═══════════════════════════════════════════════════════════════════
# اختبار الاتصال — UC-03 Core Workflow
# ═══════════════════════════════════════════════════════════════════
async def test_connectivity(
    session: AsyncSession,
    *,
    principal: Principal,
    log_source_id: uuid.UUID | None = None,
    payload: LogSourceConnectivityTest | None = None,
    context: RequestContext | None = None,
) -> ConnectivityTestResult:
    """ينفّذ اختبار الاتصال على مصدر موجود أو إعدادات مُقترَحة.

    ━━ المسار 1: اختبار على مصدر موجود ━━

    `log_source_id` موجود → يستخدم إعدادات المصدر
    ثم يُحدّث `status` و`configuration_status` بناءً على النتيجة

    ━━ المسار 2: اختبار إعدادات مقترحة ━━

    `payload` فقط → يُجري الاختبار دون حفظ
    """
    if log_source_id is not None:
        # المسار 1: اختبار على مصدر موجود
        source = await repo.get_log_source(session, log_source_id)
        if source is None:
            raise NotFoundError("مصدر السجل غير موجود")

        result = await _test_connectivity_impl(
            collector_type=source.collector_type,
            protocol=source.protocol,
            endpoint=source.endpoint,
            port=source.port,
        )

        before = _snapshot(source)
        if result.success:
            source.status = str(SourceStatus.VERIFIED.value)
            source.configuration_status = str(ConfigurationStatus.VALIDATED.value)
            source.health_status = str(CollectorHealth.ACTIVE.value)
        else:
            source.status = str(SourceStatus.FAILED.value)
            source.configuration_status = str(ConfigurationStatus.INVALID.value)
            source.health_status = str(CollectorHealth.OFFLINE.value)
        source.updated_by = principal.user_id

        await record_audit(
            session,
            action=AuditAction.CONNECTIVITY_TEST,
            resource_type="log_source",
            resource_id=source.id,
            actor=principal,
            before=before,
            after={
                **_snapshot(source),
                "connectivity_test_success": result.success,
                "connectivity_test_latency_ms": result.latency_ms,
                "connectivity_test_diagnostics": result.diagnostics.model_dump()
                if result.diagnostics
                else None,
            },
            context=context,
        )
        await session.commit()
        return result

    elif payload is not None:
        # المسار 2: اختبار إعدادات مقترَحة (بدون حفظ)
        result = await _test_connectivity_impl(
            collector_type=payload.collector_type,
            protocol=payload.protocol,
            endpoint=payload.endpoint,
            port=payload.port,
        )

        await record_audit(
            session,
            action=AuditAction.CONNECTIVITY_TEST,
            resource_type="log_source",
            resource_id=None,
            actor=principal,
            after={
                "connectivity_test_success": result.success,
                "connectivity_test_latency_ms": result.latency_ms,
                "connectivity_test_endpoint": payload.endpoint,
                "connectivity_test_port": payload.port,
                "connectivity_test_protocol": payload.protocol,
                "connectivity_test_collector_type": payload.collector_type,
                "connectivity_test_diagnostics": result.diagnostics.model_dump()
                if result.diagnostics
                else None,
            },
            context=context,
        )
        await session.commit()
        return result

    else:
        raise ValidationFailedError(
            "يجب تحديد إما log_source_id أو payload للاختبار"
        )


# ─── اكتشاف المنافذ والإضافة السريعة ────────────────────────────────
_ASSET_TYPE_BY_SOURCE = {
    SourceType.WINDOWS.value: AssetType.WORKSTATION.value,
    SourceType.LINUX.value: AssetType.SERVER.value,
    SourceType.NETWORK_DEVICE.value: AssetType.NETWORK_DEVICE.value,
    SourceType.FIREWALL.value: AssetType.FIREWALL.value,
    SourceType.WEB_SERVER.value: AssetType.WEB_SERVER.value,
    SourceType.APPLICATION.value: AssetType.APPLICATION.value,
    SourceType.DNS.value: AssetType.SERVER.value,
    SourceType.DHCP.value: AssetType.SERVER.value,
    SourceType.VPN.value: AssetType.NETWORK_DEVICE.value,
    SourceType.UNKNOWN.value: AssetType.UNKNOWN.value,
}


async def discover_source_ports_service(
    payload: SourceDiscoveryRequest,
) -> SourceDiscoveryResult:
    """يختبر كل منافذ العائلة بالتوازي ويعيد توصية واضحة."""
    async def probe(profile) -> SourcePortProbe:
        result = await _test_connectivity_impl(
            profile.collector_type,
            profile.protocol,
            payload.endpoint,
            profile.port,
            payload.timeout_sec,
        )
        if result.success and profile.protocol == SourceProtocol.UDP.value:
            status = "udp_sent"
        elif result.success:
            status = "open"
        else:
            status = (result.diagnostics.error_code if result.diagnostics else "unreachable") or "unreachable"
            status = status.lower()
        return SourcePortProbe(
            port=profile.port,
            protocol=profile.protocol,
            collector_type=profile.collector_type,
            service=profile.service,
            priority=profile.priority,
            success=result.success,
            status=status,
            latency_ms=result.latency_ms,
            error_code=result.diagnostics.error_code if result.diagnostics else None,
            error_message=result.diagnostics.error_message if result.diagnostics else None,
        )

    collector_profiles = profiles_for(payload.source_type)
    management_profiles = management_profiles_for(payload.source_type)
    ports, management_ports = await asyncio.gather(
        asyncio.gather(*(probe(profile) for profile in collector_profiles)),
        asyncio.gather(*(probe(profile) for profile in management_profiles)),
    )

    ordered = sorted(ports, key=lambda item: (not item.success, item.priority))
    ordered_management = sorted(
        management_ports, key=lambda item: (not item.success, item.priority)
    )
    # UDP لا يعطي تأكيداً حقيقياً؛ نفضّل TCP المفتوح، ثم أي نجاح، ثم الافتراضي.
    confirmed_tcp = next(
        (
            item
            for item in ordered
            if item.success and item.protocol != SourceProtocol.UDP.value
        ),
        None,
    )
    reachable = confirmed_tcp is not None or any(
        item.success for item in (*ordered, *ordered_management)
    )

    # A network device/firewall/VM appliance sends syslog to the platform; it
    # does not listen on 514/601 itself. If its management plane is reachable,
    # the correct result is "reachable — configure it to push", not "failed".
    push_families = {
        SourceType.NETWORK_DEVICE.value,
        SourceType.FIREWALL.value,
        SourceType.VPN.value,
        SourceType.DNS.value,
        SourceType.DHCP.value,
    }
    suggestion: str | None = None
    collection_method: str | None = None
    recommended = confirmed_tcp or next(
        (item for item in ordered if item.success), None
    )

    if confirmed_tcp is not None:
        collection_method = "collector_reachable"
    elif reachable and payload.source_type in push_families:
        default_push = recommended_profile(payload.source_type)
        recommended = SourcePortProbe(
            port=default_push.port,
            protocol=default_push.protocol,
            collector_type=default_push.collector_type,
            service=default_push.service,
            priority=default_push.priority,
            success=True,
            status="push_required",
            error_code=None,
            error_message=None,
        )
        collection_method = "syslog_push"
        syslog_ip = detect_local_ip(payload.endpoint) or "<platform-ip>"
        suggestion = (
            "الجهاز قابل للوصول على منفذ الإدارة، لكنه لا يستمع على منفذ السجل — "
            "لأنه هو مَن يرسل السجل، لا مستقبله. اضبط الجهاز ليرسل Syslog إلى "
            f"{syslog_ip}:514/UDP أو 601/TCP، ثم انتظر أول رسالة منه."
        )
    elif reachable:
        collection_method = "agent_install"
        suggestion = (
            "الجهاز قابل للوصول، لكن لا يستمع على منفذ جمع. ثبّت SIME Endpoint "
            "Agent عليه (Windows: Security/Firewall/DNS/DHCP/VPN، Linux: rsyslog/journald)."
        )
    else:
        suggestion = (
            "لا منفذ إدارة ولا منفذ جمع استجاب. تحقق من الجدار/التوجيه وأن عنوان "
            "endpoint صحيح، ثم أعد المحاولة."
        )

    return SourceDiscoveryResult(
        source_type=payload.source_type,
        endpoint=payload.endpoint,
        success=reachable,
        reachable=reachable,
        collection_method=collection_method,
        suggestion=suggestion,
        recommended_port=recommended.port if recommended else None,
        recommended_protocol=recommended.protocol if recommended else None,
        recommended_collector=recommended.collector_type if recommended else None,
        ports=ordered,
        management_ports=ordered_management,
        tested_at=now_utc(),
    )


async def quick_create_source(
    session: AsyncSession,
    *,
    principal: Principal,
    payload: QuickSourceCreate,
    context: RequestContext | None = None,
) -> LogSourceOut:
    """إنشاء مصدر من host/الجهاز فقط: الأصل والمنافذ تُشتق تلقائياً."""
    if payload.source_type not in {
        item.value for item in SourceType if item.value != SourceType.DATABASE.value
    }:
        raise ValidationFailedError("نوع المصدر غير مدعوم")
    endpoint = payload.endpoint.strip()
    asset_name = endpoint[:128]
    asset = (
        await session.execute(
            select(Asset).where(
                Asset.name == asset_name,
                Asset.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if asset is None:
        asset = await create_asset_service(
            session,
            AssetCreate(
                name=asset_name,
                display_name=payload.name or endpoint,
                fqdn=endpoint if "." in endpoint or ":" in endpoint else None,
                asset_type=_ASSET_TYPE_BY_SOURCE.get(payload.source_type, AssetType.UNKNOWN.value),
                criticality=3,
                environment=payload.environment,
                status="unknown",
                tags=payload.tags,
            ),
            principal,
        )
    profile = recommended_profile(payload.source_type)
    log_payload = LogSourceCreate(
        name=payload.name,
        asset_id=asset.id,
        source_type=payload.source_type,
        collector_type=profile.collector_type,
        protocol=profile.protocol,
        endpoint=endpoint,
        port=profile.port,
        environment=payload.environment,
        original_format="json",
        tags=payload.tags,
        notes=payload.notes,
    )
    return await create_log_source(
        session,
        principal=principal,
        payload=log_payload,
        context=context,
    )
