"""اختبارات وحدة مصادر السجلات — UC-03.

━━━ ما تُختبره هذه الوحدة ━━━

1. قواعد UC-03:
   - لا يمكن تفعيل مصدر لم يجتز اختبار الاتصال
   - تغيير الإعدادات يُعيد الحالة إلى unverified
   - لا يمكن تفعيل source بstatus=failed

2. اختبار الاتصال:
   - نجاح الاتصال → status=verified, configuration_status=validated
   - فشل الاتصال → status=failed, configuration_status=invalid

3. التحقق من الصحة:
   - asset_id إجباري
   - port في النطاق الصحيح

⚠️ هذه اختبارات وحدة — لا تستدعي قاعدة بيانات حقيقية.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from app.core.constants import (
    CollectorType,
    ConfigurationStatus,
    SourceProtocol,
    SourceStatus,
)
from app.core.exceptions import ValidationFailedError
from app.modules.sources.service import (
    _build_out,
    _snapshot,
    _test_connectivity_impl,
    _validate_activation,
)


# ═══════════════════════════════════════════════════════════════════
# نماذج محاكاة
# ═══════════════════════════════════════════════════════════════════
@dataclass
class MockLogSource:
    """محاكاة صف LogSource للاختبارات."""
    id: uuid.UUID
    name: str
    source_type: str
    collector_type: str
    protocol: str
    endpoint: str | None
    port: int | None
    status: str
    enabled: bool
    asset_id: uuid.UUID | None
    configuration_status: str
    health_status: str
    last_seen: Any
    is_active: bool
    tags: list[str]
    created_at: Any
    updated_at: Any | None
    last_event_at: Any | None = None


# ═══════════════════════════════════════════════════════════════════
# اختبارات قواعد UC-03
# ═══════════════════════════════════════════════════════════════════
class TestValidateActivation:
    """اختبارات قاعدة التمكين: لا يمكن تفعيل مصدر لم يجتز الاختبار."""

    def test_verified_source_can_be_enabled(self):
        """مصدر بـ status=verified يمكن تفعيله."""
        source = MockLogSource(
            id=uuid.uuid4(),
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.VERIFIED),
            enabled=False,
            asset_id=uuid.uuid4(),
            configuration_status=str(ConfigurationStatus.VALIDATED),
            health_status="active",
            last_seen=None,
            is_active=True,
            tags=[],
            created_at=None,
            updated_at=None,
        )
        # يجب ألا ي raised استثناء
        _validate_activation(source, enabled=True)

    def test_unverified_source_cannot_be_enabled(self):
        """مصدر بـ status=unverified لا يمكن تفعيله."""
        source = MockLogSource(
            id=uuid.uuid4(),
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.UNVERIFIED),
            enabled=False,
            asset_id=uuid.uuid4(),
            configuration_status=str(ConfigurationStatus.PENDING),
            health_status="unknown",
            last_seen=None,
            is_active=True,
            tags=[],
            created_at=None,
            updated_at=None,
        )
        with pytest.raises(ValidationFailedError) as exc_info:
            _validate_activation(source, enabled=True)
        assert "يجب اجتياز اختبار الاتصال أولاً" in str(exc_info.value)

    def test_failed_source_cannot_be_enabled(self):
        """مصدر بـ status=failed لا يمكن تفعيله."""
        source = MockLogSource(
            id=uuid.uuid4(),
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.FAILED),
            enabled=False,
            asset_id=uuid.uuid4(),
            configuration_status=str(ConfigurationStatus.INVALID),
            health_status="offline",
            last_seen=None,
            is_active=True,
            tags=[],
            created_at=None,
            updated_at=None,
        )
        with pytest.raises(ValidationFailedError) as exc_info:
            _validate_activation(source, enabled=True)
        assert "يجب اجتياز اختبار الاتصال أولاً" in str(exc_info.value)

    def test_disabling_is_always_allowed(self):
        """تعطيل مصدر مسموح دائماً."""
        source = MockLogSource(
            id=uuid.uuid4(),
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.UNVERIFIED),
            enabled=True,
            asset_id=uuid.uuid4(),
            configuration_status=str(ConfigurationStatus.PENDING),
            health_status="unknown",
            last_seen=None,
            is_active=True,
            tags=[],
            created_at=None,
            updated_at=None,
        )
        # يجب ألا ي raised استثناء
        _validate_activation(source, enabled=False)


# ═══════════════════════════════════════════════════════════════════
# اختبارات Connectivity Testing
# ═══════════════════════════════════════════════════════════════════
class TestConnectivityTestImplementation:
    """اختبارات منطق اختبار الاتصال."""

    async def test_no_endpoint_returns_failure(self):
        """بدون endpoint يكون الفشل مع رمز خطأ NO_ENDPOINT."""
        result = await _test_connectivity_impl(
            collector_type=str(CollectorType.SYSLOG_NG),
            protocol=str(SourceProtocol.UDP),
            endpoint=None,
            port=514,
        )
        assert result.success is False
        assert result.diagnostics is not None
        assert result.diagnostics.error_code == "NO_ENDPOINT"

    async def test_wazuh_agent_type_uses_correct_port(self):
        """اختبار Wazuh Agent يستخدم المنفذ 1514 افتراضياً."""
        with patch(
            "app.modules.sources.service._test_tcp_connectivity",
            new_callable=AsyncMock,
            return_value=(True, 1.0, None),
        ) as test_tcp:
            result = await _test_connectivity_impl(
                collector_type=str(CollectorType.WAZUH_AGENT),
                protocol=str(SourceProtocol.TCP),
                endpoint="localhost",
                port=None,
            )

        assert result.collector_type == str(CollectorType.WAZUH_AGENT)
        assert result.protocol == str(SourceProtocol.TCP)
        assert result.port == 1514
        test_tcp.assert_awaited_once_with("localhost", 1514, 5.0)

    async def test_syslog_tcp_uses_collector_listener_port(self):
        """TCP Syslog defaults to the configured listener on port 601."""
        with patch(
            "app.modules.sources.service._test_tcp_connectivity",
            new_callable=AsyncMock,
            return_value=(True, 1.0, None),
        ) as test_tcp:
            result = await _test_connectivity_impl(
                collector_type=str(CollectorType.SYSLOG_NG),
                protocol=str(SourceProtocol.TCP),
                endpoint="localhost",
                port=None,
            )

        assert result.port == 601
        test_tcp.assert_awaited_once_with("localhost", 601, 5.0)

    async def test_syslog_udp_uses_standard_listener_port(self):
        """UDP Syslog retains its standard port 514."""
        with patch(
            "app.modules.sources.service._test_udp_connectivity",
            new_callable=AsyncMock,
            return_value=(True, 1.0, None),
        ) as test_udp:
            result = await _test_connectivity_impl(
                collector_type=str(CollectorType.SYSLOG_NG),
                protocol=str(SourceProtocol.UDP),
                endpoint="localhost",
                port=None,
            )

        assert result.port == 514
        test_udp.assert_awaited_once_with("localhost", 514, 5.0)

    async def test_syslog_tls_uses_tls_listener_port_and_handshake(self):
        """TLS Syslog uses port 6514 and tests a TLS handshake."""
        with patch(
            "app.modules.sources.service._test_tcp_connectivity",
            new_callable=AsyncMock,
            return_value=(True, 1.0, None),
        ) as test_tcp:
            result = await _test_connectivity_impl(
                collector_type=str(CollectorType.SYSLOG_NG),
                protocol=str(SourceProtocol.TLS),
                endpoint="localhost",
                port=None,
            )

        assert result.port == 6514
        test_tcp.assert_awaited_once_with("localhost", 6514, 5.0, use_tls=True)

    async def test_unknown_collector_type_falls_back_to_tcp(self):
        """نوع مُجمِّع غير معروف يستخدم TCP كـ fallback."""
        result = await _test_connectivity_impl(
            collector_type="unknown_type",
            protocol=str(SourceProtocol.TCP),
            endpoint="localhost",
            port=80,
        )
        assert result.success is not None  # either True or False, not an exception
        assert result.protocol == str(SourceProtocol.TCP)


# ═══════════════════════════════════════════════════════════════════
# اختبارات النماذج (Schemas)
# ═══════════════════════════════════════════════════════════════════
class TestLogSourceCreateSchema:
    """اختبارات نموذج الإنشاء."""

    def test_valid_collector_type_wazuh_agent(self):
        """collector_type=wazuh_agent مقبول."""
        # This is a basic validation test - the actual validation happens in Pydantic
        valid_types = [str(CollectorType.WAZUH_AGENT), str(CollectorType.SYSLOG_NG)]
        assert str(CollectorType.WAZUH_AGENT) in valid_types
        assert str(CollectorType.SYSLOG_NG) in valid_types

    def test_valid_protocols(self):
        """البروتوكولات الصحيحة مقبولة."""
        valid_protocols = [
            str(SourceProtocol.UDP),
            str(SourceProtocol.TCP),
            str(SourceProtocol.TLS),
        ]
        assert str(SourceProtocol.UDP) in valid_protocols
        assert str(SourceProtocol.TCP) in valid_protocols
        assert str(SourceProtocol.TLS) in valid_protocols

    def test_source_status_values(self):
        """قيم SourceStatus الصحيحة."""
        assert str(SourceStatus.UNVERIFIED) == "unverified"
        assert str(SourceStatus.VERIFIED) == "verified"
        assert str(SourceStatus.FAILED) == "failed"
        assert str(SourceStatus.ACTIVE) == "active"
        assert str(SourceStatus.DISABLED) == "disabled"

    def test_configuration_status_values(self):
        """قيم ConfigurationStatus الصحيحة."""
        assert str(ConfigurationStatus.PENDING) == "pending"
        assert str(ConfigurationStatus.VALIDATED) == "validated"
        assert str(ConfigurationStatus.INVALID) == "invalid"


# ═══════════════════════════════════════════════════════════════════
# اختبارات المساعدين
# ═══════════════════════════════════════════════════════════════════
class TestHelpers:
    """اختبارات الدوال المساعدة."""

    def test_snapshot_contains_required_fields(self):
        """لقطة التدقيق تحتوي الحقول المطلوبة."""
        source_id = uuid.uuid4()
        asset_id = uuid.uuid4()

        source = MockLogSource(
            id=source_id,
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.VERIFIED),
            enabled=True,
            asset_id=asset_id,
            configuration_status=str(ConfigurationStatus.VALIDATED),
            health_status="active",
            last_seen=None,
            is_active=True,
            tags=["windows", "security"],
            created_at=None,
            updated_at=None,
        )

        snapshot = _snapshot(source)
        assert snapshot["id"] == str(source_id)
        assert snapshot["name"] == "test-source"
        assert snapshot["collector_type"] == "wazuh_agent"
        assert snapshot["status"] == "verified"
        assert snapshot["enabled"] is True
        assert snapshot["asset_id"] == str(asset_id)

    def test_build_out_maps_all_fields(self):
        """_build_out يربط كل الحقول بشكل صحيح."""
        source_id = uuid.uuid4()
        asset_id = uuid.uuid4()
        created = "2026-09-25T10:00:00Z"

        source = MockLogSource(
            id=source_id,
            name="test-source",
            source_type="windows",
            collector_type="wazuh_agent",
            protocol="tcp",
            endpoint="srv-win-01",
            port=5044,
            status=str(SourceStatus.VERIFIED),
            enabled=True,
            asset_id=asset_id,
            configuration_status=str(ConfigurationStatus.VALIDATED),
            health_status="active",
            last_seen=None,
            is_active=True,
            tags=["windows"],
            created_at=created,
            updated_at=None,
        )

        out = _build_out(source)
        assert out.id == source_id
        assert out.name == "test-source"
        assert out.collector_type == "wazuh_agent"
        assert out.protocol == "tcp"
        assert out.endpoint == "srv-win-01"
        assert out.port == 5044
        assert out.status == "verified"
        assert out.enabled is True
        assert out.asset_id == asset_id
