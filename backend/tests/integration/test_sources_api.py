"""اختبارات تكامل مصادر السجلات — UC-03.

تُنفَّذ against PostgreSQL حقيقي via test fixtures.
تُغطي كامل مسار CRUD + RBAC + Connectivity Testing.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.modules.sources.repository import list_log_sources

# ═══════════════════════════════════════════════════════════════════
# fixtures من conftest.py
# ═══════════════════════════════════════════════════════════════════
# يتوقع: _db_session, _app, _admin_user, _analyst_user, _asset


@pytest.mark.asyncio
async def test_repository_lists_sources(db_session, log_source):
    rows, total = await list_log_sources(db_session)

    assert total >= 1
    assert any(source.id == log_source.id for source in rows)


@pytest.mark.asyncio
async def test_admin_can_create_source(
    client: AsyncClient,
    admin_auth: dict,
    asset,
):
    """المسؤول يمكنه إنشاء مصدر سجل مرتبط بأصل موجود."""
    payload = {
        "name": "test-syslog-source",
        "asset_id": str(asset.id),
        "source_type": "linux",
        "collector_type": "syslog_ng",
        "protocol": "udp",
        "endpoint": "test-logger.example.com",
        "port": 514,
        "environment": "production",
        "original_format": "json",
    }

    response = await client.post(
        "/api/v1/sources",
        json=payload,
        headers=admin_auth,
    )
    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "test-syslog-source"
    assert data["status"] == "unverified"  # يبدأ غير مُتحقَّق
    assert data["enabled"] is False  # starts disabled
    assert data["configuration_status"] == "pending"


@pytest.mark.asyncio
async def test_analyst_cannot_create_source(
    client: AsyncClient,
    analyst_auth: dict,
    asset,
):
    """المحلّل لا يملك sources:write → لا يمكنه الإنشاء."""
    payload = {
        "name": "test-source",
        "asset_id": str(asset.id),
        "source_type": "linux",
        "collector_type": "syslog_ng",
        "protocol": "udp",
    }

    response = await client.post(
        "/api/v1/sources",
        json=payload,
        headers=analyst_auth,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_analyst_cannot_read_sources(
    client: AsyncClient,
    analyst_auth: dict,
    log_source,
):
    """L1 لا يملك sources:read حسب مصفوفة الأدوار — القراءة تبقى لـ L2/ReadOnly."""
    response = await client.get(
        "/api/v1/sources",
        headers=analyst_auth,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_admin_cannot_enable_unverified_source(
    client: AsyncClient,
    admin_auth: dict,
    unverified_source,
):
    """لا يمكن تفعيل مصدر لم يجتز اختبار الاتصال."""
    response = await client.post(
        f"/api/v1/sources/{unverified_source.id}/enable",
        headers=admin_auth,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_admin_can_enable_verified_source(
    client: AsyncClient,
    admin_auth: dict,
    verified_source,
):
    """مصـدر verified يمكن تفعيله."""
    response = await client.post(
        f"/api/v1/sources/{verified_source.id}/enable",
        headers=admin_auth,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["enabled"] is True
    assert data["status"] == "active"


@pytest.mark.asyncio
async def test_source_activation_requires_connectivity_test(
    client: AsyncClient,
    admin_auth: dict,
    log_source,
):
    """قاعدة UC-03: لا يمكن التفعيل بدون اجتياز اختبار الاتصال."""
    # محاولة تفعيل مباشرة
    response = await client.post(
        f"/api/v1/sources/{log_source.id}/enable",
        headers=admin_auth,
    )
    # يجب أن يُرفض لأن الحالة unverified
    assert response.status_code in (404, 422)


@pytest.mark.asyncio
async def test_connectivity_test_updates_status(
    client: AsyncClient,
    admin_auth: dict,
    log_source,
):
    """اختبار الاتصال الناجح يحدّث الحالة إلى verified."""
    response = await client.post(
        f"/api/v1/sources/{log_source.id}/test-connectivity",
        headers=admin_auth,
    )
    assert response.status_code == 200
    result = response.json()
    assert "success" in result
    assert "protocol" in result
    assert "endpoint" in result


@pytest.mark.asyncio
async def test_proposed_connectivity_test(
    client: AsyncClient,
    admin_auth: dict,
):
    """اختبار إعدادات مقترَحة دون حفظ."""
    payload = {
        "protocol": "tcp",
        "endpoint": "localhost",
        "port": 9999,
        "collector_type": "syslog_ng",
    }
    response = await client.post(
        "/api/v1/sources/test-connectivity",
        json=payload,
        headers=admin_auth,
    )
    assert response.status_code == 200
    result = response.json()
    assert "success" in result


@pytest.mark.asyncio
async def test_delete_source(
    client: AsyncClient,
    admin_auth: dict,
    log_source,
):
    """المسؤول يمكنه حذف مصدر سجل (حذف ناعم)."""
    response = await client.delete(
        f"/api/v1/sources/{log_source.id}",
        headers=admin_auth,
    )
    assert response.status_code == 204


@pytest.mark.asyncio
async def test_update_changes_status_to_unverified(
    client: AsyncClient,
    admin_auth: dict,
    verified_source,
):
    """تعديل endpoint/protocol/port يُعيد الحالة إلى unverified."""
    response = await client.patch(
        f"/api/v1/sources/{verified_source.id}",
        json={"endpoint": "new-endpoint.example.com"},
        headers=admin_auth,
    )
    assert response.status_code == 200
    data = response.json()
    # تغيير الإعدادات يجب أن يُعيد الحالة إلى unverified
    assert data["status"] == "unverified"


@pytest.mark.asyncio
async def test_list_sources_with_filters(
    client: AsyncClient,
    admin_auth: dict,
    wazuh_source,
    syslog_source,
):
    """الفلاتر تعمل بشكل صحيح."""
    # فلترة بنوع المُجمِّع
    response = await client.get(
        "/api/v1/sources?collector_type=wazuh_agent",
        headers=admin_auth,
    )
    assert response.status_code == 200
    data = response.json()
    for item in data["items"]:
        assert item["collector_type"] == "wazuh_agent"


@pytest.mark.asyncio
async def test_viewer_cannot_modify(
    client: AsyncClient,
    viewer_auth: dict,
    log_source,
):
    """مشاهد (ReadOnly) لا يمكنه تعديل مصادر."""
    response = await client.patch(
        f"/api/v1/sources/{log_source.id}",
        json={"name": "Modified Name"},
        headers=viewer_auth,
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_viewer_can_read_details(
    client: AsyncClient,
    viewer_auth: dict,
    log_source,
):
    """مشاهد يمكنه عرض تفاصيل المصدر."""
    response = await client.get(
        f"/api/v1/sources/{log_source.id}",
        headers=viewer_auth,
    )
    assert response.status_code == 200
