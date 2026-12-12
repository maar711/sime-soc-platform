"""اختبارات الإغلاق: أصول، FP، وسلامة السجل الخام — عبر API حقيقي."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.db.models import AlertState, FpFeedback, RawEvent


def _alert(alert_id: str, asset_id=None, rule_id: str = "100070") -> AlertState:
    now = datetime.now(UTC)
    return AlertState(
        alert_id=alert_id,
        rule_id=rule_id,
        rule_level=12,
        title="محاولات دخول فاشلة متكررة",
        description="اختبار إغلاق الثغرات",
        severity="critical",
        severity_score=12,
        risk_score=85,
        confidence="high",
        status="new",
        dedup_key=f"{rule_id}|10.0.0.5|test|3600",
        occurrence_count=5,
        first_seen=now - timedelta(minutes=5),
        last_seen=now,
        asset_id=asset_id,
        tags=["brute_force"],
    )


async def test_false_positive_creates_feedback(
    client,
    db_session,
    admin_auth,
) -> None:
    alert = _alert("alt-fp-test-001")
    db_session.add(alert)
    await db_session.flush()

    response = await client.post(
        f"/api/v1/alerts/{alert.alert_id}/false-positive",
        headers=admin_auth,
        json={"reason": "نشاط إداري معروف", "confidence": "high", "comment": "تحقق المحلل"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "closed"
    assert body["fp_label"] == "false_positive"

    feedback = (
        await db_session.execute(
            select(FpFeedback).where(FpFeedback.alert_id == alert.alert_id)
        )
    ).scalar_one()
    assert feedback.label == "false_positive"
    assert feedback.confidence == "high"
    assert feedback.features["rule_id"] == "100070"

    rate = await client.get(
        "/api/v1/alerts/rules/100070/fp-rate?days=30",
        headers=admin_auth,
    )
    assert rate.status_code == 200
    assert rate.json()["false_positives"] >= 1


async def test_asset_timeline_and_risk(
    client,
    db_session,
    admin_auth,
    asset,
) -> None:
    alert = _alert("alt-asset-test-001", asset_id=asset.id)
    db_session.add(alert)
    await db_session.flush()

    risk = await client.get(f"/api/v1/assets/{asset.id}/risk", headers=admin_auth)
    assert risk.status_code == 200, risk.text
    payload = risk.json()
    assert payload["open_alerts"] == 1
    assert payload["risk_score"] == 85
    assert payload["level"] == "critical"

    timeline = await client.get(
        f"/api/v1/assets/{asset.id}/timeline?limit=20",
        headers=admin_auth,
    )
    assert timeline.status_code == 200, timeline.text
    kinds = {item["kind"] for item in timeline.json()["items"]}
    assert "alert" in kinds


async def test_asset_import_dry_run_and_commit(
    client,
    admin_auth,
) -> None:
    dry = await client.post(
        "/api/v1/assets/import",
        headers=admin_auth,
        json={
            "dry_run": True,
            "items": [
                {"name": "srv-import-dry", "asset_type": "server", "criticality": 3},
                {"name": "srv-import-dry-2", "asset_type": "server", "criticality": 4},
            ],
        },
    )
    assert dry.status_code == 200, dry.text
    assert dry.json()["created"] == 2
    assert dry.json()["dry_run"] is True

    commit = await client.post(
        "/api/v1/assets/import",
        headers=admin_auth,
        json={
            "dry_run": False,
            "items": [{"name": "srv-import-commit", "asset_type": "server", "criticality": 3}],
        },
    )
    assert commit.status_code == 200, commit.text
    assert commit.json()["created"] == 1


async def test_raw_integrity_verifies_sha256(
    client,
    db_session,
    admin_auth,
) -> None:
    payload = '{"message":"integrity probe"}'
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    raw = RawEvent(
        raw_id="raw-integrity-test-001",
        source_type="windows",
        raw_payload=payload,
        payload_format="json",
        payload_hash=digest,
        processing_status="normalized",
        received_at=datetime.now(UTC),
    )
    db_session.add(raw)
    await db_session.flush()

    response = await client.get(
        "/api/v1/quality/integrity/windows?limit=100",
        headers=admin_auth,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["checked"] >= 1
    assert body["valid"] >= 1
    assert body["invalid"] == 0
