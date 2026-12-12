import pytest

from app.modules.assets.enrichment import (
    asset_candidates,
    asset_uuid_from_event,
    enrich_event_with_asset,
)
from app.modules.rules.engine import create_alert_from_event, is_unified_event


def test_candidates_use_reporting_hostname_and_ignore_source_ip() -> None:
    event = {
        "host": {"hostname": "SW-01"},
        "source": {"ip": "10.0.0.50"},
    }

    candidates = asset_candidates(event)

    assert candidates[0] == (0, "hostname", "sw-01")
    assert not any(kind == "ip" and value == "10.0.0.50" for _, kind, value in candidates)


def test_candidates_include_fqdn_and_agent_ip() -> None:
    event = {
        "host": {"hostname": "srv-db-01.corp.local"},
        "agent": {"name": "agent-014", "ip": "10.10.20.5"},
    }

    candidates = asset_candidates(event)

    assert (1, "fqdn", "srv-db-01.corp.local") in candidates
    assert (2, "ip", "10.10.20.5") in candidates


def test_enrichment_records_asset_identity_and_location() -> None:
    asset = type(
        "Asset",
        (),
        {
            "id": "01a1fa8b-b2f8-7163-8e93-4dfd1988739b",
            "name": "lan-router-201-1",
            "asset_type": "network_device",
            "criticality": 4,
            "environment": "production",
            "fqdn": "lan-router-201-1.corp.local",
            "site": "DC-1",
            "rack": "R12",
            "room": "Server Room A",
        },
    )()
    event: dict = {"event_id": "evt-1", "pipeline": {"stages": ["normalized"]}}

    enrich_event_with_asset(event, asset)  # type: ignore[arg-type]

    assert event["soc"]["asset_name"] == "lan-router-201-1"
    assert event["soc"]["asset_type"] == "network_device"
    assert event["soc"]["asset_location"] == {
        "site": "DC-1",
        "rack": "R12",
        "room": "Server Room A",
    }
    assert "enriched" in event["pipeline"]["stages"]
    assert "asset_lookup" in event["pipeline"]["enrichments"]


def test_asset_uuid_from_event_rejects_malformed_ids() -> None:
    assert asset_uuid_from_event({"soc": {"asset_id": "not-a-uuid"}}) is None
    assert asset_uuid_from_event({}) is None


def test_is_unified_event_requires_the_normalized_stage() -> None:
    unified = {
        "pipeline": {
            "normalization_ok": True,
            "validation_status": "valid",
            "stages": ["collected", "normalized", "validated"],
        }
    }
    raw = {
        "pipeline": {
            "normalization_ok": True,
            "validation_status": "valid",
            "stages": ["collected"],
        }
    }
    invalid = {
        "pipeline": {
            "normalization_ok": True,
            "validation_status": "invalid",
            "stages": ["normalized"],
        }
    }

    assert is_unified_event(unified) is True
    assert is_unified_event(raw) is False
    assert is_unified_event(invalid) is False


@pytest.mark.asyncio
async def test_initial_alert_is_not_created_for_a_non_unified_event() -> None:
    event = {
        "event_id": "evt-raw",
        "event": {"action": "firewall_deny", "severity": 7},
        "pipeline": {
            "normalization_ok": True,
            "validation_status": "valid",
            "stages": ["collected"],
        },
    }

    assert await create_alert_from_event(object(), event) is None  # type: ignore[arg-type]
