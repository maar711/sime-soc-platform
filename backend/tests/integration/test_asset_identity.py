from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete

from app.core.constants import AssetIdentifierType
from app.db.models import Asset, AssetIdentifier, HandoffSubscription, NormalizedEvent
from app.modules.assets.enrichment import enrich_event_with_asset, resolve_asset_for_event
from app.modules.dashboard.service import get_topology_service


async def test_asset_api_registers_ips_hostnames_and_physical_location(
    client,
    admin_auth,
) -> None:
    name = f"rtr-{uuid.uuid4().hex[:10]}"
    created = await client.post(
        "/api/v1/assets",
        headers=admin_auth,
        json={
            "name": name,
            "asset_type": "network_device",
            "subtype": "router",
            "criticality": 4,
            "environment": "production",
            "status": "active",
            "ip_addresses": ["192.168.20.1"],
            "hostnames": ["lan-router-201-1"],
            "site": "DC-1",
            "room": "Server Room A",
            "rack": "R12",
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["ip_addresses"] == ["192.168.20.1"]
    assert body["hostnames"] == ["lan-router-201-1"]
    assert body["subtype"] == "router"
    assert body["site"] == "DC-1"
    assert body["room"] == "Server Room A"
    assert body["rack"] == "R12"

    listed = await client.get(
        f"/api/v1/assets?search={name}",
        headers=admin_auth,
    )
    assert listed.status_code == 200, listed.text
    item = next(row for row in listed.json()["items"] if row["name"] == name)
    assert item["ip_addresses"] == ["192.168.20.1"]
    assert item["site"] == "DC-1"

    updated = await client.patch(
        f"/api/v1/assets/{body['id']}",
        headers=admin_auth,
        json={"ip_addresses": ["192.168.20.2"], "room": "Server Room B"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["ip_addresses"] == ["192.168.20.2"]
    assert updated.json()["site"] == "DC-1"
    assert updated.json()["room"] == "Server Room B"


async def test_asset_api_rejects_an_ip_registered_to_another_asset(
    client,
    admin_auth,
) -> None:
    first = await client.post(
        "/api/v1/assets",
        headers=admin_auth,
        json={
            "name": f"fw-{uuid.uuid4().hex[:10]}",
            "asset_type": "firewall",
            "status": "active",
            "ip_addresses": ["192.168.200.50"],
        },
    )
    assert first.status_code == 201, first.text

    second = await client.post(
        "/api/v1/assets",
        headers=admin_auth,
        json={
            "name": f"fw-{uuid.uuid4().hex[:10]}",
            "asset_type": "firewall",
            "status": "active",
            "ip_addresses": ["192.168.200.50"],
        },
    )
    assert second.status_code == 409, second.text


async def test_event_resolves_to_the_registered_asset_by_hostname_or_ip(
    db_session,
) -> None:
    asset = Asset(
        name=f"switch-{uuid.uuid4().hex[:10]}",
        asset_type="network_device",
        subtype="switch",
        criticality=4,
        environment="production",
        status="active",
        site="DC-1",
        room="Server Room A",
        rack="R12",
    )
    db_session.add(asset)
    await db_session.flush()
    db_session.add_all(
        [
            AssetIdentifier(
                asset_id=asset.id,
                identifier_type=AssetIdentifierType.HOSTNAME.value,
                value="sw-01",
                is_primary=True,
                source="manual",
            ),
            AssetIdentifier(
                asset_id=asset.id,
                identifier_type=AssetIdentifierType.IP.value,
                value="10.10.20.1",
                is_primary=True,
                source="manual",
            ),
        ]
    )
    await db_session.flush()

    by_hostname = await resolve_asset_for_event(
        db_session,
        {"host": {"hostname": "SW-01"}, "source": {"ip": "203.0.113.9"}},
    )
    assert by_hostname is not None
    assert by_hostname.id == asset.id

    by_ip = await resolve_asset_for_event(
        db_session,
        {"source": {"ip": "10.10.20.1"}},
    )
    assert by_ip is not None
    assert by_ip.id == asset.id

    event: dict = {"event_id": "evt-switch-1", "pipeline": {"stages": ["normalized"]}}
    enrich_event_with_asset(event, by_hostname)
    assert event["soc"]["asset_id"] == str(asset.id)
    assert event["soc"]["asset_location"] == {
        "site": "DC-1",
        "rack": "R12",
        "room": "Server Room A",
    }


async def test_event_resolves_by_asset_fqdn_without_an_identifier_row(
    db_session,
) -> None:
    fqdn = f"fw-{uuid.uuid4().hex[:8]}.corp.local"
    asset = Asset(
        name=f"legacy-fw-{uuid.uuid4().hex[:8]}",
        fqdn=fqdn,
        asset_type="firewall",
        criticality=5,
        environment="production",
        status="active",
    )
    db_session.add(asset)
    await db_session.flush()

    resolved = await resolve_asset_for_event(
        db_session,
        {"host": {"hostname": fqdn.upper()}},
    )

    assert resolved is not None
    assert resolved.id == asset.id


async def test_topology_shows_registered_assets_with_their_location(db_session) -> None:
    asset = Asset(
        name=f"core-router-{uuid.uuid4().hex[:10]}",
        asset_type="network_device",
        subtype="router",
        criticality=5,
        environment="production",
        status="active",
        site="DC-1",
        room="Server Room A",
        rack="R12",
    )
    db_session.add(asset)
    await db_session.flush()
    db_session.add(
        AssetIdentifier(
            asset_id=asset.id,
            identifier_type=AssetIdentifierType.IP.value,
            value="10.10.20.254",
            is_primary=True,
            source="manual",
        )
    )
    now = datetime.now(UTC)
    db_session.add(
        NormalizedEvent(
            event_id=f"evt-{uuid.uuid4().hex}",
            event_timestamp=now,
            source_type="network_device",
            source_ip="10.10.20.254",
            hostname="core-router",
            asset_id=str(asset.id),
            severity=7,
            quality_status="complete",
            payload={"event_id": "evt-topology", "soc": {"asset_id": str(asset.id)}},
        )
    )
    await db_session.flush()

    topology = await get_topology_service(
        db_session,
        time_from=now - timedelta(hours=1),
        time_to=now + timedelta(hours=1),
    )

    device = next(node for node in topology["nodes"] if node["id"] == f"asset-{asset.id}")
    assert device["label"] == asset.name
    assert device["events"] == 1
    assert device["meta"]["subtype"] == "router"
    assert device["meta"]["ip_addresses"] == ["10.10.20.254"]
    assert device["meta"]["location"] == {
        "site": "DC-1",
        "rack": "R12",
        "room": "Server Room A",
    }
    assert not any(node["id"].startswith("host-") for node in topology["nodes"])


async def test_topology_does_not_claim_handoff_before_confirmed_delivery(
    db_session,
) -> None:
    now = datetime.now(UTC)
    await db_session.execute(delete(HandoffSubscription))
    db_session.add(
        HandoffSubscription(
            name=f"project_2-events-{uuid.uuid4().hex[:8]}",
            consumer="project_2",
            resource="events",
            channel="pull_ndjson",
            filters={},
            format="p2",
            secret_hash=uuid.uuid4().hex,
            is_active=True,
        )
    )
    await db_session.flush()

    topology = await get_topology_service(
        db_session,
        time_from=now - timedelta(hours=1),
        time_to=now + timedelta(hours=1),
    )

    project = next(node for node in topology["nodes"] if node["id"] == "project_2")
    assert project["events"] == 0
    assert project["status"] == "silent"
    assert project["meta"]["delivery_confirmed"] is False
