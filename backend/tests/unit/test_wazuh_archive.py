from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest

from app.core.constants import CollectorType, SourceType
from app.modules.ingestion import wazuh_archive


@pytest.mark.asyncio
async def test_archive_ingestion_preserves_records_and_checkpoints(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    record = {
        "timestamp": "2026-04-04T10:12:13.000Z",
        "agent": {"id": "001", "name": "windows-lab", "ip": "192.168.200.94"},
        "location": "EventChannel",
        "data": {"win": {"system": {"eventID": "4625"}}},
    }
    line = json.dumps(record)
    archive_path = tmp_path / "archives.json"
    archive_path.write_text(line + "\n", encoding="utf-8")
    cursor_path = tmp_path / "state" / "archives.cursor"
    ingest = AsyncMock(
        return_value={"accepted": 1, "quarantined": 0, "failed": 0},
    )
    monkeypatch.setattr(wazuh_archive, "ingest_raw_lines", ingest)

    first = await wazuh_archive.ingest_wazuh_archive_once(
        archive_path=archive_path,
        cursor_path=cursor_path,
        session=object(),
    )
    second = await wazuh_archive.ingest_wazuh_archive_once(
        archive_path=archive_path,
        cursor_path=cursor_path,
        session=object(),
    )

    assert first == {
        "scanned": 1,
        "accepted": 1,
        "quarantined": 0,
        "failed": 0,
        "skipped": 0,
    }
    assert second == {
        "scanned": 0,
        "accepted": 0,
        "quarantined": 0,
        "failed": 0,
        "skipped": 0,
    }
    ingest.assert_awaited_once()
    assert ingest.await_args is not None
    assert ingest.await_args.args == ([line],)
    assert ingest.await_args.kwargs["source_type"] == SourceType.WINDOWS
    assert ingest.await_args.kwargs["collector_type"] == CollectorType.WAZUH_AGENT
    assert ingest.await_args.kwargs["source_name"] == "windows-lab"
    assert ingest.await_args.kwargs["source_ip"] == "192.168.200.94"
    assert ingest.await_args.kwargs["original_format"] == "json"


@pytest.mark.asyncio
async def test_archive_ingestion_retries_record_when_storage_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    line = json.dumps(
        {"location": "EventChannel", "agent": {"id": "001", "name": "windows-lab"}}
    )
    archive_path = tmp_path / "archives.json"
    archive_path.write_text(line + "\n", encoding="utf-8")
    cursor_path = tmp_path / "state" / "archives.cursor"
    ingest = AsyncMock(
        side_effect=[
            {"accepted": 0, "quarantined": 0, "failed": 1},
            {"accepted": 1, "quarantined": 0, "failed": 0},
        ],
    )
    monkeypatch.setattr(wazuh_archive, "ingest_raw_lines", ingest)

    failed = await wazuh_archive.ingest_wazuh_archive_once(
        archive_path=archive_path,
        cursor_path=cursor_path,
        session=object(),
    )
    retried = await wazuh_archive.ingest_wazuh_archive_once(
        archive_path=archive_path,
        cursor_path=cursor_path,
        session=object(),
    )

    assert failed["failed"] == 1
    assert failed["scanned"] == 0
    assert retried["accepted"] == 1
    assert retried["scanned"] == 1
    assert ingest.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "agent",
    [None, {"id": "000", "name": "wazuh-manager"}],
)
async def test_archive_ingestion_skips_manager_local_events(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    agent: dict[str, str] | None,
) -> None:
    record: dict[str, object] = {"location": "manager"}
    if agent is not None:
        record["agent"] = agent
    archive_path = tmp_path / "archives.json"
    archive_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    ingest = AsyncMock()
    monkeypatch.setattr(wazuh_archive, "ingest_raw_lines", ingest)

    stats = await wazuh_archive.ingest_wazuh_archive_once(
        archive_path=archive_path,
        cursor_path=tmp_path / "state" / "archives.cursor",
        session=object(),
    )

    assert stats["scanned"] == 1
    assert stats["skipped"] == 1
    ingest.assert_not_awaited()
