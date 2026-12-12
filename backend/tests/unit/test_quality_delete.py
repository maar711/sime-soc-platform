from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.modules.quality.service import delete_dlq_record_service


class _FakeResult:
    def __init__(self, value):
        self._value = value

    def scalars(self):
        return self

    def first(self):
        return self._value


@pytest.mark.asyncio
async def test_delete_dlq_record_removes_row() -> None:
    record = MagicMock()
    record.id = uuid.uuid4()
    record.event_id = "evt-rejected"
    record.source_type = "linux"
    record.reason = "schema_invalid"
    record.resolved = False

    session = MagicMock()
    session.execute = AsyncMock(return_value=_FakeResult(record))
    session.delete = AsyncMock()
    session.commit = AsyncMock()

    result = await delete_dlq_record_service(session, record.id)

    assert result is not None
    assert result["deleted"] is True
    assert result["event_id"] == "evt-rejected"
    session.delete.assert_awaited_once_with(record)
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_delete_dlq_record_missing_returns_none() -> None:
    session = MagicMock()
    session.execute = AsyncMock(return_value=_FakeResult(None))
    session.delete = AsyncMock()
    session.commit = AsyncMock()

    result = await delete_dlq_record_service(session, uuid.uuid4())

    assert result is None
    session.delete.assert_not_called()
    session.commit.assert_not_called()
