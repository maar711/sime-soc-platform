from datetime import UTC, datetime
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from app.modules.ingestion import repository


class TestMarkRawProcessed(IsolatedAsyncioTestCase):
    async def test_updates_hit_when_raw_id_is_not_document_id(self) -> None:
        es = SimpleNamespace(
            search=AsyncMock(
                return_value={
                    "hits": {
                        "hits": [
                            {"_id": "elasticsearch-generated-id"},
                        ]
                    }
                }
            ),
            update=AsyncMock(),
        )
        raw = {
            "raw_id": "stable-raw-id",
            "received_at": datetime(2026, 11, 13, tzinfo=UTC).isoformat(),
        }

        with (
            patch.object(repository, "get_elasticsearch", return_value=es),
            patch.object(repository, "get_raw_index", return_value="soc-raw-test"),
        ):
            self.assertTrue(
                await repository.mark_raw_processed(
                    raw,
                    status="processed",
                    event_id="event-1",
                )
            )

        es.search.assert_awaited_once()
        es.update.assert_awaited_once()
        self.assertEqual(es.update.await_args.kwargs["id"], "elasticsearch-generated-id")
        self.assertEqual(es.update.await_args.kwargs["doc"]["processing"]["event_id"], "event-1")
