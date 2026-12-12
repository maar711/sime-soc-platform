import json
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from app.modules.ingestion.service import build_raw_envelope, process_raw_document


class TestIngestionPipelinePersistence(IsolatedAsyncioTestCase):
    async def test_persists_raw_and_normalized_event_with_completed_stages(self) -> None:
        raw = build_raw_envelope(
            json.dumps(
                {
                    "timestamp": "2026-11-13T18:45:00Z",
                    "level": "INFO",
                    "logger": "soc.pipeline",
                    "message": "pipeline persistence test",
                    "status": "success",
                }
            ),
            source_type="application",
            original_format="json",
        )
        persist_raw = AsyncMock()
        persist_event = AsyncMock(return_value=(f"evt-{raw['raw_id']}", True))
        mark_raw_pg = AsyncMock(return_value=True)
        alert = AsyncMock(return_value=None)

        with (
            patch(
                "app.modules.ingestion.service.persist_raw_event_to_db",
                persist_raw,
            ),
            patch(
                "app.modules.events.pg_repository.persist_event_to_db",
                persist_event,
            ),
            patch(
                "app.modules.ingestion.service.asyncio_optional_index",
                AsyncMock(return_value=False),
            ),
            patch(
                "app.modules.ingestion.service.mark_raw_processed_in_db",
                mark_raw_pg,
            ),
            patch(
                "app.modules.ingestion.service.mark_raw_processed",
                AsyncMock(return_value=False),
            ),
            patch(
                "app.modules.rules.engine.create_alert_from_event",
                alert,
            ),
        ):
            result = await process_raw_document(raw, session=object())

        persist_raw.assert_awaited_once()
        persist_event.assert_awaited_once()
        persisted_event = persist_event.await_args.kwargs["event"]
        self.assertIn("normalized", persisted_event["pipeline"]["stages"])
        self.assertIn("validated", persisted_event["pipeline"]["stages"])
        self.assertIn("pg_persisted", persisted_event["pipeline"]["stages"])
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["event_indexed_pg"])
        mark_raw_pg.assert_awaited_once()
        alert.assert_awaited_once()

    async def test_does_not_generate_alert_when_central_persistence_fails(self) -> None:
        raw = build_raw_envelope(
            '{"timestamp":"2026-11-13T18:45:00Z","level":"INFO","message":"no alert","status":"success"}',
            source_type="application",
            original_format="json",
        )
        alert = AsyncMock(return_value=None)
        mark_raw_pg = AsyncMock()

        with (
            patch(
                "app.modules.ingestion.service.persist_raw_event_to_db",
                AsyncMock(),
            ),
            patch(
                "app.modules.events.pg_repository.persist_event_to_db",
                AsyncMock(side_effect=RuntimeError("database unavailable")),
            ),
            patch(
                "app.modules.ingestion.service.asyncio_optional_index",
                AsyncMock(return_value=True),
            ),
            patch(
                "app.modules.ingestion.service.mark_raw_processed_in_db",
                mark_raw_pg,
            ),
            patch(
                "app.modules.ingestion.service.mark_raw_processed",
                AsyncMock(),
            ),
            patch(
                "app.modules.rules.engine.create_alert_from_event",
                alert,
            ),
        ):
            result = await process_raw_document(raw, session=object())

        self.assertEqual(result["status"], "storage_failed")
        self.assertFalse(result["event_indexed_pg"])
        self.assertEqual(result["reason"], "pg_persist_failed")
        alert.assert_not_awaited()
        mark_raw_pg.assert_not_awaited()
