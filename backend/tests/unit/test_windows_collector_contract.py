import json
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from app.core.constants import CollectorType, OriginalFormat
from app.modules.ingestion.router import BatchIngestPayload, ingest_batch
from app.modules.ingestion.service import build_raw_envelope
from app.modules.normalization.service import normalize_raw_to_event


class TestWindowsCollectorContract(IsolatedAsyncioTestCase):
    def test_event_log_json_shape_normalizes_as_a_windows_security_event(self) -> None:
        line = json.dumps(
            {
                "Timestamp": "2026-11-20T17:00:00Z",
                "EventID": "4624",
                "Channel": "Security",
                "Computer": "host01",
                "Data": {"TargetUserName": "analyst"},
            }
        )
        raw = build_raw_envelope(
            line,
            source_type="windows",
            collector_type="api_push",
            original_format="json",
        )

        event, _ = normalize_raw_to_event(raw, "evt-windows-test")

        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["event"]["outcome"], "success")
        self.assertEqual(event["labels"]["windows_event_id"], "4624")
        self.assertEqual(event["host"]["hostname"], "host01")
        self.assertEqual(event["user"]["name"], "analyst")

    async def test_windows_batch_preserves_collector_metadata_and_reports_outcome(self) -> None:
        event_line = json.dumps(
            {
                "Timestamp": "2026-11-20T17:00:00Z",
                "EventID": "4624",
                "Channel": "Security",
                "Computer": "host01",
                "Data": {"TargetUserName": "analyst"},
            }
        )
        payload = BatchIngestPayload(
            source_type="windows",
            lines=[event_line],
            collector_id="windows-eventlog:host01",
            collector_type=CollectorType.API_PUSH,
            source_hostname="host01",
            original_format=OriginalFormat.JSON,
        )
        session = object()
        ingest_result = {
            "accepted": 1,
            "quarantined": 0,
            "raw_written": 1,
            "event_written": 1,
            "alerts": 0,
            "failed": 0,
            "invalid": [],
        }

        with patch(
            "app.modules.ingestion.router.ingest_raw_lines",
            new_callable=AsyncMock,
            return_value=ingest_result,
        ) as ingest:
            response = await ingest_batch(payload, session=session, _authorize=None)

        ingest.assert_awaited_once_with(
            [event_line],
            source_type="windows",
            session=session,
            collector_id="windows-eventlog:host01",
            collector_type="api_push",
            source_name=None,
            source_ip=None,
            source_hostname="host01",
            source_id=None,
            original_format="json",
        )
        self.assertEqual(response["raw_written"], 1)
        self.assertEqual(response["accepted"], 1)
        self.assertEqual(response["failed"], 0)

    async def test_batch_rejects_unsupported_source_type_before_ingestion(self) -> None:
        payload = BatchIngestPayload(source_type="unknown", lines=["event"])

        with (
            patch(
                "app.modules.ingestion.router.ingest_raw_lines",
                new_callable=AsyncMock,
            ) as ingest,
            self.assertRaises(HTTPException) as raised,
        ):
            await ingest_batch(payload, session=object(), _authorize=None)

        self.assertEqual(raised.exception.status_code, 422)
        ingest.assert_not_awaited()

    def test_existing_batch_defaults_remain_compatible(self) -> None:
        payload = BatchIngestPayload(source_type="application", lines=["line"])

        self.assertEqual(payload.collector_type, CollectorType.MANUAL)
        self.assertEqual(payload.original_format, OriginalFormat.PLAIN)
