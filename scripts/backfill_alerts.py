"""إعادة تقييم القواعد على الأحداث الموحّدة المخزَّنة لتوليد تنبيهات فائتة.

يفيد عندما تكون الأحداث قد وصلت وتوحّدت فعلاً لكن التنبيهات لم تُولَّد
(توقف مؤقّت، تغيير في القواعد، أو تحديث أسبوعي). السكربت يقرأ
``normalized_events`` ويعيد تمرير كل حدث على محرّك القواعد نفسه الذي
يستخدمه خط الأنابيب، بلا إعادة تطبيع ولا كتابة أحداث جديدة.

التشغيل من جذر المستودع:

    backend\\.venv\\Scripts\\python.exe scripts\\backfill_alerts.py --since-days 7

خيارات:
    --since-days N   النافذة الزمنية بالأيام (افتراضي 7)
    --limit N        حدّ أقصى لعدد الأحداث (0 = بلا حد)
    --source-type S  تقييد على عائلة مصدر واحدة
    --dry-run        عدّ الأحداث المؤهلة دون إنشاء تنبيهات
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from sqlalchemy import select  # noqa: E402

from app.db.models.events import NormalizedEvent  # noqa: E402
from app.db.session import dispose_engine, get_session_factory  # noqa: E402
from app.modules.rules.engine import create_alert_from_event, is_unified_event  # noqa: E402


async def run(*, since_days: int, limit: int, source_type: str | None, dry_run: bool) -> int:
    since = datetime.now(UTC) - timedelta(days=since_days)
    scanned = eligible = created = incremented = skipped = failed = 0

    try:
        async with get_session_factory()() as session:
            query = (
                select(NormalizedEvent)
                .where(NormalizedEvent.event_timestamp >= since)
                .order_by(NormalizedEvent.event_timestamp.asc(), NormalizedEvent.id.asc())
            )
            if source_type:
                query = query.where(NormalizedEvent.source_type == source_type)
            if limit and limit > 0:
                query = query.limit(limit)

            rows = (await session.execute(query)).scalars().all()
            scanned = len(rows)
            print(f"فُحص {scanned} حدثاً منذ {since.isoformat()}")

            for row in rows:
                payload = row.payload if isinstance(row.payload, dict) else None
                if not payload:
                    skipped += 1
                    continue
                payload.setdefault("event_id", row.event_id)
                if not is_unified_event(payload):
                    skipped += 1
                    continue

                eligible += 1
                if dry_run:
                    continue

                try:
                    outcome = await create_alert_from_event(
                        session, payload, es_available=False
                    )
                except Exception as exc:  # noqa: BLE001
                    await session.rollback()
                    failed += 1
                    print(
                        f"تعذّر تقييم {row.event_id}: {type(exc).__name__}: {exc}",
                        file=sys.stderr,
                    )
                    continue

                if outcome is None:
                    skipped += 1
                elif outcome.get("action") == "created":
                    created += 1
                elif outcome.get("action") == "incremented":
                    incremented += 1
    finally:
        await dispose_engine()

    prefix = "[dry-run] " if dry_run else ""
    print(
        f"{prefix}النتيجة: scanned={scanned} eligible={eligible} "
        f"created={created} incremented={incremented} "
        f"skipped={skipped} failed={failed}"
    )
    return 0 if failed == 0 else 1


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(description="توليد تنبيهات فائتة من الأحداث المخزَّنة")
    parser.add_argument("--since-days", type=int, default=7)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--source-type", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    return asyncio.run(
        run(
            since_days=max(1, args.since_days),
            limit=max(0, args.limit),
            source_type=args.source_type,
            dry_run=args.dry_run,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
