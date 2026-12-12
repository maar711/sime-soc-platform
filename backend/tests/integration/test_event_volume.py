from datetime import UTC, datetime, timedelta

from app.modules.dashboard.service import get_dashboard_service


async def test_dashboard_aggregates_event_volume_with_postgresql(db_session):
    time_to = datetime.now(UTC)
    dashboard = await get_dashboard_service(
        db_session,
        time_from=time_to - timedelta(hours=24),
        time_to=time_to,
        interval="1h",
    )

    buckets = dashboard["event_volume"]
    assert isinstance(buckets, list)
    assert all(
        isinstance(bucket["timestamp"], str)
        and isinstance(bucket["count"], int)
        for bucket in buckets
    )
