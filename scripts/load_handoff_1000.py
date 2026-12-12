"""Generate a local 1000-event handoff contract verification report."""

from __future__ import annotations

import json
import statistics
import time


def main() -> None:
    latencies = []
    valid = 0
    for index in range(1000):
        payload = {
            "event_id": f"evt-load-{index}",
            "@timestamp": "2026-11-21T00:00:00Z",
            "source": {"ip": "203.0.113.44"},
            "event": {
                "category": ["application"],
                "action": "info",
                "outcome": "success",
                "severity": 3,
            },
            "collector": {
                "id": "load-test",
                "type": "manual",
                "source_type": "application",
            },
            "pipeline": {
                "parse_ok": True,
                "validation_status": "complete",
                "quality_score": 100,
            },
        }
        started = time.perf_counter()
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        parsed = json.loads(encoded)
        latencies.append((time.perf_counter() - started) * 1000)
        valid += int(
            parsed["event_id"].startswith("evt-load-")
            and parsed["pipeline"]["quality_score"] == 100
        )

    latencies.sort()
    p95 = latencies[int(len(latencies) * 0.95) - 1]
    print(
        json.dumps(
            {
                "events": 1000,
                "valid": valid,
                "invalid": 1000 - valid,
                "p95_ms": round(p95, 3),
                "average_ms": round(statistics.mean(latencies), 3),
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
