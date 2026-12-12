"""Bootstrap Kibana Data Views, Default View, and SOC Saved Searches."""

from __future__ import annotations

import json
import httpx

KIBANA_URL = "http://localhost:5601"
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}

DATA_VIEWS = [
    {
        "id": "soc-events-dv",
        "title": "soc-events-*",
        "name": "SOC Events (ECS)",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "soc-raw-dv",
        "title": "soc-raw-*",
        "name": "SOC Raw Logs",
        "timeFieldName": "received_at",
    },
    {
        "id": "soc-alerts-dv",
        "title": "soc-alerts-*",
        "name": "SOC Alerts",
        "timeFieldName": "@timestamp",
    },
    {
        "id": "soc-quarantine-dv",
        "title": "soc-quarantine-*",
        "name": "SOC Quarantine (DLQ)",
        "timeFieldName": "@timestamp",
    },
]

SAVED_SEARCHES = [
    {
        "id": "soc-search-all-7-sources",
        "title": "SOC - All 7 Sources Events",
        "data_view_id": "soc-events-dv",
        "columns": ["@timestamp", "collector.source_type", "host.name", "source.ip", "event.action", "event.outcome", "event.severity", "message"],
        "query": "",
    },
    {
        "id": "soc-search-high-severity",
        "title": "SOC - High Severity & Failed Auth",
        "data_view_id": "soc-events-dv",
        "columns": ["@timestamp", "collector.source_type", "source.ip", "user.name", "event.action", "event.severity", "message"],
        "query": "event.severity >= 7 or event.outcome : \"failure\"",
    },
    {
        "id": "soc-search-alerts",
        "title": "SOC - Active Security Alerts",
        "data_view_id": "soc-alerts-dv",
        "columns": ["@timestamp", "rule.name", "event.severity", "source.ip", "host.name", "message"],
        "query": "",
    },
]


def main() -> None:
    with httpx.Client(base_url=KIBANA_URL, headers=HEADERS, timeout=15.0) as client:
        existing = client.get("/api/data_views").json().get("data_view", [])
        existing_titles = {dv.get("title"): dv.get("id") for dv in existing}

        for dv in DATA_VIEWS:
            if dv["title"] in existing_titles:
                print(f"[SKIP] DataView exists: {dv['title']} ({existing_titles[dv['title']]})")
                continue
            r = client.post(
                "/api/data_views/data_view",
                json={"data_view": dv},
            )
            print(f"[DataView] {dv['title']} -> {r.status_code}")

        # Set default data view to soc-events-*
        events_id = existing_titles.get("soc-events-*") or "soc-events-dv"
        r_def = client.post(
            "/api/kibana/settings/defaultIndex",
            json={"value": events_id},
        )
        print(f"[DefaultIndex] {events_id} -> {r_def.status_code}")

        # Create saved searches
        for s in SAVED_SEARCHES:
            dv_id = existing_titles.get(
                "soc-events-*" if s["data_view_id"] == "soc-events-dv" else "soc-alerts-*"
            ) or s["data_view_id"]
            payload = {
                "attributes": {
                    "title": s["title"],
                    "description": f"SOC Platform Saved Search: {s['title']}",
                    "columns": s["columns"],
                    "sort": [["@timestamp", "desc"]],
                    "kibanaSavedObjectMeta": {
                        "searchSourceJSON": json.dumps(
                            {
                                "query": {"query": s["query"], "language": "kuery"},
                                "filter": [],
                                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                            }
                        )
                    },
                },
                "references": [
                    {
                        "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern",
                        "id": dv_id,
                    }
                ],
            }
            r_s = client.post(f"/api/saved_objects/search/{s['id']}?overwrite=true", json=payload)
            print(f"[SavedSearch] {s['id']} -> {r_s.status_code}")


if __name__ == "__main__":
    main()
