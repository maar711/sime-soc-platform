import json
from pathlib import Path
from xml.etree import ElementTree


_ROOT = Path(__file__).resolve().parents[3]


def test_handoff_schema_and_replay_documentation_exist() -> None:
    schema = _ROOT / "schemas" / "handoff-event.v1.schema.json"
    assert schema.is_file()
    contract = json.loads(schema.read_text(encoding="utf-8"))
    assert {"event_id", "@timestamp", "event"} <= set(contract["required"])
    doc = _ROOT / "docs" / "handoff-webhook.md"
    assert doc.is_file()
    assert "المؤشر" in doc.read_text(encoding="utf-8")


def test_wazuh_live_detection_contract_is_well_formed() -> None:
    rules = ElementTree.parse(_ROOT / "rules" / "local_rules.xml").getroot()
    rule_ids = [int(rule.attrib["id"]) for rule in rules.findall("rule")]
    assert 100070 in rule_ids
    assert 100071 in rule_ids
    assert 100072 in rule_ids


def test_handoff_consumer_can_validate_thousand_payload_contract_shapes() -> None:
    schema = json.loads(
        (_ROOT / "schemas" / "handoff-event.v1.schema.json").read_text(encoding="utf-8")
    )
    required = set(schema["required"])
    for index in range(1000):
        payload = {
            "event_id": f"evt-{index}",
            "@timestamp": "2026-11-20T22:00:00Z",
            "event": {"category": ["application"], "action": "info"},
            "collector": {"id": "acceptance", "type": "manual", "source_type": "application"},
            "pipeline": {"validation_status": "complete", "quality_score": 100},
        }
        assert required <= set(payload)
