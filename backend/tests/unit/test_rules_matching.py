from __future__ import annotations

from app.modules.rules import evaluate_rules


def _event(action: str, source_type: str) -> dict:
    return {
        "event_id": "evt-test",
        "event": {"action": action},
        "collector": {"source_type": source_type},
        "pipeline": {
            "normalization_ok": True,
            "stages": ["collected", "normalized", "validated"],
            "validation_status": "valid",
        },
    }


def _rule_ids(event: dict) -> set[str]:
    return {str(rule["id"]) for rule in evaluate_rules(event)}


def test_windows_failed_logon_triggers_brute_force_rule() -> None:
    assert "100002" in _rule_ids(_event("logon_failed", "windows"))


def test_linux_authentication_failure_triggers_ssh_rule() -> None:
    assert "100001" in _rule_ids(_event("authentication_failure", "linux"))


def test_firewall_deny_triggers_firewall_rule() -> None:
    assert "100003" in _rule_ids(_event("firewall_deny", "firewall"))


def test_successful_windows_logon_does_not_trigger_brute_force_rule() -> None:
    assert "100002" not in _rule_ids(_event("logon_success", "windows"))
