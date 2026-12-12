from __future__ import annotations

from app.core.config import get_settings
from app.modules.rules import wazuh_detection_rule


def _event(rule_id: str, level: int, groups: object = ()) -> dict:
    return {
        "rule": {
            "id": rule_id,
            "level": level,
            "name": f"rule {rule_id}",
            "source_engine": "wazuh",
            "groups": groups,
        }
    }


def test_default_policy_promotes_a_high_level_detection() -> None:
    rule = wazuh_detection_rule(_event("5712", 10, ["authentication_failures"]))
    assert rule is not None
    assert rule["id"] == "5712"
    assert rule["level"] == 10


def test_default_policy_suppresses_generic_fim_and_medium_cve() -> None:
    settings = get_settings().wazuh_archive
    assert "550" in settings.suppressed_rule_ids
    assert "553" in settings.suppressed_rule_ids
    assert "23504" in settings.suppressed_rule_ids
    assert "sca" in settings.suppressed_groups
    assert "syscollector" in settings.suppressed_groups


def test_suppressed_rule_id_is_not_promoted() -> None:
    assert (
        wazuh_detection_rule(
            _event("550", 7, ["syscheck"]),
            suppress_rule_ids=frozenset({"550"}),
        )
        is None
    )


def test_suppressed_group_is_not_promoted() -> None:
    assert (
        wazuh_detection_rule(
            _event("19001", 7, ["sca"]),
            suppress_groups=frozenset({"sca"}),
        )
        is None
    )


def test_explicit_allow_overrides_level_and_suppress() -> None:
    rule = wazuh_detection_rule(
        _event("23504", 7, ["vulnerability-detector"]),
        min_level=10,
        suppress_rule_ids=frozenset({"23504"}),
        allowed_rule_ids=frozenset({"23504"}),
    )
    assert rule is not None
    assert rule["id"] == "23504"


def test_allowlist_excludes_rules_that_are_not_listed() -> None:
    assert (
        wazuh_detection_rule(
            _event("60115", 9, ["authentication_failures"]),
            allowed_rule_ids=frozenset({"5712"}),
        )
        is None
    )


def test_group_allowlist_promotes_a_matching_group() -> None:
    rule = wazuh_detection_rule(
        _event("60115", 9, ["authentication_failures", "windows"]),
        allowed_groups=frozenset({"authentication_failures"}),
    )
    assert rule is not None
    assert rule["id"] == "60115"


def test_groups_are_read_from_comma_separated_text() -> None:
    rule = wazuh_detection_rule(_event("5712", 10, "authentication_failures,sshd,"))
    assert rule is not None
    assert rule["tags"] == ["wazuh", "authentication_failures", "sshd"]
