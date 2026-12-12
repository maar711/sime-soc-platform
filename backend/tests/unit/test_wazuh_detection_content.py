from pathlib import Path
from xml.etree import ElementTree

_ROOT = Path(__file__).resolve().parents[3]


def test_wazuh_local_rules_xml_is_well_formed_and_uses_project_id_range() -> None:
    root = ElementTree.parse(_ROOT / "rules" / "local_rules.xml").getroot()
    ids = [
        int(rule.attrib["id"])
        for rule in root.findall("rule")
        if "id" in rule.attrib
    ]
    assert len(ids) >= 30
    assert len(ids) == len(set(ids))
    assert all(rule_id >= 100000 for rule_id in ids)
    assert all(rule.find("description") is not None for rule in root.findall("rule"))
    assert all(rule.find("mitre") is not None for rule in root.findall("rule"))


def test_wazuh_local_decoder_xml_is_well_formed() -> None:
    content = (
        _ROOT / "parsers" / "decoders" / "local_soc.xml"
    ).read_text(encoding="utf-8")
    for name in (
        "soc-json",
        "soc-ssh",
        "soc-ssh-failed",
        "soc-fortigate",
        "soc-cisco-asa",
        "soc-nginx",
        "soc-nginx-error",
        "soc-postgresql",
        "soc-mysql",
        "soc-auditd",
        "soc-sudo",
        "soc-useradd",
    ):
        assert f'<decoder name="{name}">' in content


def test_detection_positive_and_negative_fixtures_exist() -> None:
    fixture_dir = _ROOT / "tests" / "fixtures" / "logs"
    positive = {
        "linux_auth.log",
        "windows_security.json",
        "fortigate.log",
        "nginx_access.log",
        "postgresql_audit.log",
        "cisco_asa.log",
        "app_json.log",
    }
    for name in positive:
        path = fixture_dir / name
        assert path.is_file(), name
        assert path.stat().st_size > 0, name
    negative = fixture_dir / "soc_negative.log"
    assert negative.is_file()
    assert negative.stat().st_size > 0


def test_noisy_event_rules_are_correlated_not_single_event_alerts() -> None:
    root = ElementTree.parse(_ROOT / "rules" / "local_rules.xml").getroot()
    by_id = {rule.attrib["id"]: rule for rule in root.findall("rule")}
    for rule_id in (
        "100001",
        "100120",
        "100121",
        "100131",
        "100140",
        "100141",
        "100142",
        "100161",
        "100170",
        "100171",
        "100172",
    ):
        assert by_id[rule_id].attrib.get("frequency"), rule_id
    assert int(by_id["100030"].attrib["level"]) < 7
    assert int(by_id["100022"].attrib["level"]) < 7


def test_fim_rules_parent_on_builtin_rules_and_filter_the_file_field() -> None:
    root = ElementTree.parse(_ROOT / "rules" / "local_rules.xml").getroot()
    by_id = {rule.attrib["id"]: rule for rule in root.findall("rule")}
    for rule_id, parent in (("100090", "550"), ("100091", "553"), ("100092", "554")):
        rule = by_id[rule_id]
        assert rule.findtext("if_sid") == parent
        field = rule.find("field")
        assert field is not None
        assert field.attrib["name"] == "file"
    assert not any(
        field.attrib.get("name") == "syscheck.event"
        for rule in root.findall("rule")
        for field in rule.findall("field")
    )


def test_windows_agent_adds_high_value_channels_without_duplicating_defaults() -> None:
    content = (
        _ROOT / "collectors" / "wazuh-agent" / "agent-groups" / "windows" / "agent.conf"
    ).read_text(encoding="utf-8")
    for location in (
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
    ):
        assert location in content
    assert "<location>Security</location>" not in content
    assert "<location>System</location>" not in content
    assert "<location>Application</location>" not in content
    assert "<syscheck>" in content


def test_linux_agent_collects_audit_and_does_not_duplicate_default_fim_dirs() -> None:
    content = (
        _ROOT / "collectors" / "wazuh-agent" / "agent-groups" / "linux" / "agent.conf"
    ).read_text(encoding="utf-8")
    assert "/var/log/audit/audit.log" in content
    assert "<syscheck>" in content
    assert "<frequency>3600</frequency>" in content
    # The package already monitors these; repeating them would scan twice.
    assert "<directories" not in content
    assert "/etc/passwd" not in content


def test_agent_groups_are_mounted_into_the_wazuh_manager() -> None:
    compose = (_ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    for group in ("windows", "linux", "web"):
        assert (
            f"../collectors/wazuh-agent/agent-groups/{group}:"
            f"/var/ossec/etc/shared/{group}"
        ) in compose
