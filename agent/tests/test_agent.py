"""Standard-library tests for the endpoint agent.

Run from the repository root:

    python -m unittest discover -s agent/tests -v
"""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

AGENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AGENT_ROOT))

from sime_agent.client import AgentClient, AgentTransportError
from sime_agent.collectors.files import FileTailCollector
from sime_agent.collectors.fim import FimCollector
from sime_agent.config import (
    AgentConfig,
    ConfigError,
    FileSourceConfig,
    FimConfig,
    credentials_path,
    load_config,
    load_stored_token,
    store_token,
)
from sime_agent.decoders import decode_line
from sime_agent.discovery import (
    DiscoveredServer,
    _is_platform,
    discover_server,
    local_networks,
    probe,
)
from sime_agent.network import classify_interface, summarize
from sime_agent.runner import AgentRunner
from sime_agent.state import StateStore
from sime_agent.status import ServiceState, collect_status, status_lines


def _minimal_config() -> AgentConfig:
    return AgentConfig(
        server_url="http://127.0.0.1:8000",
        token="secret",
        agent_id="sime-test",
        hostname="test-host",
        state_dir=Path(tempfile.mkdtemp()),
    )


class ConfigTests(unittest.TestCase):
    def test_file_values_and_environment_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "agent.json"
            path.write_text(
                json.dumps(
                    {
                        "server_url": "http://10.0.0.5:8000/",
                        "token": "from-file",
                        "agent_id": "bad id!!",
                        "hostname": "file-host",
                        "state_dir": str(Path(temp) / "state"),
                        "batch_size": 50,
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"SIME_AGENT_TOKEN": "from-env", "SIME_SERVER_URL": "http://10.0.0.9:8081"},
                clear=False,
            ):
                config = load_config(str(path))
        self.assertEqual(config.server_url, "http://10.0.0.9:8081")
        self.assertEqual(config.token, "from-env")
        self.assertEqual(config.agent_id, "bad-id")
        self.assertEqual(config.batch_size, 50)

    def test_invalid_server_url_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "agent.json"
            path.write_text(json.dumps({"server_url": "ftp://x", "token": "t"}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(str(path))

    def test_auto_server_url_enables_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "agent.json"
            path.write_text(
                json.dumps(
                    {
                        "server_url": "auto",
                        "token": "t",
                        "state_dir": str(Path(temp) / "state"),
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"SIME_SERVER_URL": "", "SIME_AGENT_CONFIG": "", "SIME_AGENT_STATE_DIR": ""},
                clear=False,
            ):
                config = load_config(str(path))
        self.assertTrue(config.auto_discover)
        self.assertEqual(config.server_url, "")

    def test_windows_service_channels_are_mapped_to_source_families(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "agent.json"
            path.write_text(
                json.dumps(
                    {
                        "server_url": "http://127.0.0.1:8000",
                        "token": "t",
                        "windows": {
                            "channels": [
                                "Security",
                                "Microsoft-Windows-DNS-Server/Audit",
                                "Microsoft-Windows-DHCP-Server/Operational",
                                "Microsoft-Windows-RemoteAccess/Operational",
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            config = load_config(str(path))

        self.assertEqual(config.windows.source_type_for("Security"), "windows")
        self.assertEqual(
            config.windows.source_type_for("Microsoft-Windows-DNS-Server/Audit"),
            "dns",
        )
        self.assertEqual(
            config.windows.source_type_for("Microsoft-Windows-DHCP-Server/Operational"),
            "dhcp",
        )
        self.assertEqual(
            config.windows.source_type_for("Microsoft-Windows-RemoteAccess/Operational"),
            "vpn",
        )


class StateTests(unittest.TestCase):
    def test_atomic_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.json"
            store = StateStore(path)
            store.load()
            store.apply([("file:/var/log/auth.log", {"offset": 42, "inode": 7})])
            again = StateStore(path)
            again.load()
            self.assertEqual(again.get("file:/var/log/auth.log"), {"offset": 42, "inode": 7})

    def test_corrupt_state_is_quarantined(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "state.json"
            path.write_text("{ not json", encoding="utf-8")
            store = StateStore(path)
            store.load()
            self.assertEqual(store.get("anything"), None)
            self.assertTrue((Path(temp) / "state.json.corrupt").exists())


class FileTailTests(unittest.TestCase):
    def _config(self, source: FileSourceConfig, state: StateStore) -> FileTailCollector:
        config = _minimal_config()
        config.files = [source]
        return FileTailCollector(config, [source], state)

    def test_reads_new_lines_and_advances_only_after_ack(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_text("one\ntwo\n", encoding="utf-8")
            state = StateStore(Path(temp) / "state.json")
            state.load()
            source = FileSourceConfig(
                path=str(log),
                source_type="application",
                source_name="app",
                start_at="beginning",
            )
            collector = self._config(source, state)
            batches = collector.collect(10)
            self.assertEqual(len(batches), 1)
            self.assertEqual(
                [json.loads(line)["message"] for line in batches[0].lines],
                ["one", "two"],
            )
            self.assertEqual(batches[0].original_format, "json")
            # The starting point may be persisted immediately, but it must not
            # advance past unacknowledged data.
            self.assertEqual(state.get(f"file:{log}")["offset"], 0)

            state.apply(batches[0].state_updates)
            self.assertEqual(state.get(f"file:{log}")["offset"], log.stat().st_size)
            with log.open("a", encoding="utf-8") as handle:
                handle.write("three\n")
            second = collector.collect(10)
            self.assertEqual(
                [json.loads(line)["message"] for line in second[0].lines],
                ["three"],
            )

    def test_start_at_end_skips_existing_but_reads_later_appends(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_text("old\n", encoding="utf-8")
            state = StateStore(Path(temp) / "state.json")
            state.load()
            source = FileSourceConfig(
                path=str(log),
                source_type="application",
                source_name="app",
                start_at="end",
            )
            collector = self._config(source, state)
            self.assertEqual(collector.collect(10), [])

            with log.open("a", encoding="utf-8") as handle:
                handle.write("new\n")
            second = collector.collect(10)
            self.assertEqual(
                [json.loads(line)["message"] for line in second[0].lines],
                ["new"],
            )

    def test_truncated_file_starts_from_zero(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_text("aaaa\nbbbb\n", encoding="utf-8")
            state = StateStore(Path(temp) / "state.json")
            state.load()
            source = FileSourceConfig(
                path=str(log),
                source_type="application",
                source_name="app",
                start_at="beginning",
            )
            collector = self._config(source, state)
            first = collector.collect(10)
            state.apply(first[0].state_updates)

            log.write_text("new\n", encoding="utf-8")  # copytruncate-style rotation
            second = collector.collect(10)
            self.assertEqual(
                [json.loads(line)["message"] for line in second[0].lines],
                ["new"],
            )


class DecoderTests(unittest.TestCase):
    def test_sshd_line_is_decoded_to_structured_fields(self) -> None:
        line = (
            "Nov 21 00:40:00 ubuntu-lab sshd[7799]: Failed password for invalid user "
            "vm_final from 192.168.20.44 port 54323 ssh2"
        )
        envelope = json.loads(decode_line(line, "linux", default_host="fallback"))
        self.assertTrue(envelope["_sime"]["decoded"])
        self.assertEqual(envelope["_sime"]["decoder"], "sshd")
        self.assertEqual(envelope["_sime"]["raw"], line)
        self.assertEqual(envelope["host"]["hostname"], "ubuntu-lab")
        self.assertEqual(envelope["user"]["name"], "vm_final")
        self.assertEqual(envelope["source"]["ip"], "192.168.20.44")
        self.assertEqual(envelope["source"]["port"], 54323)
        self.assertEqual(envelope["event"]["action"], "authentication_failure")
        self.assertEqual(envelope["event"]["outcome"], "failure")

    def test_nginx_access_line_is_decoded(self) -> None:
        line = (
            '203.0.113.12 - - [13/Nov/2026:18:45:00 +0000] '
            '"GET /index.html HTTP/1.1" 200 123 "-" "curl/8.0"'
        )
        envelope = json.loads(decode_line(line, "web_server"))
        self.assertEqual(envelope["_sime"]["decoder"], "nginx_access")
        self.assertEqual(envelope["source"]["ip"], "203.0.113.12")
        self.assertEqual(envelope["event"]["action"], "http_request")
        self.assertEqual(envelope["labels"]["http_status_code"], "200")
        self.assertEqual(envelope["@timestamp"], "2026-11-13T18:45:00Z")

    def test_json_line_is_passed_through_unchanged(self) -> None:
        line = json.dumps({"timestamp": "2026-12-05T10:00:00Z", "message": "app"})
        self.assertEqual(decode_line(line, "application"), line)

    def test_unknown_plain_line_is_wrapped_as_unDecoded(self) -> None:
        line = "totally custom application output"
        envelope = json.loads(decode_line(line, "application"))
        self.assertFalse(envelope["_sime"]["decoded"])
        self.assertEqual(envelope["_sime"]["raw"], line)
        self.assertEqual(envelope["message"], line)


class FimTests(unittest.TestCase):
    def _collector(self, root: Path, state: StateStore) -> FimCollector:
        config = _minimal_config()
        config.fim = FimConfig(
            enabled=True,
            paths=[str(root)],
            interval_seconds=0,
            max_file_size_bytes=1_000_000,
            max_files_per_scan=100,
        )
        return FimCollector(config, state)

    def test_baseline_is_silent_then_changes_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            watched_root = root / "watched"
            watched_root.mkdir()
            watched = watched_root / "watched.txt"
            watched.write_text("one\n", encoding="utf-8")
            state = StateStore(root / "state.json")
            state.load()
            collector = self._collector(watched_root, state)

            self.assertEqual(collector.collect(10), [])

            watched.write_text("two different content\n", encoding="utf-8")
            modified = collector.collect(10)
            self.assertEqual(len(modified), 1)
            event = json.loads(modified[0].lines[0])
            self.assertEqual(event["event"]["action"], "file_modified")
            self.assertEqual(event["file"]["path"], str(watched))
            state.apply(modified[0].state_updates)

            added = watched_root / "new.txt"
            added.write_text("new\n", encoding="utf-8")
            added_batch = collector.collect(10)
            actions = [json.loads(line)["event"]["action"] for line in added_batch[0].lines]
            self.assertIn("file_added", actions)
            state.apply(added_batch[0].state_updates)

            added.unlink()
            deleted = collector.collect(10)
            actions = [json.loads(line)["event"]["action"] for line in deleted[0].lines]
            self.assertIn("file_deleted", actions)


class NetworkTests(unittest.TestCase):
    def test_wifi_is_recognized_from_windows_description(self) -> None:
        self.assertEqual(
            classify_interface(
                "Wi-Fi",
                "Intel(R) Wi-Fi 6 AX201 160MHz",
                physical_media_type="Native 802.11",
            ),
            "wifi",
        )

    def test_virtual_adapters_are_not_reported_as_wifi(self) -> None:
        self.assertEqual(
            classify_interface(
                "VMware Network Adapter VMnet8",
                "VMware Virtual Ethernet Adapter for VMnet8",
            ),
            "virtual",
        )
        self.assertEqual(
            classify_interface("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter"),
            "virtual",
        )

    def test_vpn_and_loopback_classification(self) -> None:
        self.assertEqual(
            classify_interface("Local Area Connection", "TAP-ProtonVPN Windows Adapter V9"),
            "vpn",
        )
        self.assertEqual(classify_interface("Loopback Pseudo-Interface 1", ""), "loopback")

    def test_summary_prefers_cidr_and_interface(self) -> None:
        text = summarize(
            {
                "primary": {
                    "kind": "wifi",
                    "cidr": "192.168.101.0/24",
                    "ip": "192.168.101.3",
                    "name": "Wi-Fi",
                    "gateway": "192.168.101.1",
                }
            }
        )
        self.assertIn("wifi 192.168.101.0/24", text)
        self.assertIn("Wi-Fi", text)


def _start_health_server(payload: dict) -> tuple[http.server.HTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/healthz":
                self.send_error(404)
                return
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_address[1])


class DiscoveryTests(unittest.TestCase):
    def _platform_payload(self, configured: bool = True) -> dict:
        return {
            "status": "ok",
            "service": "sime-agent-ingest",
            "agent_ingest_enabled": True,
            "agent_ingest_configured": configured,
        }

    def test_probe_recognizes_platform(self) -> None:
        server, port = _start_health_server(self._platform_payload())
        try:
            found = probe("127.0.0.1", port, timeout=1.0)
        finally:
            server.shutdown()
            server.server_close()
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.url, f"http://127.0.0.1:{port}")
        self.assertTrue(found.configured)

    def test_probe_ignores_unrelated_web_server(self) -> None:
        server, port = _start_health_server({"status": "ok", "app": "something-else"})
        try:
            found = probe("127.0.0.1", port, timeout=1.0)
        finally:
            server.shutdown()
            server.server_close()
        self.assertIsNone(found)

    def test_legacy_health_keys_still_identify_platform(self) -> None:
        self.assertTrue(
            _is_platform(
                {"agent_ingest_enabled": True, "agent_ingest_configured": False}
            )
        )
        self.assertFalse(_is_platform({"agent_ingest_enabled": True}))

    def test_discover_server_uses_explicit_hosts(self) -> None:
        server, port = _start_health_server(self._platform_payload())
        try:
            found = discover_server(
                extra_hosts=[("127.0.0.1", port)],
                networks=[],
                ports=[port],
                timeout=1.0,
            )
        finally:
            server.shutdown()
            server.server_close()
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.port, port)
        self.assertTrue(found.configured)

    def test_local_networks_ignores_loopback_and_link_local(self) -> None:
        networks = local_networks(
            [
                {"ip": "192.168.1.10", "cidr": "192.168.1.0/24"},
                {"ip": "127.0.0.1", "cidr": "127.0.0.0/8"},
                {"ip": "169.254.1.2", "cidr": "169.254.0.0/16"},
            ]
        )
        self.assertEqual([str(item) for item in networks], ["192.168.1.0/24"])


class RunnerDiscoveryTests(unittest.TestCase):
    def _auto_config(self) -> AgentConfig:
        config = _minimal_config()
        config.auto_discover = True
        config.server_url = ""
        # Skip enrollment in these tests; discovery is the behavior under test.
        config.token = "test-token"
        return config

    def test_runner_resolves_auto_server(self) -> None:
        config = self._auto_config()
        found = DiscoveredServer(
            url="http://10.0.0.5:8081",
            host="10.0.0.5",
            port=8081,
            configured=True,
            method="probe",
            latency_ms=1.0,
        )
        with mock.patch(
            "sime_agent.runner.discover_server", return_value=found
        ), mock.patch("sime_agent.runner.build_collectors", return_value=[]):
            runner = AgentRunner(config)
        self.assertEqual(config.server_url, "http://10.0.0.5:8081")
        self.assertEqual(runner.config.heartbeat_url, "http://10.0.0.5:8081/api/v1/ingest/agent/heartbeat")

    def test_runner_keeps_retrying_when_discovery_finds_nothing(self) -> None:
        """The platform may boot after the agent — starting must not abort."""
        config = self._auto_config()
        with mock.patch(
            "sime_agent.runner.discover_server", return_value=None
        ), mock.patch("sime_agent.runner.build_collectors", return_value=[]):
            runner = AgentRunner(config)
        self.assertEqual(config.server_url, "")
        self.assertFalse(runner._ensure_server())


class RunnerEnrollmentTests(unittest.TestCase):
    def _tokenless_config(self) -> AgentConfig:
        config = _minimal_config()
        config.token = ""
        return config

    def test_runner_enrolls_and_caches_token(self) -> None:
        config = self._tokenless_config()
        with mock.patch("sime_agent.runner.AgentClient") as client_cls, mock.patch(
            "sime_agent.runner.store_token"
        ) as store, mock.patch("sime_agent.runner.build_collectors", return_value=[]):
            client_cls.return_value.enroll.return_value = "derived-token"
            AgentRunner(config)
        self.assertEqual(config.token, "derived-token")
        store.assert_called_once()

    def test_runner_keeps_running_when_enrollment_is_unreachable(self) -> None:
        config = self._tokenless_config()
        with mock.patch("sime_agent.runner.AgentClient") as client_cls, mock.patch(
            "sime_agent.runner.build_collectors", return_value=[]
        ):
            client_cls.return_value.enroll.side_effect = AgentTransportError("offline")
            AgentRunner(config)
        self.assertEqual(config.token, "")


class CredentialsTests(unittest.TestCase):
    def test_store_and_load_token_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            store_token(state, "sime-test", "secret-token")
            self.assertEqual(load_stored_token(state), "secret-token")
            self.assertTrue(credentials_path(state).is_file())

    def test_corrupt_credentials_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            credentials_path(state).write_text("{not json", encoding="utf-8")
            self.assertEqual(load_stored_token(state), "")


class StatusTests(unittest.TestCase):
    def test_collect_status_reports_service_and_activity(self) -> None:
        config = _minimal_config()
        expected_service = ServiceState("running", "active", True)
        with mock.patch(
            "sime_agent.status.service_state", return_value=expected_service
        ), mock.patch(
            "sime_agent.status._tail_log",
            return_value=("2026-12-07 10:00:00", "heartbeat accepted: collector=x", 123.0),
        ):
            status = collect_status(config)
        self.assertEqual(status["service"]["state"], "running")
        self.assertEqual(status["agent"]["id"], "sime-test")
        self.assertEqual(status["last_heartbeat"], "2026-12-07 10:00:00")
        rendered = "\n".join(status_lines(status))
        self.assertIn("active", rendered)


class UiTests(unittest.TestCase):
    def _serve(self):
        from sime_agent import ui as ui_module

        config = _minimal_config()
        server = ui_module._DashboardServer(("127.0.0.1", 0), config, allow_control=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, int(server.server_address[1])

    def test_dashboard_serves_page_and_status(self) -> None:
        server, port = self._serve()
        try:
            with mock.patch(
                "sime_agent.ui.collect_status",
                return_value={"service": {"state": "running"}, "agent": {"id": "sime-test"}},
            ):
                page = urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/", timeout=2
                ).read().decode("utf-8")
                status = json.loads(
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/status", timeout=2
                    )
                    .read()
                    .decode("utf-8")
                )
        finally:
            server.shutdown()
            server.server_close()
        self.assertIn("SIME Agent", page)
        self.assertIn("state", status["service"])

    def test_action_requires_csrf_token(self) -> None:
        server, port = self._serve()
        try:
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/action",
                data=json.dumps({"action": "start"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(request, timeout=2)
            self.assertEqual(caught.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()

    def test_action_with_token_controls_service(self) -> None:
        server, port = self._serve()
        try:
            with mock.patch(
                "sime_agent.ui.control", return_value=(True, "ok")
            ) as control_mock, mock.patch(
                "sime_agent.ui.collect_status",
                return_value={"service": {"state": "running"}, "agent": {"id": "x"}},
            ):
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/action",
                    data=json.dumps({"action": "start"}).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "X-SIME-UI-Token": server.csrf_token,
                    },
                    method="POST",
                )
                response = json.loads(
                    urllib.request.urlopen(request, timeout=2).read().decode("utf-8")
                )
            control_mock.assert_called_once_with("start")
            self.assertTrue(response["ok"])
        finally:
            server.shutdown()
            server.server_close()


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = 200

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        return None


class ClientTests(unittest.TestCase):
    def test_success_requires_every_line_persisted(self) -> None:
        config = _minimal_config()
        client = AgentClient(config)
        captured: dict = {}

        def fake_urlopen(request, **kwargs):
            captured["body"] = json.loads(request.data.decode("utf-8"))
            captured["headers"] = dict(request.header_items())
            return _FakeResponse(
                {
                    "ok": True,
                    "raw_written": 2,
                    "accepted": 2,
                    "quarantined": 0,
                    "failed": 0,
                }
            )

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            result = client.send_batch(
                source_type="linux",
                source_name="auth",
                lines=["a", "b"],
            )

        self.assertTrue(result.ok)
        self.assertEqual(captured["body"]["agent_id"], "sime-test")
        self.assertEqual(captured["body"]["source_type"], "linux")
        self.assertEqual(captured["headers"]["Authorization"], "Bearer secret")

    def test_partial_persistence_is_failure(self) -> None:
        config = _minimal_config()
        client = AgentClient(config)
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeResponse(
                {"ok": True, "raw_written": 1, "accepted": 1, "quarantined": 0, "failed": 0}
            ),
        ):
            result = client.send_batch(
                source_type="linux",
                source_name="auth",
                lines=["a", "b"],
            )
        self.assertFalse(result.ok)

    def test_heartbeat_reports_network_snapshot(self) -> None:
        config = _minimal_config()
        client = AgentClient(config)
        captured: dict = {}

        def fake_urlopen(request, **kwargs):
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({"ok": True, "collector_id": "sime-test"})

        network = {
            "primary": {
                "name": "Wi-Fi",
                "kind": "wifi",
                "ip": "192.168.101.3",
                "cidr": "192.168.101.0/24",
            },
            "interfaces": [],
        }
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client.heartbeat([], network)

        self.assertEqual(captured["body"]["network"]["primary"]["kind"], "wifi")
        self.assertEqual(captured["body"]["network"]["primary"]["cidr"], "192.168.101.0/24")

    def test_enroll_is_unauthenticated_and_identifies_the_agent(self) -> None:
        config = _minimal_config()
        config.token = ""
        client = AgentClient(config)
        captured: dict = {}

        def fake_urlopen(request, **kwargs):
            captured["url"] = request.full_url
            captured["headers"] = {
                name.lower(): value for name, value in request.header_items()
            }
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({"ok": True, "token": "derived-token"})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            token = client.enroll()

        self.assertEqual(token, "derived-token")
        self.assertNotIn("authorization", captured["headers"])
        self.assertEqual(captured["headers"]["x-sime-agent-id"], "sime-test")
        self.assertEqual(captured["body"]["agent_id"], "sime-test")
        self.assertTrue(captured["url"].endswith("/api/v1/ingest/agent/enroll"))


if __name__ == "__main__":
    unittest.main()

