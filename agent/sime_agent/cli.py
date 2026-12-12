"""Command-line entry point: run, test, doctor, print-config."""

from __future__ import annotations

import argparse
import json
import logging
import logging.handlers
import sys

from . import __version__
from .client import AgentHTTPError, AgentTransportError
from .config import (
    AgentConfig,
    ConfigError,
    load_config,
    require_runtime_settings,
)
from .discovery import discover_server
from .network import summarize
from .runner import AgentRunner


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="path to agent.json")
    parser.add_argument("--server", help="platform base URL, e.g. http://192.168.1.10:8000")
    parser.add_argument("--token", help="agent token (same as SIME_AGENT_TOKEN on the server)")
    parser.add_argument("--agent-id", help="stable agent id, defaults to sime-<hostname>")
    parser.add_argument("--state-dir", help="directory for checkpoints and logs")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sime-agent",
        description="SIME endpoint agent — ship Windows/Linux logs to the SOC platform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="collect and ship logs continuously")
    _add_common_options(run)
    run.add_argument("--once", action="store_true", help="one collection pass, then exit")

    test = sub.add_parser("test", help="check connectivity and credentials")
    _add_common_options(test)
    test.add_argument(
        "--send-test-event",
        action="store_true",
        help="also send one application event so it appears in the platform",
    )

    doctor = sub.add_parser("doctor", help="inspect configuration and permissions")
    _add_common_options(doctor)

    show = sub.add_parser("print-config", help="print effective config with the token masked")
    _add_common_options(show)

    discover = sub.add_parser(
        "discover",
        help="find the SIME platform on the local network",
    )
    discover.add_argument(
        "--timeout",
        type=float,
        default=0.25,
        help="per-host connection timeout in seconds (default: 0.25)",
    )
    discover.add_argument(
        "--ports",
        default="8081,8000",
        help="comma-separated candidate ports (default: 8081,8000)",
    )
    discover.add_argument(
        "--subnet",
        action="append",
        default=[],
        help="CIDR to scan instead of the detected interfaces (repeatable)",
    )
    discover.add_argument("--json", action="store_true", help="print the result as JSON")
    discover.add_argument(
        "--print-url",
        action="store_true",
        help="print only the server URL (for installer scripts)",
    )

    status = sub.add_parser(
        "status",
        help="show whether the agent service is running and its last activity",
    )
    _add_common_options(status)
    status.add_argument("--json", action="store_true", help="print JSON")

    ui = sub.add_parser(
        "ui",
        help="serve a local status page for the device owner",
    )
    _add_common_options(ui)
    ui.add_argument("--port", type=int, default=9080)
    ui.add_argument("--no-browser", action="store_true")
    ui.add_argument(
        "--allow-control",
        action="store_true",
        help="enable start/stop/restart buttons (requires admin/root)",
    )
    return parser


def _config_from_args(args: argparse.Namespace) -> AgentConfig:
    return load_config(
        args.config,
        server_url=args.server,
        token=args.token,
        agent_id=args.agent_id,
        state_dir=args.state_dir,
    )


def setup_logging(config: AgentConfig) -> None:
    level = getattr(logging, config.log_level.upper(), logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
    )
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    try:
        config.state_dir.mkdir(parents=True, exist_ok=True)
        log_path = config.state_dir / "agent.log"
        file_handler = logging.handlers.RotatingFileHandler(
            log_path, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)
    except OSError:
        # stdout still works under systemd / Task Scheduler capture.
        pass
    for handler in handlers:
        handler.setFormatter(formatter)
    logging.basicConfig(level=level, handlers=handlers, force=True)


def cmd_run(config: AgentConfig, *, once: bool) -> int:
    require_runtime_settings(config)
    setup_logging(config)
    runner = AgentRunner(config)
    if once:
        stats = runner.run_once()
        print(stats.summary())
        return 0 if stats.batches_failed == 0 else 1
    runner.install_signal_handlers()
    runner.run_forever()
    return 0


def cmd_test(config: AgentConfig, *, send_test_event: bool) -> int:
    require_runtime_settings(config)
    setup_logging(config)
    runner = AgentRunner(config)
    sources = runner.source_infos()
    if not sources:
        print("WARNING: no collectors available — heartbeat will still be sent.")
    print(f"server       : {config.server_url}")
    print(f"agent_id     : {config.agent_id}")
    print(f"hostname     : {config.hostname}")
    print(f"collectors   : {[type(c).__name__ for c in runner.collectors]}")
    print(f"sources      : {[item['source_name'] for item in sources]}")
    network = runner.network_snapshot()
    print(f"network      : {summarize(network)}")

    try:
        response = runner.client.heartbeat(sources, network)
    except AgentHTTPError as exc:
        print(f"FAILED: heartbeat rejected — {exc}", file=sys.stderr)
        return 1
    except AgentTransportError as exc:
        print(f"FAILED: cannot reach platform — {exc}", file=sys.stderr)
        return 1
    print(f"heartbeat    : OK (collector={response.get('collector_id')})")

    if send_test_event:
        try:
            result = runner.client.send_self_test()
        except (AgentHTTPError, AgentTransportError) as exc:
            print(f"FAILED: test event — {exc}", file=sys.stderr)
            return 1
        if result.ok:
            print(
                "test event   : OK "
                f"(accepted={result.accepted}, alerts={result.alerts})"
            )
        else:
            print(
                "FAILED: test event was not persisted "
                f"(written={result.raw_written}/{result.total_lines}, "
                f"failed={result.failed}, quarantined={result.quarantined})",
                file=sys.stderr,
            )
            return 1
    return 0


def cmd_doctor(config: AgentConfig) -> int:
    setup_logging(config)
    print(json.dumps(config.redacted(), ensure_ascii=False, indent=2))
    ok = True

    try:
        config.state_dir.mkdir(parents=True, exist_ok=True)
        probe = config.state_dir / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        print(f"state dir    : OK ({config.state_dir})")
    except OSError as exc:
        ok = False
        print(f"state dir    : FAILED — {exc}", file=sys.stderr)

    runner = AgentRunner(config)
    print(f"collectors   : {[type(c).__name__ for c in runner.collectors]}")
    print(f"sources      : {[item['source_name'] for item in runner.source_infos()]}")
    network = runner.network_snapshot()
    print(f"network      : {summarize(network)}")
    if not runner.collectors:
        ok = False
        print("collectors   : FAILED — nothing to collect on this platform", file=sys.stderr)
    if not config.token:
        print(
            "token        : not set — the agent will enroll automatically "
            "and retry if the platform is unreachable",
            file=sys.stderr,
        )
    else:
        print("token        : configured (enrolled or shared)")

    if config.token:
        try:
            runner.client.heartbeat(runner.source_infos(), network)
            print("platform     : OK")
        except (AgentHTTPError, AgentTransportError) as exc:
            ok = False
            print(f"platform     : FAILED — {exc}", file=sys.stderr)

    return 0 if ok else 1


def _parse_ports(value: str) -> tuple[int, ...]:
    ports: list[int] = []
    for chunk in value.replace(",", " ").split():
        try:
            port = int(chunk)
        except ValueError:
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    return tuple(ports)


def cmd_discover(args: argparse.Namespace) -> int:
    ports = _parse_ports(str(args.ports)) or None
    server = discover_server(
        networks=args.subnet or None,
        ports=ports,
        timeout=max(0.05, float(args.timeout)),
    )
    if server is None:
        print("No SIME platform found on the local network.", file=sys.stderr)
        print(
            "Pass --server http://<server-ip>:8081 or set SIME_SERVER_URL.",
            file=sys.stderr,
        )
        return 1
    if args.print_url:
        print(server.url)
    elif args.json:
        print(json.dumps(server.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"server      : {server.url}")
        print(f"configured  : {'yes' if server.configured else 'no — check SIME_AGENT_TOKEN'}")
        print(f"method      : {server.method}")
        print(f"latency_ms  : {server.latency_ms:.0f}")
    return 0


def cmd_status(config: AgentConfig, *, as_json: bool) -> int:
    from .status import collect_status, status_lines

    status = collect_status(config)
    if as_json:
        print(json.dumps(status, ensure_ascii=False, indent=2))
    else:
        print("\n".join(status_lines(status)))
    return 0


def cmd_ui(config: AgentConfig, args: argparse.Namespace) -> int:
    from .ui import serve

    return serve(
        config,
        port=int(args.port),
        open_browser=not bool(args.no_browser),
        allow_control=bool(args.allow_control),
    )


def cmd_ui_command(args: argparse.Namespace) -> int:
    """Serve the UI, but still show a page when the config is unreadable."""
    from .ui import _serve_config_error

    try:
        config = _config_from_args(args)
    except ConfigError as exc:
        return _serve_config_error(
            str(exc),
            port=int(args.port),
            open_browser=not bool(args.no_browser),
        )
    return cmd_ui(config, args)


def main(argv: list[str] | None = None) -> int:
    # Arabic status labels must not crash a legacy Windows console (cp1252).
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "discover":
        return cmd_discover(args)
    if args.command == "ui":
        # Handled before shared config loading so an unreadable config still
        # produces an explanatory page instead of a console-only error.
        return cmd_ui_command(args)
    try:
        config = _config_from_args(args)
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "run":
            return cmd_run(config, once=bool(args.once))
        if args.command == "test":
            return cmd_test(config, send_test_event=bool(args.send_test_event))
        if args.command == "doctor":
            return cmd_doctor(config)
        if args.command == "status":
            return cmd_status(config, as_json=bool(args.json))
        if args.command == "print-config":
            print(json.dumps(config.redacted(), ensure_ascii=False, indent=2))
            return 0
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nstopped", file=sys.stderr)
        return 130
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
