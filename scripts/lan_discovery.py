"""اكتشاف فعلي لأجهزة الشبكة المحلية ومنافذها المفتوحة.

يُشغَّل من مضيف المنصة (صلاحيات المسؤول مستحسنة عند استخدام --icmp):

    python scripts/lan_discovery.py --cidr 192.168.200.0/23
    python scripts/lan_discovery.py --cidr 192.168.200.0/23 --icmp
    python scripts/lan_discovery.py --cidr 192.168.200.0/23 --json > scan.json

الفحص للقراءة فقط: TCP connect + ping اختياري، بلا تسجيل دخول أو كتابة.
لكل جهاز يطبع طريقة الجمع الصحيحة: تثبيت وكيل SIME، أو ضبطه ليرسل Syslog
إلى المنصة (لأن أجهزة الشبكة ترسل ولا تستمع على 514/601).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.modules.discovery import scanner  # noqa: E402


def _parse_ports(value: str | None) -> list[int] | None:
    if not value:
        return None
    ports: list[int] = []
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(chunk))
    return ports or None


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cidr",
        default=None,
        help="النطاق (افتراضي: SIME_SCAN_CIDR أو /24 حول عنوان الخروج).",
    )
    parser.add_argument("--ports", default=None, help="مثال: 22,23,80,443 أو 1-1024")
    parser.add_argument("--timeout", type=float, default=0.6)
    parser.add_argument("--concurrency", type=int, default=256)
    parser.add_argument("--max-hosts", type=int, default=1024)
    parser.add_argument("--icmp", action="store_true", help="أضف ping لالتقاط المضيفين الصامتين.")
    parser.add_argument("--no-names", action="store_true", help="لا تُحلّل أسماء المضيفين.")
    parser.add_argument("--syslog-ip", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    cidr = args.cidr or scanner.default_cidr()
    ports = _parse_ports(args.ports)
    syslog_ip = args.syslog_ip
    if not syslog_ip:
        import ipaddress

        try:
            first_host = str(next(iter(ipaddress.ip_network(cidr, strict=False).hosts())))
        except (ValueError, StopIteration):
            first_host = "8.8.8.8"
        syslog_ip = scanner.detect_local_ip(first_host)

    report = scanner.scan_network_sync(
        cidr,
        ports=ports,
        timeout=args.timeout,
        concurrency=args.concurrency,
        include_icmp=args.icmp,
        resolve_names=not args.no_names,
        max_hosts=args.max_hosts,
        syslog_ip=syslog_ip,
    )

    if args.json:
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
        return 0

    print(f"النطاق      : {report.cidr}")
    print(f"أجهزة مفحوصة: {report.scanned_hosts}")
    print(f"أجهزة حيّة  : {len(report.hosts)}")
    print(f"منافذ مفتوحة: {report.open_ports_total}")
    print(f"المدة       : {report.duration_ms} ms")
    print(f"استقبال السجلات (Syslog): {syslog_ip}:514/UDP أو 601/TCP")
    if report.truncated:
        print("تحذير: تم اقتصاص النطاق عند max-hosts؛ ارفع --max-hosts لفحصه كاملاً.")
    print("")
    if not report.hosts:
        print("لم يُعثر على أي جهاز يستجيب. جرّب --icmp أو تحقق من الشبكة.")
        return 0

    header = f"{'IP':<16} {'HOSTNAME':<24} {'TYPE':<16} {'METHOD':<26} PORTS"
    print(header)
    print("-" * len(header))
    for host in report.hosts:
        print(
            f"{host.ip:<16} {(host.hostname or '-'):<24} {host.device_type:<16} "
            f"{host.collection_method:<26} {','.join(str(p) for p in host.open_ports) or '-'}"
        )
    print("")
    collectible = [h for h in report.hosts if h.source_type in {"network_device", "firewall"}]
    if collectible:
        print("خطوات جمع أجهزة الشبكة (push):")
        for host in collectible:
            print(f"  - {host.ip} ({host.device_type}): اضبطه ليرسل Syslog إلى {syslog_ip}:514")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
