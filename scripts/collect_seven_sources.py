"""جمع أحدث السجلات من المصادر الأساسية وتشغيل خط المعالجة.

الغرض التشغيلي: إثبات أن المنصة **تستقبل فعلاً** من العائلات التسع
(Windows, Linux, Network Device, Firewall, Web Server, Application,
DNS, DHCP, VPN) وتُنتج أحداثاً موحّدة وتنبيهات — لا أن تعرض لوحة فارغة.

طرق التشغيل:

    python scripts/collect_seven_sources.py                       # عيّنات مرجعية
    python scripts/collect_seven_sources.py --from-fixtures       # أحدث أسطر الملفات
    python scripts/collect_seven_sources.py --sources dns,dhcp,vpn
    python scripts/collect_seven_sources.py --loop --interval 30

بيانات الدخول من البيئة (أو الوسائط):
    SOC_ADMIN_USERNAME / SOC_ADMIN_PASSWORD
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "logs"

SOURCE_FILES: dict[str, list[str]] = {
    "windows": ["windows_security.json", "windows_sysmon.json"],
    "linux": ["linux_auth.log", "linux_auditd.log"],
    "network_device": ["cisco_asa.log", "pfsense.log"],
    "firewall": ["fortigate.log", "pfsense.log"],
    "web_server": ["nginx_access.log", "apache_access.log", "nginx_error.log"],
    "application": ["app_json.log"],
    "dns": ["dns_bind.log"],
    "dhcp": ["dhcp_isc.log", "dhcp_kea.log"],
    "vpn": ["vpn_openvpn.log", "vpn_ipsec.log"],
}


def builtin_samples() -> dict[str, list[str]]:
    """عيّنة تعمل حتى لو غابت ملفات fixtures — وكلها من الأشكال الحقيقية."""
    now = datetime.now(timezone.utc).isoformat()
    return {
        "windows": [
            json.dumps({"EventID": 4625, "Computer": "DC01.soc.local", "TargetUserName": "admin", "Source_IP": "192.168.200.188", "Timestamp": now, "Channel": "Security", "LogonType": 3}),
            json.dumps({"EventID": 4624, "Computer": "WIN-SRV01.soc.local", "TargetUserName": "secops", "Source_IP": "192.168.200.122", "Timestamp": now, "Channel": "Security", "LogonType": 10}),
            json.dumps({"EventID": 4720, "Computer": "DC01.soc.local", "SamAccountName": "backdoor_user", "SubjectUserName": "admin", "Timestamp": now, "Channel": "Security"}),
        ],
        "linux": [
            "sshd[4102]: Failed password for invalid user admin from 192.168.200.199 port 49152 ssh2",
            "sshd[4105]: Accepted password for secops from 192.168.200.10 port 41234 ssh2",
            "sudo: operator : TTY=pts/0 ; PWD=/etc/nginx ; USER=root ; COMMAND=/bin/systemctl restart nginx",
        ],
        "network_device": [
            "%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/0, changed state to up",
            "%SEC-6-IPACCESSLOGP: list ACL_INBOUND denied tcp 192.168.200.150(44321) -> 192.168.200.1(22)",
        ],
        "firewall": [
            'devname="FW-CORE01" logid="0000000013" type="traffic" action="deny" srcip=192.168.200.188 srcport=44123 dstip=192.168.200.122 dstport=445 dstintf="internal" proto=6 policyid=101',
            'devname="FW-CORE01" type="event" subtype="system" user="admin" action="login" status="failed" srcip=192.168.200.199',
        ],
        "web_server": [
            '192.168.200.199 - - [25/Nov/2026:21:05:01 +0000] "GET /api/v1/users?id=1\' UNION SELECT username,password FROM users-- HTTP/1.1" 403 350 "-" "sqlmap/1.7"',
            '192.168.200.199 - - [25/Nov/2026:21:05:02 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 403 280 "-" "Mozilla/5.0"',
        ],
        "application": [
            json.dumps({"timestamp": now, "level": "INFO", "logger": "soc.platform", "message": "User session started successfully", "user": "secops", "ip": "192.168.200.122", "app": "soc-portal", "service": "auth-service", "status": "success", "event": "user_login"}),
            json.dumps({"timestamp": now, "level": "ERROR", "logger": "soc.ingestion", "message": "Buffer overflow attempt caught in header parser", "user": "unknown", "ip": "192.168.200.210", "app": "soc-collector", "service": "syslog-listener", "status": "failure", "event": "exploit_blocked"}),
        ],
        "dns": [
            '25-Nov-2026 21:05:00.123 client 192.168.101.50#53211 (example.com): query: example.com IN A + (192.168.101.1)',
            '25-Nov-2026 21:05:01.200 client 192.168.101.50#53212 (bad.example): query failed (SERVFAIL) resolving \'bad.example/A/IN\': 8.8.8.8#53',
            '25-Nov-2026 21:05:03.400 client 192.168.101.52#53644 (missing.soc.local): query failed (NXDOMAIN) resolving \'missing.soc.local/A/IN\'',
        ],
        "dhcp": [
            "Nov 25 21:05:00 dhcpd[1234]: DHCPDISCOVER from 00:11:22:33:44:55 via eth0",
            "Nov 25 21:05:01 dhcpd[1234]: DHCPACK on 192.168.101.50 to 00:11:22:33:44:55 via eth0",
            "Nov 25 21:05:02 dhcpd[1234]: DHCPNAK on 192.168.101.77 to 00:11:22:33:44:66 via eth0",
        ],
        "vpn": [
            "Nov 25 21:05:00 vpn01 openvpn[1234]: 10.0.0.5:52344 peer connection established",
            "Nov 25 21:05:01 vpn01 openvpn[1234]: 10.0.0.6:52345 AUTH_FAILED",
            "Nov 25 21:05:00 vpn01 charon[200]: 10[IKE]: IKE_SA established between 192.168.101.10 and 192.168.101.1",
            "Nov 25 21:05:01 vpn01 charon[200]: 11[IKE]: IKE_SA failed, no proposal chosen",
        ],
    }


def _tail(path: Path, limit: int) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [line for line in lines[-limit:] if line.strip()]


def fixtures_for(source: str, limit: int) -> list[str]:
    lines: list[str] = []
    for name in SOURCE_FILES[source]:
        candidate = FIXTURES / name
        if candidate.is_file():
            lines.extend(_tail(candidate, limit))
    return lines or builtin_samples()[source]


def login(client: httpx.Client, username: str, password: str) -> dict[str, str]:
    response = client.post("/auth/login", json={"username": username, "password": password})
    if response.status_code != 200:
        raise SystemExit(
            f"فشل الدخول ({response.status_code}): {response.text}\n"
            "تحقق من admin أو مرّر --username/--password أو SOC_ADMIN_*."
        )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def collect_once(
    client: httpx.Client,
    headers: dict[str, str],
    *,
    from_fixtures: bool,
    lines_per_source: int,
    selected_sources: list[str] | None = None,
) -> bool:
    samples = builtin_samples()
    ok = True
    sources = selected_sources or list(SOURCE_FILES)
    print(f"\n{'المصدر':<18}{'أُرسل':<8}{'خام':<8}{'أحداث':<8}{'حجر':<8}{'تنبيهات':<8}")
    print("-" * 64)
    for source in sources:
        lines = (
            fixtures_for(source, lines_per_source)
            if from_fixtures
            else samples[source]
        )
        response = client.post(
            "/ingest/raw/batch",
            headers=headers,
            json={
                "source_type": source,
                "lines": lines,
                "collector_id": f"sime-demo-{source}",
                "source_hostname": f"{source}.collector.local",
            },
        )
        if response.status_code != 200:
            ok = False
            print(f"{source:<18}فشل: {response.status_code} {response.text[:120]}")
            continue
        data = response.json()
        print(
            f"{source:<18}{data.get('total_lines', 0):<8}"
            f"{data.get('raw_written', 0):<8}{data.get('event_written', 0):<8}"
            f"{data.get('quarantined', 0):<8}{data.get('alerts', 0):<8}"
        )

    pipeline = client.post("/ingest/pipeline/run", headers=headers)
    if pipeline.status_code != 200:
        ok = False
        print(f"\nخط المعالجة: فشل {pipeline.status_code} — {pipeline.text[:200]}")
    else:
        stats = pipeline.json()
        print(
            "\nخط المعالجة: "
            f"scanned={stats.get('scanned')} valid={stats.get('valid')} "
            f"invalid={stats.get('invalid')} alerts={stats.get('alerts')}"
        )

    events = client.get("/events/recent", headers=headers, params={"limit": 5})
    if events.status_code == 200:
        payload = events.json()
        items = payload.get("items", payload if isinstance(payload, list) else [])
        print(f"أحدث الأحداث: {len(items)}")
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="جمع المصادر الأساسية وتشغيل خط المعالجة")
    parser.add_argument("--base-url", default=os.getenv("SOC_API_URL", "http://localhost:8000/api/v1"))
    parser.add_argument("--username", default=os.getenv("SOC_ADMIN_USERNAME", "admin"))
    parser.add_argument("--password", default=os.getenv("SOC_ADMIN_PASSWORD"))
    parser.add_argument("--from-fixtures", action="store_true", help="اقرأ أحدث أسطر الملفات المرجعية")
    parser.add_argument("--lines", type=int, default=10, help="عدد الأسطر لكل ملف مرجعي")
    parser.add_argument(
        "--sources",
        default="",
        help="قائمة مفصولة بفواصل: dns,dhcp,vpn أو أي عائلة أخرى",
    )
    parser.add_argument("--loop", action="store_true", help="شغّل دورياً كمجمِّع حي")
    parser.add_argument("--interval", type=float, default=60.0)
    args = parser.parse_args()

    selected_sources = [item.strip() for item in args.sources.split(",") if item.strip()]
    unknown = [item for item in selected_sources if item not in SOURCE_FILES]
    if unknown:
        parser.error(f"مصادر غير معروفة: {', '.join(unknown)} — المتاح: {', '.join(SOURCE_FILES)}")

    if not args.password:
        parser.error("مرّر --password أو اضبط SOC_ADMIN_PASSWORD — لا تُودَع كلمة السر في المستودع.")

    with httpx.Client(base_url=args.base_url, timeout=120.0) as client:
        try:
            health = client.get("/system/health/live")
            health.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            print(f"الـ API غير متاح على {args.base_url}: {exc}", file=sys.stderr)
            return 2

        headers = login(client, args.username, args.password)
        print(f"تم الدخول إلى {args.base_url}")

        if not args.loop:
            return (
                0
                if collect_once(
                    client,
                    headers,
                    from_fixtures=args.from_fixtures,
                    lines_per_source=args.lines,
                    selected_sources=selected_sources or None,
                )
                else 1
            )

        print(f"وضع المجمِّع الحي — كل {args.interval} ثانية. Ctrl+C للإيقاف.")
        while True:
            collect_once(
                client,
                headers,
                from_fixtures=args.from_fixtures,
                lines_per_source=args.lines,
                selected_sources=selected_sources or None,
            )
            time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
