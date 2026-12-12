"""وكيل جمع Linux — SIME (بديل وكيل Wazuh على Linux).

━━━ المصادر التي يجمعها ━━━

- /var/log/auth.log أو secure: المصادقة (SSH, sudo, PAM, login)
- /var/log/syslog أو messages: نظام عام (kernel, cron, daemon)
- journald: عبر journalctl (سجلات الخدمات عند الطلب)
- ملفات خدمة مخصصة: nginx, apache2, postgres, etc.

كل سطر يُرسل إلى /api/v1/ingest/raw مع source_type محدد:
    - linux_auth   لسجلات المصادقة
    - linux_syslog لسجلات النظام العامة
    - linux_service لخدمة مختارة (nginx, postgres, ...)

━━━ التشغيل ━━━

    python -m sime_agent.linux_agent --follow          # يتابع auth+syslog
    python -m sime_agent.linux_agent --oneshot         # يقرأ مرة واحدة
    python -m sime_agent.linux_agent --service nginx    # سجلات خدمة معينة

يقرأ المسارات الافتراضية التي توجد فعلاً على النظام فقط — لا يفتعل
مصادر غير موجودة.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
from typing import Iterator

from .base import (
    AgentConfig,
    SimeAgentError,
    build_raw_payload,
    line_generator,
    send_batch,
)

# مسارات قياسية لكل توزيعة — نتحقق من وجودها فعلياً
_CANDIDATE_AUTH = ["/var/log/auth.log", "/var/log/secure"]
_CANDIDATE_SYSLOG = ["/var/log/syslog", "/var/log/messages"]

# سجلات الخدمات الشائعة — مساراتها عند وجودها
_SERVICE_PATHS = {
    "nginx": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
    "apache2": ["/var/log/apache2/access.log", "/var/log/apache2/error.log"],
    "postgres": ["/var/log/postgresql/postgresql.log"],
    "mysql": ["/var/log/mysql/error.log", "/var/log/mysql/mysql.log"],
    "app": ["/var/log/app.log"],
}


def _first_existing(paths: list[str]) -> str | None:
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def _collect_from_file(
    config: AgentConfig,
    path: str,
    source_type: str,
    *,
    follow: bool,
) -> list[dict]:
    """يجمع سطور ملف — يرجع حمولات جاهزة للإرسال."""
    payloads: list[dict] = []
    try:
        gen = line_generator(path, follow=False)
        for line in gen:
            if line.strip():
                payloads.append(
                    build_raw_payload(line, config, source_type=source_type)
                )
    except SimeAgentError as exc:
        # ملاحظات (لا تسقط الكل): ملف غائب لا يوقف الوكيل
        print(f"[SIME] skip {path}: {exc}")
    return payloads


def _journalctl_lines(
    unit: str | None = None,
    since: str | None = None,
) -> list[str]:
    """يجلب سطور journalctl — بلا تثبيت أدوات إضافية.

    unit معين (service) أو الكل. عند فشل journalctl نعود فارغين (بعض
    التوزيعات بلا systemd).
    """
    cmd = ["journalctl", "--no-pager", "-o", "short-iso"]
    if unit:
        cmd += ["-u", unit]
    if since:
        cmd += ["--since", since]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=20, check=False
        )
        if result.returncode != 0:
            return []
        return [l for l in result.stdout.splitlines() if l.strip()]
    except (FileNotFoundError, subprocess.SubprocessError):
        return []


async def _run(config: AgentConfig, *, follow: bool, service: str | None = None) -> None:
    """حلقة الجمع الرئيسية — تجمع الخطر وترسل، بلا فقدان عند انقطاع."""
    # تحديد المسارات والأنواع المتاحة فعلياً
    jobs: list[tuple[str, str]] = []  # (path, source_type)

    auth_path = _first_existing(_CANDIDATE_AUTH)
    if auth_path:
        jobs.append((auth_path, "linux_auth"))
    syslog_path = _first_existing(_CANDIDATE_SYSLOG)
    if syslog_path:
        jobs.append((syslog_path, "linux_syslog"))

    # خدمة محددة
    if service:
        for p in _SERVICE_PATHS.get(service, [service]):
            if os.path.exists(p):
                jobs.append((p, "linux_service"))

    # journalctl عند الطلب أو كجزء من السجل العام
    if not jobs:
        lines = _journalctl_lines(unit=service)
        if lines:
            config.source_type = "linux_syslog"
            batch = [
                build_raw_payload(l, config, source_type="linux_syslog")
                for l in lines
            ]
            await send_batch(config, batch)
            print(f"[SIME] sent {len(batch)} journald lines")
        else:
            print("[SIME] لا مصادر Linux متاحة — تحقق من المسارات")
        return

    print(f"[SIME] collector sources: {jobs}")

    while True:
        all_payloads: list[dict] = []
        for path, stype in jobs:
            all_payloads.extend(
                _collect_from_file(config, path, stype, follow=False)
            )

        if all_payloads:
            try:
                sent = await send_batch(config, all_payloads[: config.bulk_size])
                print(f"[SIME] sent {sent} events")
            except SimeAgentError as exc:
                print(f"[SIME] ERROR: {exc} — سيُعاد المحاولة")

        if not follow:
            return
        await asyncio.sleep(5)


def main() -> None:
    parser = argparse.ArgumentParser(description="SIME Linux collector agent")
    parser.add_argument("--follow", action="store_true", help="متابعة مستمرة")
    parser.add_argument("--oneshot", action="store_true", help="جمع لمرة واحدة")
    parser.add_argument("--service", default=None, help="اسم خدمة (nginx, postgres, ...)")
    parser.add_argument("--server", default=os.getenv("SIME_SERVER_URL", "http://127.0.0.1:8000"))
    args = parser.parse_args()

    config = AgentConfig(
        server_url=args.server,
        source_type="linux",
        source_name="linux-agent",
    )

    try:
        asyncio.run(_run(config, follow=args.follow, service=args.service))
    except KeyboardInterrupt:
        print("\n[SIME] collector stopped")


if __name__ == "__main__":
    main()
