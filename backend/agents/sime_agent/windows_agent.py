"""وكيل جمع Windows — SIME (بديل وكيل Wazuh على Windows).

━━━ المصادر ━━━

يقرأ Windows Event Log عبر الأدوات الأصلية بلا تبعيات خارجية:
    - Security     (4624/4625/4672/4720/... أحداث دخول وسياسات)
    - System       (أحداث الخدمات والنظام)
    - Application  (أخطاء تطبيقات)
    - قنوات مخصصة (تعليمات/تشغيل عبر wevtutil)

كل حدث يحمّل EventID والوقت والمستخدم والمصدر ثم يُرسل إلى
`/api/v1/ingest/raw` بصيغة raw مع source_type=windows.

━━━ التشغيل ━━━

    python -m sime_agent.windows_agent --last-hours 1      # آخر ساعة
    python -m sime_agent.windows_agent --channels Security System

يستعمل PowerShell (متاح على كل Windows حديث) وإن تعذر فـ wevtutil.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from .base import AgentConfig, SimeAgentError, build_raw_payload, send_batch

# ─── أحداث أمنية ذات أولوية (مثل فهرس Wazuh) ────────────────────
_PRIORITY_EVENT_IDS = {
    4624, 4625, 4634, 4648, 4672, 4719, 4720, 4722, 4723, 4724,
    4725, 4726, 4732, 4733, 4740, 4767, 4768, 4769, 4776, 1102,
    7036, 7045, 6005, 6006,
}


def _powershell_query(channel: str, hours: int) -> list[dict]:
    """يجلب أحداث قناة عبر PowerShell — يرجع قائمة سجلات خام (قاموس).

    يستخدم Get-WinEvent مع خرج XML موثوق (لا جدول يتحول) لنحلل الحقول.
    """
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        f"$since=(Get-Date).AddHours(-{int(hours)}); "
        f"Get-WinEvent -FilterHashtable @{{LogName='{channel}';StartTime=$since}} "
        "-MaxEvents 5000 | ForEach-Object { "
        "$_.ToXml() } "
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        raise SimeAgentError(f"PowerShell غير متاح: {exc}")

    if result.returncode != 0:
        return []

    # ToXml يعيد رزمة <Events> — نحلل كل <Event>
    try:
        root = ET.fromstring(result.stdout) if result.stdout.strip() else None
    except ET.ParseError:
        return []

    if root is None:
        return []

    records: list[dict] = []
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for ev in root.findall("e:Event", ns):
        rec: dict = {}
        sys_el = ev.find("e:System", ns)
        if sys_el is not None:
            _t = sys_el.findtext("e:EventID", "", ns)
            rec["EventID"] = _t.split("-")[0] if _t else ""
            rec["Channel"] = sys_el.findtext("e:Channel", "", ns)
            rec["Computer"] = sys_el.findtext("e:Computer", "", ns)
            rec["Provider"] = sys_el.findtext("e:Provider/@Name", "", ns)
            t_raw = sys_el.findtext("e:TimeCreated/@SystemTime", "", ns)
            rec["Timestamp"] = t_raw

            # مستخدم/Machine من Security
            data_el = ev.find("e:EventData", ns)
            fields: dict[str, str] = {}
            if data_el is not None:
                for d in data_el.findall("e:Data", ns):
                    name = d.get("Name") or f"Data{len(fields)}"
                    fields[name] = d.text or ""
            rec["Data"] = fields
        records.append(rec)
    return records


def _wevtutil_query(channel: str, hours: int) -> list[dict]:
    """Fallback عبر wevtutil (أنظمة بلا PowerShell كامل)."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")
    try:
        result = subprocess.run(
            ["wevtutil", "qe", channel, "/q:Event[System[TimeCreated[@SystemTime>='"
             f"{since}"
             "']]]",
             "/f:xml", "/c:5000"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return []
    if result.returncode != 0 or not result.stdout.strip():
        return []
    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError:
        return []

    # شكل wevtutil: <Event ...><System>...</System></Event> مباشرة (بلا wrapper)
    records = []
    for ev in root.iter("Event"):
        sid = ev.find("System/EventID")
        rec = {
            "EventID": sid.text.split("-")[0] if sid is not None and sid.text else "",
            "Channel": (ev.findtext("System/Channel") or ""),
            "Computer": (ev.findtext("System/Computer") or ""),
            "Timestamp": (ev.findtext("System/TimeCreated/@SystemTime") or ""),
            "Data": {},
        }
        records.append(rec)
    return records


def _to_raw_lines(records: list[dict]) -> list[str]:
    """يحوّل سجلات XML إلى سطور نصية ترسل كـ raw — بتنسيق مقروء ومحفوظ."""
    lines: list[str] = []
    for r in records:
        eid = r["EventID"]
        data = r.get("Data", {})
        target_user = data.get("TargetUserName") or data.get("SubjectUserName") or ""
        src_ip = data.get("IpAddress") or data.get("SourceIp") or ""
        lines.append(
            f"[{r.get('Timestamp','')}] EventID={eid} Channel={r.get('Channel','')} "
            f"Computer={r.get('Computer','')} User={target_user} SourceIP={src_ip}"
        )
    return lines


async def _run(config: AgentConfig, *, channels: list[str], hours: int) -> None:
    for channel in channels:
        try:
            records = _powershell_query(channel, hours)
        except SimeAgentError:
            records = _wevtutil_query(channel, hours)

        lines = _to_raw_lines(records)
        if not lines:
            print(f"[SIME] لا أحداث في {channel} خلال آخر {hours} ساعة")
            continue

        batch = [
            build_raw_payload(l, config, source_type="windows", hostname=config.source_hostname)
            for l in lines
        ]
        try:
            sent = await send_batch(config, batch)
            print(f"[SIME] Windows {channel}: أُرسل {sent} حدث")
        except SimeAgentError as exc:
            print(f"[SIME] ERROR {channel}: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="SIME Windows collector agent")
    parser.add_argument("--channels", nargs="+", default=["Security", "System", "Application"],
                        help="قنوات Event Log")
    parser.add_argument("--last-hours", type=int, default=1)
    parser.add_argument("--server", default=os.getenv("SIME_SERVER_URL", "http://127.0.0.1:8000"))
    args = parser.parse_args()

    config = AgentConfig(
        server_url=args.server,
        source_type="windows",
        source_name="windows-agent",
    )

    try:
        asyncio.run(_run(config, channels=args.channels, hours=args.last_hours))
    except KeyboardInterrupt:
        print("\n[SIME] collector stopped")


if __name__ == "__main__":
    main()
