"""وكيل الجمع SIME — قاعدة مشتركة (بديل مستقل عن وكيل Wazuh).

━━━ ما هذا؟ ━━━

هذه طبقة الجمع الخاصة بمشروع SIME: عميل خفيف قابل للتركيب على أجهزة
Windows وLinux يقرأ السجلات المحلية (Event Log / auth / syslog / journald)
ويرسلها إلى خادم SIME المركزي عبر `POST /ingest/raw`.

يحل محل وكيل Wazuh بالكامل داخل مشروعنا — بلا أي اعتماد على Wazuh:
نفس الوظيفة (جمع + تمييز المصدر + إرسال آمن) لكن بتنفيذنا الخاص.

━━━ البنية ━━━

    sime_agent/
      base.py        ← هذا الملف: المشتركات (الإرسال، دفق، التكرار)
      windows_agent.py  ← يقرأ Windows Event Log (wevtutil/PowerShell)
      linux_agent.py    ← يقرأ auth/syslog/journald/ملفات الخدمات

الوكيل يعمل بنمطين:
    - live: يتابع ذيل الملف (tail -F) ويرسل كل سطر جديد
    - oneshot: يقرأ دفعة حالية (للتشغيل اليدوي/الاختبار)

━━━ سلامة الإرسال ━━━

- إعادة محاولة مع backoff عند فشل الشبكة (دون فقدان — يُخزَّن مؤقتاً).
- تحديد `source_type` و`agent_id` و`agent_name` في كل رسالة — للمصدر
  في اللوحة وصحة المصادر.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterator

import httpx

# ─── واجهة المخرج القياسي ────────────────────────────────────────
_OUTPUT_FIELDS = {
    "source_type": str,
    "source_name": str,
    "source_ip": str | None,
    "source_hostname": str | None,
    "original_format": str,
    "collector_type": str,
}


@dataclass
class AgentConfig:
    """إعدادات الوكيل — قابلة للقراءة من env أو CLI."""

    server_url: str = os.getenv("SIME_SERVER_URL", "http://127.0.0.1:8000")
    source_type: str = "linux"
    source_name: str = "sime-agent"
    source_ip: str | None = None
    source_hostname: str | None = os.getenv("SIME_AGENT_HOSTNAME", socket.gethostname())
    original_format: str = "plain"
    collector_type: str = "sime_agent"
    agent_id: str = os.getenv("SIME_AGENT_ID", f"agent-{socket.gethostname()}")
    token: str | None = os.getenv("SIME_AGENT_TOKEN")
    retry_backoff: float = float(os.getenv("SIME_AGENT_BACKOFF", "2.0"))
    max_retries: int = int(os.getenv("SIME_AGENT_MAX_RETRIES", "3"))
    bulk_size: int = int(os.getenv("SIME_AGENT_BULK", "50"))
    internal_endpoint: str = "/api/v1/ingest/raw"

    def to_ident(self) -> dict:
        """مُعرّف المصدر الذي يظهر في كل رسالة — أساس اللوحة وصحة المصدر."""
        return {
            "agent_id": self.agent_id,
            "agent_name": self.source_name,
            "collector_type": self.collector_type,
        }


class SimeAgentError(Exception):
    """خطأ في الوكيل — يُسجَّل ولا يُمرَّر بصمت."""


async def send_batch(
    config: AgentConfig,
    records: list[dict],
) -> int:
    """يرسل دفعة سجلات إلى خادم SIME مع إعادة محاولة.

    كل سجل يصل بصيغة غلاف raw متوقع من `/ingest/raw`:
        {source_type, line, source_name, source_ip, source_hostname,
         collector_id, collector_type, original_format}

    يُعيد عدد السجلات المقبولة (200). عند فشل جميع المحاولات يرفع
    SimeAgentError — وأعلى منه يتمسك بالسجلات (لا تُحذف).
    """
    headers = {"Content-Type": "application/json"}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"

    last_exc: Exception | None = None
    for attempt in range(config.max_retries):
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                for rec in records:
                    resp = await client.post(
                        f"{config.server_url}{config.internal_endpoint}",
                        json=rec,
                        headers=headers,
                    )
                    if resp.status_code not in (200, 202):
                        raise SimeAgentError(
                            f"server returned {resp.status_code}: {resp.text[:200]}"
                        )
                return len(records)
        except (httpx.HTTPError, SimeAgentError) as exc:
            last_exc = exc
            time.sleep(config.retry_backoff * (attempt + 1))

    raise SimeAgentError(f"فشل إرسال {len(records)} سجل بعد {config.max_retries} محاولات: {last_exc}")


def build_raw_payload(
    line: str,
    config: AgentConfig,
    *,
    source_type: str | None = None,
    hostname: str | None = None,
    ip: str | None = None,
) -> dict:
    """يبني حمولة /ingest/raw من سطر — مع مُعرّف الوكيل.

    يحافظ على السطر كما ورد (raw) — التطبيع يقع خادمياً.
    """
    ident = config.to_ident()
    return {
        "source_type": source_type or config.source_type,
        "line": line,
        "source_name": config.source_name,
        "source_ip": ip or config.source_ip,
        "source_hostname": hostname or config.source_hostname,
        "collector_id": ident["agent_id"],
        "collector_type": ident["collector_type"],
        "original_format": config.original_format,
    }


def line_generator(path: str, *, follow: bool = False) -> Iterator[str]:
    """مولّد سطور ملف — يقرأ موجوداً ثم يتبع الجديد إن follow.

    يُستخدم لقراءة ملفات السجلات (auth.log, app.log, ...) بدون الاعتماد
    على tail الخارجي — تنفيذ مستقل بالكامل.
    """
    if not os.path.exists(path):
        raise SimeAgentError(f"ملف السجلات غير موجود: {path}")

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        # اقرأ أولاً ما هو موجود (إن لم نرِده مسبقاً)
        for line in f:
            yield line.rstrip("\n")
        if not follow:
            return
        # متابعة الذيل: بعد آخر موضع
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                yield line.rstrip("\n")
            else:
                f.seek(0, os.SEEK_CUR)
                time.sleep(0.5)


def tail_since(path: str, last_offset: int = 0) -> Iterator[tuple[str, int]]:
    """يرجع سطوراً جديدة منذ offset معيداً (سطر, offset_جديد)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        f.seek(last_offset)
        while True:
            line = f.readline()
            if not line:
                return
            yield line.rstrip("\n"), f.tell()
