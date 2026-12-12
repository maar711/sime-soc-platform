"""وكلاء جمع SIME — بديل مستقل عن Wazuh Agent.

الوكلاء:
- windows_agent: قراءة Windows Event Log وإرساله إلى /ingest/raw
- linux_agent:   قراءة auth/syslog/journald/ملفات الخدمات وإرساله

كل وكيل يحدد هويته (agent_id/source_type) ويرسل سطوراً خاماً تُطبَّع
خادمياً — فيمثل المصدر في اللوحة وصحة المصادر تماماً كعميل Wazuh.
"""

from .base import (
    AgentConfig,
    SimeAgentError,
    build_raw_payload,
    line_generator,
    send_batch,
)

__all__ = [
    "AgentConfig",
    "SimeAgentError",
    "build_raw_payload",
    "line_generator",
    "send_batch",
]
