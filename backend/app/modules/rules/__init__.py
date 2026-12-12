"""محرك القواعد وتوليد التنبيه الأوّلي.

المسؤولية: قياس كل حدث موحّد على مجموعة قواعد كشف، وعند التطابق يُنشئ
تنبيهًا في `alerts_state` (PostgreSQL) ويُفهرس في `soc-alerts-*`.

التنبيه الأوّلي = ناتج مطابقة قاعدة مباشرة على حدث واحد أو نافذة تكرار —
بلا ربط مصادر ولا استنتاج (تلك مسؤولية المشروعين 2 و3).
"""

from __future__ import annotations

from typing import Any

from app.core.logging import get_logger

logger = get_logger(__name__)

# ─── قاعدة تعريفية داخل الرمز (تُقرأ من `rules/*.json` مستقبلاً) ──────
# أبقيها قابلة للتوسعة: كل قاعدة تحمل شرط مطابقة (بحث بالحقول النصية/الخ).
DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "id": "100008",
        "name": "DNS Resolution Failure",
        "level": 7,
        "severity": "medium",
        "match": {"event.action": ["dns_resolution_failed"]},
        "dedup_window_sec": 3600,
        # A single DNS failure is normal. Only a burst on one resolver is
        # worth an initial alert.
        "threshold": 20,
        "window_sec": 120,
        "title": "فشل تحليل DNS",
        "description": "فشل حل اسم نطاق أو فشل استجابة DNS.",
    },
    {
        "id": "100009",
        "name": "DHCP Assignment Failure",
        "level": 8,
        "severity": "high",
        "match": {"event.action": ["dhcp_assignment_failed"]},
        "dedup_window_sec": 3600,
        "threshold": 5,
        "window_sec": 300,
        "title": "فشل تخصيص عنوان DHCP",
        "description": "تم رفض تخصيص DHCP أو وصل DECLINE أو NAK.",
    },
    {
        "id": "100010",
        "name": "VPN Authentication Failure",
        "level": 9,
        "severity": "high",
        "match": {"event.action": ["vpn_session_failed"]},
        "dedup_window_sec": 3600,
        "threshold": 5,
        "window_sec": 300,
        "title": "فشل جلسة VPN",
        "description": "تم رفض مصادقة VPN أو انقطع الجلسة بصورة غير طبيعية.",
    },
    {
        "id": "100001",
        "name": "Brute Force SSH — تكرار فشل دخول",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Credential Access"], "technique": ["T1110"]},
        "match": {
            "event.action": ["authentication_failure"],
            "collector.source_type": ["linux", "network_device"],
        },
        "dedup_window_sec": 3600,
        "threshold": 5,
        "window_sec": 300,
        "title": "محاولة تخمين كلمة سر SSH",
        "description": "فشل متكرر في تسجيل الدخول عبر SSH من مصدر واحد.",
    },
    {
        "id": "100002",
        "name": "Brute Force Logon — Windows",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Credential Access"], "technique": ["T1110"]},
        "match": {
            "event.action": ["authentication_failure", "logon_failed"],
            "collector.source_type": ["windows"],
        },
        "dedup_window_sec": 3600,
        "threshold": 5,
        "window_sec": 300,
        "title": "محاولة تخمين كلمة سر Windows",
        "description": "فشل متكرر في تسجيل الدخول عبر Windows.",
    },
    {
        "id": "100003",
        "name": "Firewall Deny — حجب متكرر",
        "level": 7,
        "severity": "medium",
        "match": {
            "event.action": ["firewall_deny", "firewall_rule"],
        },
        "dedup_window_sec": 3600,
        # Internet background noise produces isolated denies constantly.
        # Twenty blocked attempts from the same source is the signal.
        "threshold": 20,
        "window_sec": 300,
        "title": "رفض جدار الحماية",
        "description": "حجب متكرر من جدار الحماية لاتصال ما.",
    },
    {
        "id": "100004",
        "name": "SQL Injection — محاولة",
        "level": 10,
        "severity": "critical",
        "mitre": {"tactic": ["Initial Access"], "technique": ["T1190"]},
        "match": {
            "event.action": ["sqli_attempt", "http_sqli_attempt"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة حقن SQL",
        "description": "محاولة حقن SQL في طلب ويب.",
    },
    {
        "id": "100005",
        "name": "XSS — محاولة",
        "level": 9,
        "severity": "high",
        "mitre": {"tactic": ["Initial Access"], "technique": ["T1189"]},
        "match": {
            "event.action": ["xss_attempt", "http_xss_attempt"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة تنفيذ سكربتات (XSS)",
        "description": "محاولة إدخال سكربت عبر طلب ويب.",
    },
    {
        "id": "100011",
        "name": "File Integrity — Modification",
        "level": 6,
        "severity": "medium",
        "mitre": {"tactic": ["Persistence", "Defense Evasion"], "technique": ["T1565.001"]},
        "match": {"event.action": ["file_modified"]},
        "dedup_window_sec": 3600,
        "threshold": 3,
        "window_sec": 300,
        "title": "تعديل ملف خاضع للمراقبة",
        "description": "تغيّر ملف في مسار مراقَب بنظام سلامة الملفات (FIM).",
    },
    {
        "id": "100012",
        "name": "File Integrity — Deletion",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Defense Evasion"], "technique": ["T1070.004"]},
        "match": {"event.action": ["file_deleted"]},
        "dedup_window_sec": 3600,
        "title": "حذف ملف خاضع للمراقبة",
        "description": "حُذف ملف من مسار مراقَب بنظام سلامة الملفات (FIM).",
    },
]

# Wazuh already evaluated its own rules before writing the archive record. A
# detection at this level or above becomes a platform alert unless a local
# platform rule already matched the same event.
WAZUH_DETECTION_MIN_LEVEL = 7


def _get_nested(doc: dict[str, Any], path: str) -> Any:
    """قراءة مسار منقوط من الحدث الموحّد."""
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _matches_rule(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    """هل يطابق الحدث شروط القاعدة؟ شروط match كلها منطق AND."""

    match = rule.get("match", {})
    for field, expected in match.items():
        value = _get_nested(event, field)
        if isinstance(expected, list):
            # أعطى قوائم — نطابق أي قيمة
            if isinstance(value, list):
                if not set(value) & set(expected):
                    return False
            elif value not in expected:
                return False
        else:
            if isinstance(value, str):
                if value != expected:
                    return False
            else:
                if value != expected:
                    return False
    return True


def _level_severity(level: int) -> str:
    if level <= 3:
        return "info"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"


def _rule_groups(rule: dict[str, Any]) -> list[str]:
    """Return Wazuh groups whether the archive encodes them as text or a list."""
    raw = rule.get("groups")
    if raw is None:
        raw = rule.get("group")
    if isinstance(raw, str):
        return [item.strip() for item in raw.split(",") if item.strip()]
    if isinstance(raw, (list, tuple, set)):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def wazuh_detection_rule(
    event: dict[str, Any],
    *,
    min_level: int = WAZUH_DETECTION_MIN_LEVEL,
    suppress_rule_ids: frozenset[str] | None = None,
    suppress_groups: frozenset[str] | None = None,
    allowed_rule_ids: frozenset[str] | None = None,
    allowed_groups: frozenset[str] | None = None,
) -> dict[str, Any] | None:
    """Turn a Wazuh rule match into a platform rule when it is worth alerting.

    Wazuh's built-in ruleset contains many level 7+ rules that are routine in
    normal operations (SCA checks, inventory changes, generic FIM, package
    updates). Promoting every one of them is the largest source of false
    positives in a Wazuh-backed SOC. The optional allow and suppress sets make
    the promotion decision explicit and auditable:

    * An explicitly allowed rule or group always wins, even below the level.
    * Otherwise the rule must meet ``min_level`` and must not be suppressed.
    * If an allowlist is configured, only allowlisted rules are promoted.
    """

    rule = event.get("rule")
    if not isinstance(rule, dict) or rule.get("source_engine") != "wazuh":
        return None
    raw_level = rule.get("level")
    if raw_level is None:
        return None
    try:
        level = int(raw_level)
    except (TypeError, ValueError):
        return None
    rule_id = str(rule.get("id") or "").strip()
    if not rule_id:
        return None

    groups = _rule_groups(rule)
    group_set = {group.casefold() for group in groups}
    allowed_ids = {str(item).strip() for item in (allowed_rule_ids or ()) if str(item).strip()}
    allowed_set = {item.casefold() for item in (allowed_groups or ())}
    suppressed_ids = {str(item).strip() for item in (suppress_rule_ids or ()) if str(item).strip()}
    suppressed_set = {item.casefold() for item in (suppress_groups or ())}

    explicitly_allowed = rule_id in allowed_ids or bool(group_set & allowed_set)
    has_allowlist = bool(allowed_ids or allowed_set)
    if has_allowlist and not explicitly_allowed:
        return None
    if not explicitly_allowed:
        if level < min_level:
            return None
        if rule_id in suppressed_ids or bool(group_set & suppressed_set):
            return None

    name = str(rule.get("name") or rule.get("description") or "").strip()
    title = name or f"Wazuh detection {rule_id}"
    tags = ["wazuh"]
    tags.extend(groups)
    return {
        "id": rule_id,
        "name": title[:255],
        "level": max(1, min(15, level)),
        "severity": _level_severity(level),
        "mitre": rule.get("mitre") or {},
        "compliance": rule.get("compliance") or {},
        "match": {},
        "dedup_window_sec": 3600,
        "title": title[:255],
        "description": str(rule.get("description") or "").strip() or title[:255],
        "tags": tags,
        "source_engine": "wazuh",
    }


def _compute_risk_score(level: int, severity: str) -> int:
    """درجة خطر بسيطة من مستوى القاعدة — clamp إلى 0-100."""
    base = min(level, 15) / 15  # 0..1
    sev_weight = {
        "critical": 1.0,
        "high": 0.8,
        "medium": 0.6,
        "low": 0.4,
        "info": 0.2,
    }.get(severity, 0.5)
    return max(0, min(100, round(base * sev_weight * 100)))


def evaluate_rules(event: dict[str, Any]) -> list[dict[str, Any]]:
    """يقيّم حدثاً موحّداً على كل القواعد ويعيد المطابقات.

    يُعيد قائمة قواعد مطابقة كاملة (قواعد كائنات). عند التطابق الذي يهمنا
    في خط الأنابيب نأخذ الأعلى مستوى.
    """
    matches: list[dict[str, Any]] = []
    for rule in DEFAULT_RULES:
        if _matches_rule(event, rule):
            matches.append(rule)
    wazuh_rule = wazuh_detection_rule(event)
    if wazuh_rule is not None:
        matches.append(wazuh_rule)
    return matches
