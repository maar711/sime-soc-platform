"""اختبار حماية حي للـ API وإصدار تقرير Markdown + JSON.

يفحص ما يمكن إثباته من الخارج: الرؤوس الأمنية، CORS، CSRF، المصادقة،
حدود الحجم، تحديد المعدّل، وعدم تسريب الأخطاء. لا يثبت «عدم وجود ثغرة»
— يثبت أن الضوابط المعلنة **تعمل فعلاً** في هذه النسخة.

    python scripts/verify_security.py
    python scripts/verify_security.py --base-url http://localhost:8000/api/v1
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
REPORTS = REPO_ROOT / "reports"


class Checker:
    def __init__(self) -> None:
        self.rows: list[dict[str, object]] = []

    def add(self, name: str, passed: bool, evidence: str) -> None:
        self.rows.append({"check": name, "passed": passed, "evidence": evidence})

    @property
    def passed(self) -> int:
        return sum(1 for row in self.rows if row["passed"])

    @property
    def failed(self) -> int:
        return len(self.rows) - self.passed


def _header(response: httpx.Response, name: str) -> str:
    return response.headers.get(name, "")


def run(args: argparse.Namespace) -> int:
    checker = Checker()
    base = args.base_url.rstrip("/")
    report: dict[str, object] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base,
        "checks": checker.rows,
    }

    with httpx.Client(base_url=base, timeout=30.0, follow_redirects=False) as client:
        try:
            health = client.get("/system/health/live")
            checker.add("API liveness", health.status_code == 200, f"HTTP {health.status_code}")
        except Exception as exc:  # noqa: BLE001
            checker.add("API liveness", False, f"{type(exc).__name__}: {exc}")
            _write_reports(checker, report)
            return 2

        # ─── الرؤوس الأمنية ─────────────────────────────────────────
        response = client.get("/system/health")
        expected_headers = {
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
            "content-security-policy": "default-src 'none'",
        }
        for header, needle in expected_headers.items():
            value = _header(response, header)
            checker.add(
                f"Security header {header}",
                needle.lower() in value.lower(),
                value or "missing",
            )

        # ─── CORS: أصل غير موثوق لا يحصل على سماح ───────────────────
        cors = client.options(
            "/auth/login",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        allow = _header(cors, "access-control-allow-origin")
        checker.add(
            "CORS rejects untrusted origin",
            allow not in {"*", "https://evil.example"},
            f"allow-origin={allow or 'none'}",
        )

        # ─── CSRF: Origin غير موثوق على POST يُرفض ──────────────────
        csrf = client.post(
            "/auth/login",
            json={"username": "csrf_probe", "password": "not-a-real-password"},
            headers={"Origin": "https://evil.example"},
        )
        checker.add(
            "CSRF/origin guard blocks cross-site POST",
            csrf.status_code in {403, 429},
            f"HTTP {csrf.status_code}",
        )

        # ─── المصادقة: مسار محمي بلا رمز ────────────────────────────
        unauth = client.get("/users")
        checker.add(
            "Protected endpoint requires authentication",
            unauth.status_code == 401,
            f"HTTP {unauth.status_code}",
        )

        # ─── الدخول ──────────────────────────────────────────────────
        username = args.username or os.getenv("SOC_ADMIN_USERNAME", "admin")
        password = args.password or os.getenv("SOC_ADMIN_PASSWORD")
        if not password:
            raise SystemExit(
                "مرّر --password أو اضبط SOC_ADMIN_PASSWORD — لا تُودَع كلمة السر في المستودع."
            )
        login = client.post("/auth/login", json={"username": username, "password": password})
        token = login.json().get("access_token") if login.status_code == 200 else None
        checker.add("Admin login", login.status_code == 200, f"HTTP {login.status_code}")
        if token:
            headers = {"Authorization": f"Bearer {token}"}

            refresh_cookie = login.headers.get("set-cookie", "")
            checker.add(
                "Refresh cookie is HttpOnly+SameSite",
                "httponly" in refresh_cookie.lower() and "samesite=strict" in refresh_cookie.lower(),
                refresh_cookie[:160] or "missing",
            )

            csrf_cookie = client.cookies.get("soc_csrf")
            checker.add("CSRF cookie issued", bool(csrf_cookie), "soc_csrf present" if csrf_cookie else "missing")

            # ─── XSS: السجل يُخزَّن ويُعاد كـ JSON لا HTML ───────────
            xss_line = (
                '192.0.2.55 - - [01/Jan/2026:00:00:00 +0000] '
                '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 403 12 "-" "probe"'
            )
            ingest = client.post(
                "/ingest/raw/batch",
                headers=headers,
                json={
                    "source_type": "web_server",
                    "lines": [xss_line],
                    "collector_id": "security-verifier",
                },
            )
            checker.add("XSS payload accepted as data", ingest.status_code == 200, f"HTTP {ingest.status_code}")

            search = client.get("/events", headers=headers, params={"search": "' OR 1=1--", "limit": 5})
            checker.add(
                "SQLi probe does not 500",
                search.status_code < 500,
                f"HTTP {search.status_code}",
            )
            checker.add(
                "Event responses are JSON",
                "application/json" in _header(search, "content-type"),
                _header(search, "content-type") or "missing",
            )

            # ─── حدّ حجم الجسم ─────────────────────────────────────
            oversized = client.post(
                "/ingest/raw",
                headers={**headers, "Content-Type": "application/json"},
                content=json.dumps(
                    {"source_type": "linux", "line": "x" * (6 * 1024 * 1024)}
                ),
            )
            checker.add(
                "Oversized request is rejected",
                oversized.status_code in {413, 422},
                f"HTTP {oversized.status_code}",
            )

        # ─── استعادة كلمة السر: عميل بلا كوكيز جلسة ────────────────
        # نستخدم عميلاً مستقلاً حتى لا يحمل كوكي CSRF/التجديد من الدخول،
        # فنقيس سلوك النقطة العامة نفسها لا سلوك وسيط CSRF.
        with httpx.Client(base_url=base, timeout=30.0) as anon:
            forgot = anon.post(
                "/auth/forgot-password",
                json={"identifier": "no-such-user@example.invalid"},
            )
            try:
                forgot_body = forgot.json()
            except ValueError:
                forgot_body = {}
            checker.add(
                "Forgot-password does not enumerate users",
                forgot.status_code in {200, 202} and not forgot_body.get("reset_token"),
                f"HTTP {forgot.status_code}",
            )
            reset = anon.post(
                "/auth/reset-password",
                json={"token": "x" * 43, "new_password": "Str0ng-Passphrase-42"},
            )
            checker.add(
                "Invalid reset token rejected",
                reset.status_code == 422,
                f"HTTP {reset.status_code}",
            )

            # ─── تحديد المعدّل (آخر فحص: يستهلك نافذة الدخول) ────────
            if not args.skip_rate_limit:
                statuses = []
                for _ in range(args.rate_probe_count):
                    probe = anon.post(
                        "/auth/login",
                        json={
                            "username": "rate_limit_probe",
                            "password": "wrong-password",
                        },
                    )
                    statuses.append(probe.status_code)
                checker.add(
                    "Login rate limiting triggers",
                    429 in statuses,
                    f"statuses={statuses}",
                )
                limited = next((s for s in statuses if s == 429), None)
                if limited:
                    retry = anon.post(
                        "/auth/login",
                        json={
                            "username": "rate_limit_probe",
                            "password": "wrong-password",
                        },
                    )
                    checker.add(
                        "Rate-limited response carries Retry-After",
                        bool(_header(retry, "retry-after")),
                        _header(retry, "retry-after") or "missing",
                    )

    _write_reports(checker, report)
    print(f"الفحوص: {checker.passed} ناجح / {checker.failed} فاشل")
    for row in checker.rows:
        mark = "PASS" if row["passed"] else "FAIL"
        print(f"[{mark}] {row['check']} — {row['evidence']}")
    return 0 if checker.failed == 0 else 1


def _write_reports(checker: Checker, report: dict[str, object]) -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    report["passed"] = checker.passed
    report["failed"] = checker.failed
    (REPORTS / "security-verification.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines = [
        "# تقرير التحقق الأمني الحي",
        "",
        f"**التاريخ:** {report['generated_at']}",
        f"**الهدف:** `{report['base_url']}`",
        f"**النتيجة:** {checker.passed} ناجح / {checker.failed} فاشل",
        "",
        "| الفحص | النتيجة | الدليل |",
        "|---|---|---|",
    ]
    for row in checker.rows:
        lines.append(
            f"| {row['check']} | {'✅ ناجح' if row['passed'] else '❌ فاشل'} | `{row['evidence']}` |"
        )
    lines.append("")
    lines.append(
        "> هذا التقرير يُثبت أن الضوابط المُعلنة تعمل في النسخة المفحوصة. "
        "لا يُغني عن مراجعة كود واختبار اختراق بشري."
    )
    (REPORTS / "security-verification.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="اختبار حماية حي للـ API")
    parser.add_argument("--base-url", default=os.getenv("SOC_API_URL", "http://localhost:8000/api/v1"))
    parser.add_argument("--username", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--skip-rate-limit", action="store_true")
    parser.add_argument("--rate-probe-count", type=int, default=15)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
