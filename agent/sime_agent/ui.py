"""Local status dashboard for the endpoint owner.

The agent runs as a background service, which is invisible to the person using
the machine. This module serves a small, Arabic RTL page on ``127.0.0.1`` so the
owner can confirm the agent is running, see its last heartbeat, and — when
explicitly enabled — start/stop/restart it.

It is a **separate process** on purpose: it keeps showing the true state while
the agent service is stopped. It binds loopback only, and state-changing actions
require both an explicit ``--allow-control`` flag and a per-session CSRF token.
"""

from __future__ import annotations

import argparse
import html
import json
import secrets
import sys
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import AGENT_NAME, __version__
from .config import AgentConfig, ConfigError, load_config
from .status import collect_status, control

DEFAULT_PORT = 9080
_MAX_BODY = 4096


class _DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        config: AgentConfig,
        *,
        allow_control: bool,
    ) -> None:
        super().__init__(address, _DashboardHandler)
        self.config = config
        self.allow_control = allow_control
        self.csrf_token = secrets.token_urlsafe(24)
        self._status_at = 0.0
        self._status_value: dict[str, Any] | None = None

    def status(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._status_value is None or now - self._status_at >= 1.0:
            self._status_value = collect_status(self.config)
            self._status_at = now
        return self._status_value

    def invalidate(self) -> None:
        self._status_value = None


class _DashboardHandler(BaseHTTPRequestHandler):
    server: _DashboardServer

    def log_message(self, *args: object) -> None:
        return

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        self._send(
            status,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send(200, b"ok", "text/plain; charset=utf-8")
            return
        if path == "/api/status":
            self._json(200, self.server.status())
            return
        if path == "/":
            self._send(
                200,
                _render_page(self.server).encode("utf-8"),
                "text/html; charset=utf-8",
            )
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/action":
            self._json(404, {"error": "not found"})
            return
        if not self.server.allow_control:
            self._json(403, {"ok": False, "message": "التحكم المحلي معطَّل لهذه الواجهة"})
            return
        if not secrets.compare_digest(
            self.headers.get("X-SIME-UI-Token", ""),
            self.server.csrf_token,
        ):
            self._json(403, {"ok": False, "message": "رمز الواجهة غير صالح"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > _MAX_BODY:
            self._json(400, {"ok": False, "message": "جسم الطلب غير صالح"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"ok": False, "message": "JSON غير صالح"})
            return
        action = str((payload or {}).get("action") or "").strip().lower()
        ok, message = control(action)
        self.server.invalidate()
        self._json(200 if ok else 409, {"ok": ok, "message": message, "status": self.server.status()})


def _render_page(server: _DashboardServer) -> str:
    if server.allow_control:
        controls = """
      <div class="actions">
        <button data-action="start">تشغيل</button>
        <button data-action="restart">إعادة تشغيل</button>
        <button class="danger" data-action="stop">إيقاف</button>
      </div>
      <p class="hint">الإيقاف يطلب صلاحية إدارية. إذا فشل، استخدم الأمر المعروض.</p>
      """
    else:
        controls = """
      <div class="actions disabled">
        <button disabled>تشغيل</button>
        <button disabled>إعادة تشغيل</button>
        <button disabled>إيقاف</button>
      </div>
      <p class="hint">هذه الواجهة للعرض فقط. للتحكم أعد تشغيلها مع <code>--allow-control</code> بصلاحية إدارية.</p>
      """
    token = server.csrf_token if server.allow_control else ""
    return _PAGE.replace("__TOKEN__", token).replace("__CONTROLS__", controls)


_PAGE = """<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SIME Agent — حالة الوكيل</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", Tahoma, Arial, sans-serif;
         background: #0b1220; color: #e5edf8; }
  main { max-width: 760px; margin: 40px auto; padding: 0 20px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .sub { color: #8aa0bd; font-size: 13px; margin-bottom: 24px; }
  .badge { display: inline-block; padding: 4px 12px; border-radius: 999px;
           font-size: 13px; font-weight: 600; }
  .running { background: #0f5132; color: #75e2b0; }
  .stopped, .not_installed { background: #5a1a1a; color: #ff9b9b; }
  .unknown { background: #4b3a12; color: #ffd479; }
  .connected { background: #0f5132; color: #75e2b0; }
  .connecting { background: #4b3a12; color: #ffd479; }
  .offline { background: #5a1a1a; color: #ff9b9b; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; }
  .card h2 { font-size: 14px; margin: 0 0 12px; color: #9fb4d0; font-weight: 600; }
  .mono { font-family: Consolas, "Courier New", monospace; direction: ltr; display: inline-block; }
  .card { background: #121c2d; border: 1px solid #22314a; border-radius: 14px;
          padding: 18px 20px; margin-bottom: 16px; }
  dl { display: grid; grid-template-columns: 150px 1fr; gap: 10px 16px;
       margin: 0; font-size: 14px; }
  dt { color: #8aa0bd; }
  dd { margin: 0; word-break: break-word; }
  .actions { display: flex; gap: 10px; margin-top: 18px; flex-wrap: wrap; }
  button { background: #1f6feb; color: white; border: 0; border-radius: 10px;
           padding: 10px 18px; font-size: 14px; cursor: pointer; }
  button:hover:not(:disabled) { filter: brightness(1.1); }
  button.danger { background: #b02a37; }
  button:disabled { opacity: .45; cursor: default; }
  .hint { color: #8aa0bd; font-size: 12px; margin-top: 10px; }
  code { background: #0b1220; padding: 2px 6px; border-radius: 6px; }
  .message { min-height: 20px; margin-top: 12px; font-size: 13px; color: #ffd479; }
</style>
</head>
<body>
<main>
  <h1>SIME Agent — حالة الاتصال والجمع</h1>
  <div class="sub">واجهة محلية على هذا الجهاز — لا تغادر الشبكة. <span id="version"></span></div>

  <div class="card">
    <div class="grid2" style="align-items:center">
      <div><span id="state" class="badge unknown">…</span></div>
      <div><span id="connection" class="badge unknown">…</span></div>
    </div>
    <div class="message" id="detail"></div>
    __CONTROLS__
    <div class="message" id="message"></div>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>الجهاز</h2>
      <dl>
        <dt>معرّف الوكيل</dt><dd id="agent-id">—</dd>
        <dt>اسم الجهاز</dt><dd id="hostname">—</dd>
        <dt>النظام</dt><dd id="platform">—</dd>
        <dt>منضَمّ</dt><dd id="enrolled">—</dd>
      </dl>
    </div>

    <div class="card">
      <h2>الشبكة</h2>
      <dl>
        <dt>عنوان IP</dt><dd id="ip">—</dd>
        <dt>النطاق</dt><dd id="cidr">—</dd>
        <dt>القناع</dt><dd id="netmask">—</dd>
        <dt>البوابة</dt><dd id="gateway">—</dd>
        <dt>الواجهة</dt><dd id="iface">—</dd>
        <dt>MAC</dt><dd id="mac">—</dd>
      </dl>
    </div>

    <div class="card">
      <h2>الخادم (المنصة)</h2>
      <dl>
        <dt>العنوان</dt><dd id="server">—</dd>
        <dt>المضيف</dt><dd id="server-host">—</dd>
        <dt>المنفذ</dt><dd id="server-port">—</dd>
        <dt>آخر نبضة</dt><dd id="heartbeat">—</dd>
      </dl>
    </div>

    <div class="card">
      <h2>الجمع إلى المنصة</h2>
      <dl>
        <dt>المصادر</dt><dd id="sources">—</dd>
        <dt>نقاط التفتيش</dt><dd id="checkpoints">—</dd>
        <dt>آخر إرسال</dt><dd id="last-delivery">—</dd>
        <dt>آخر سطر سجل</dt><dd id="last-line">—</dd>
        <dt>تحديث الحالة</dt><dd id="state-updated">—</dd>
        <dt>تحديث السجل</dt><dd id="log-updated">—</dd>
      </dl>
    </div>
  </div>
</main>
<script>
const TOKEN = "__TOKEN__";
const SERVICE = {running: "الوكيل يعمل", stopped: "الوكيل متوقف", not_installed: "الوكيل غير مثبت", unknown: "حالة غير معروفة"};
const CONN = {connected: "متصل بالمنصة", connecting: "جارٍ الاتصال…", offline: "غير متصل", unknown: "غير معروف"};

function set(id, text) {
  const el = document.getElementById(id);
  if (el) el.textContent = (text === null || text === undefined || text === "") ? "—" : String(text);
}

function badge(id, text, state) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = "badge " + state;
}

async function refresh() {
  try {
    const response = await fetch("/api/status", {cache: "no-store"});
    const data = await response.json();
    const service = data.service || {};
    const agent = data.agent || {};
    const conn = data.connection || {};
    const network = (data.network || {}).primary || {};
    const server = data.server || {};
    const collection = data.collection || {};
    const state = service.state || "unknown";
    badge("state", SERVICE[state] || state, state);
    badge("connection", CONN[conn.state] || conn.state || "…", conn.state || "unknown");
    set("detail", conn.detail || service.detail || "");
    set("agent-id", agent.id);
    set("hostname", agent.hostname);
    set("platform", agent.platform);
    set("enrolled", data.enrolled ? "نعم — رمز الجهاز محفوظ" : "لا — جارٍ الانضمام");
    set("ip", network.ip);
    set("cidr", network.cidr);
    set("netmask", network.netmask);
    set("gateway", network.gateway);
    set("iface", network.name ? network.name + (network.kind ? " (" + network.kind + ")" : "") : "");
    set("mac", network.mac);
    set("server", server.url || agent.server_url);
    set("server-host", server.host);
    set("server-port", server.port);
    set("heartbeat", data.last_heartbeat || "لا يوجد بعد");
    set("sources", collection.sources ?? data.sources);
    set("checkpoints", collection.checkpoints);
    set("last-delivery", collection.last_delivery);
    set("last-line", data.last_log_line);
    set("state-updated", data.state_updated_at);
    set("log-updated", data.log_updated_at);
    set("version", "الإصدار " + (data.version || ""));
  } catch (error) {
    set("detail", "تعذّر قراءة الحالة: " + error);
  }
}

async function act(action) {
  if (action === "stop" && !confirm("إيقاف وكيل SIME على هذا الجهاز؟")) return;
  set("message", "جارٍ التنفيذ…");
  try {
    const response = await fetch("/api/action", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-SIME-UI-Token": TOKEN},
      body: JSON.stringify({action})
    });
    const data = await response.json();
    set("message", data.message || (data.ok ? "تم" : "فشل"));
    if (data.status) await refresh();
  } catch (error) {
    set("message", "فشل الطلب: " + error);
  }
}

document.querySelectorAll("button[data-action]").forEach((button) => {
  button.addEventListener("click", () => act(button.dataset.action));
});
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def _ui_is_running(port: int) -> bool:
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{int(port)}/healthz", timeout=1.0
        ) as response:
            return int(getattr(response, "status", 0)) == 200
    except Exception:  # noqa: BLE001 - any failure means "not serving"
        return False


_ERROR_PAGE = """<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SIME Agent — تعذّر قراءة الإعداد</title>
<style>
 body{margin:0;font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:#0b1220;color:#e5edf8}
 main{max-width:720px;margin:60px auto;padding:0 20px}
 .card{background:#121c2d;border:1px solid #22314a;border-radius:14px;padding:22px}
 h1{font-size:20px;margin:0 0 12px}
 code{background:#0b1220;padding:2px 6px;border-radius:6px;direction:ltr;display:inline-block}
 .msg{color:#ffd479;white-space:pre-wrap;word-break:break-word;margin:14px 0}
 .hint{color:#8aa0bd;font-size:13px}
</style></head><body><main><div class="card">
<h1>تعذّر فتح واجهة الوكيل</h1>
<p class="hint">الوكيل قد يكون مثبتاً، لكن هذه الواجهة لم تستطع قراءة ملف الإعداد (صلاحيات الملف).</p>
<p class="msg">__MESSAGE__</p>
<p class="hint">عادةً تُشغَّل الواجهة كمهمة SYSTEM. أعد تثبيت الوكيل كمسؤول:
<code>install-windows.ps1</code> — أو شغّل:
<code>python -m sime_agent ui --config "C:\\ProgramData\\SIME\\agent.json"</code>
بصلاحية Administrator.</p>
</div></main></body></html>
"""


def _serve_config_error(message: str, *, port: int, open_browser: bool) -> int:
    """Still show a page when the config/token file is unreadable.

    This is what makes the UI reliable for a non-elevated launcher: it explains
    the problem instead of exiting with no page at all.
    """
    body = _ERROR_PAGE.replace("__MESSAGE__", html.escape(message)).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", int(port)), _Handler)
    except OSError as exc:
        if _ui_is_running(port):
            print(f"status UI already running at http://127.0.0.1:{port}/")
            return 0
        print(f"cannot start the status UI on 127.0.0.1:{port}: {exc}", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"{AGENT_NAME} status UI (config error): {url}")
    if open_browser:
        try:
            webbrowser.open(url)
        except (OSError, webbrowser.Error):
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def serve(
    config: AgentConfig,
    *,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
    allow_control: bool = False,
) -> int:
    try:
        server = _DashboardServer(
            ("127.0.0.1", int(port)),
            config,
            allow_control=allow_control,
        )
    except OSError as exc:
        if _ui_is_running(port):
            print(f"status UI already running at http://127.0.0.1:{port}/")
            return 0
        print(
            f"cannot start the status UI on 127.0.0.1:{port}: {exc}",
            file=sys.stderr,
        )
        print("Try another port with --port <n>.", file=sys.stderr)
        return 1

    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"{AGENT_NAME} {__version__} status UI: {url}")
    print("Press Ctrl+C to close the UI. The agent service keeps running.")
    if open_browser:
        try:
            webbrowser.open(url)
        except (OSError, webbrowser.Error):
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstatus UI stopped")
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sime-agent ui",
        description="Serve a local status page for the SIME endpoint agent.",
    )
    parser.add_argument("--config", help="path to agent.json")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument(
        "--allow-control",
        action="store_true",
        help="enable start/stop/restart buttons (requires admin/root)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        return _serve_config_error(
            str(exc),
            port=args.port,
            open_browser=not args.no_browser,
        )
    return serve(
        config,
        port=args.port,
        open_browser=not args.no_browser,
        allow_control=args.allow_control,
    )


if __name__ == "__main__":  # pragma: no cover - manual helper
    raise SystemExit(main())
