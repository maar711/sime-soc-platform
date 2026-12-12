"""Local reference consumer for signed SOC webhook batches."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SECRET = os.environ.get("SOC_TEST_WEBHOOK_SECRET", "").encode("utf-8")
PORT = int(os.environ.get("SOC_TEST_WEBHOOK_PORT", "8090"))
COUNT_FILE = os.environ.get("SOC_TEST_WEBHOOK_COUNT_FILE", "handoff-received.ndjson")


class ReceiverHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        timestamp = self.headers.get("X-SOC-Timestamp", "")
        cursor = self.headers.get("X-SOC-Next-Cursor", "")
        signature = self.headers.get("X-SOC-Signature", "")
        expected = "sha256=" + hmac.new(
            SECRET,
            timestamp.encode("ascii") + b"." + cursor.encode("utf-8") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        if not SECRET or not hmac.compare_digest(signature, expected):
            self.send_response(401)
            self.end_headers()
            return

        lines = [line for line in body.decode("utf-8").splitlines() if line]
        with open(COUNT_FILE, "a", encoding="utf-8") as output:
            for line in lines:
                json.loads(line)
                output.write(line + "\n")

        response = json.dumps({"accepted": len(lines)}).encode("utf-8")
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    if len(SECRET) < 32:
        raise SystemExit("SOC_TEST_WEBHOOK_SECRET must contain at least 32 bytes")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), ReceiverHandler)
    print(f"handoff_receiver_started http://127.0.0.1:{PORT}")
    server.serve_forever()
