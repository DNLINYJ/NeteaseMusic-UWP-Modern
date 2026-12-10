"""Localhost-only fake-cookie probe. Never reads or sends UWP credentials."""

import http.server
import json
import subprocess
import threading
from pathlib import Path


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        if self.path == "/set":
            self.send_header("Set-Cookie", "NCM_AUTOMATIC_PROBE=fake-test-value; Max-Age=60; Path=/; HttpOnly")
            self.send_header(
                "Set-Cookie", "NCM_SECOND_PROBE=another-fake-value; Expires=Tue, 01 Dec 2037 00:00:00 GMT; Path=/"
            )
        else:
            self.send_header("Set-Cookie", "NCM_AUTOMATIC_PROBE=; Max-Age=0; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "NCM_SECOND_PROBE=; Max-Age=0; Path=/")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        cookie = self.headers.get("Cookie", "")
        # Emit only booleans for our own synthetic names; never echo other cookies.
        body = json.dumps(
            {
                "automatic": "NCM_AUTOMATIC_PROBE=fake-test-value" in cookie,
                "manual": "NCM_MANUAL_PROBE=manual-test-value" in cookie,
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 18885), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            [str(Path(__file__).with_name("probe_cookie_behavior.exe"))], capture_output=True, text=True, timeout=30
        )
        print(result.stdout, end="")
        print(result.stderr, end="")
        Path(__file__).with_name("cookie_behavior_probe_result.txt").write_text(
            result.stdout + result.stderr, encoding="utf-8"
        )
        raise SystemExit(result.returncode)
    finally:
        server.shutdown()
        server.server_close()
