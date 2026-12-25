"""Local, read-only web view of the alert store. Standard library only."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .store import Store

PAGE = Path(__file__).with_name("dashboard.html")
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                               "script-src 'unsafe-inline'; connect-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


def make_handler(db, port):
    # Checking Host stops a web page from reaching us through DNS rebinding.
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host") not in hosts:
                return self.reply(403, "text/plain", b"forbidden")
            if self.path == "/":
                return self.reply(200, "text/html; charset=utf-8", PAGE.read_bytes())
            if self.path == "/api/alerts":
                store = Store(db)
                try:
                    body = json.dumps(store.latest()).encode()
                finally:
                    store.db.close()
                return self.reply(200, "application/json", body)
            return self.reply(404, "text/plain", b"not found")

        def reply(self, status, kind, body):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def serve(db, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(db, port))
    print(f"argos dashboard on http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
