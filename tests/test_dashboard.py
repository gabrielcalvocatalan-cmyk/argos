import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

from argos.dashboard import make_handler


class Dashboard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), None)
        self.port = self.server.server_port
        self.server.RequestHandlerClass = make_handler(f"{self.tmp.name}/a.db", self.port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, path, host):
        conn = HTTPConnection("127.0.0.1", self.port)
        conn.request("GET", path, headers={"Host": host})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, body

    def test_serves_page_and_api(self):
        host = f"localhost:{self.port}"
        self.assertEqual(self.get("/", host)[0], 200)
        self.assertEqual(self.get("/api/alerts", host), (200, b"[]"))
        self.assertEqual(self.get("/../store.py", host)[0], 404)

    def test_rejects_foreign_host_header(self):
        self.assertEqual(self.get("/api/alerts", "evil.example")[0], 403)
