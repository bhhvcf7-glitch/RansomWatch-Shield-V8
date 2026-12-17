import json
import unittest
from threading import Thread
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from ransomwatch.__main__ import make_server
from ransomwatch.service import Service

class APITests(unittest.TestCase):
    def setUp(self):
        self.service = Service()
        self.server = make_server(self.service, 0)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:" + str(self.server.server_port)
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
    def get(self, path):
        with urlopen(self.url + path, timeout=3) as response:
            return json.load(response)
    def post(self, path, payload, headers):
        req = Request(self.url + path, data=json.dumps(payload).encode(), headers={"Content-Type":"application/json", **headers}, method="POST")
        with urlopen(req, timeout=3) as response:
            return json.load(response)
    def auth(self):
        return {"X-Session-Token":self.get("/api/session")["token"],"Origin":self.url}
    def test_status_assets(self):
        self.assertEqual(self.get("/api/status")["version"], "8.0.0")
        with urlopen(self.url,timeout=3) as response:
            self.assertIn(b"RansomWatch",response.read())
            self.assertIn("frame-ancestors 'none'",response.headers["Content-Security-Policy"])
    def test_start(self):
        status=self.post("/api/lab", {"scenario":"ransomware"}, self.auth())
        self.assertTrue(status["lab"]["active"])
        self.assertEqual(self.get("/api/report")["records"][0]["type"],"scenario_started")
    def test_cross_origin(self):
        headers=self.auth(); headers["Origin"]="https://untrusted.invalid"
        with self.assertRaises(HTTPError) as error:
            self.post("/api/lab", {"scenario":"normal"}, headers)
        self.assertEqual(error.exception.code,403)
    def test_bad_host(self):
        with self.assertRaises(HTTPError) as error:
            urlopen(Request(self.url + "/api/status",headers={"Host":"untrusted.invalid"}))
        self.assertEqual(error.exception.code,403)
    def test_missing_token(self):
        with self.assertRaises(HTTPError) as error:
            self.post("/api/policy", {"auto":False}, {"Origin":self.url})
        self.assertEqual(error.exception.code,403)
    def test_validation(self):
        with self.assertRaises(HTTPError) as error:
            self.post("/api/policy", {"auto":"false"}, self.auth())
        self.assertEqual(error.exception.code,400)
if __name__ == "__main__": unittest.main()
