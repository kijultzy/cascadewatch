from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from src.config import Config, PROVIDERS
from src.ingestor import FetchResult, Ingestor
from src.server import CascadeWatchServer
from src.storage import Storage


def _mock_fetcher(url, **kwargs):
    if url.endswith("summary.json"):
        body = json.dumps(
            {
                "status": {"indicator": "none", "description": "All Systems Operational"},
                "components": [{"id": "c1", "name": "Core", "status": "operational"}],
            }
        ).encode("utf-8")
        return FetchResult(status=200, not_modified=False, body=body, etag='"sum1"', last_modified=None)
    body = json.dumps({"incidents": []}).encode("utf-8")
    return FetchResult(status=200, not_modified=False, body=body, etag='"inc1"', last_modified=None)


class TestApiAndSse(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "api_test.db")
        self.storage = Storage(self.db_path)
        self.storage.init_db(PROVIDERS)
        self.config = Config(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            rate_limit_requests=8,
            rate_limit_window_sec=60,
            max_sse_clients=2,
            sse_heartbeat_sec=5,
            admin_token="test-admin-secret",
        )
        self.ingestor = Ingestor(config=self.config, storage=self.storage, fetcher=_mock_fetcher)
        self.server = CascadeWatchServer(
            config=self.config,
            storage=self.storage,
            ingestor=self.ingestor,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=3.0)
        self.tmpdir.cleanup()

    def _req(self, path: str, method: str = "GET", headers=None):
        req = urllib.request.Request(f"{self.base_url}{path}", method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def test_health_and_overview_with_security_headers(self) -> None:
        st, hdrs, body = self._req("/health")
        self.assertEqual(st, 200)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))

        st2, _, body2 = self._req("/api/overview")
        self.assertEqual(st2, 200)
        ov = json.loads(body2.decode("utf-8"))
        self.assertEqual(len(ov["providers"]), 8)
        self.assertEqual(len(ov["workloads"]), 6)

    def test_invalid_query_params_and_404_xss_protection(self) -> None:
        for bad_path in (
            "/api/incidents?limit=-5",
            "/api/incidents?limit=abc",
            "/api/incidents?limit=500",
            "/api/incidents?offset=-1",
            "/api/incidents?status=invalid",
            "/api/blast-radius?simulate=evilprovider:critical",
        ):
            st, _, body = self._req(bad_path)
            self.assertEqual(st, 400, msg=f"Expected 400 for {bad_path}")
            self.assertIn("error", json.loads(body.decode("utf-8")))

        st_xss, hdrs_xss, body_xss = self._req("/%3Cscript%3Ealert(1)%3C/script%3E")
        self.assertEqual(st_xss, 404)
        self.assertIn("application/json", hdrs_xss.get("Content-Type", ""))
        self.assertNotIn(b"<script>", body_xss)

    def test_rate_limit_returns_429_and_retry_after(self) -> None:
        hit_429 = False
        for _ in range(15):
            st, hdrs, _ = self._req("/api/providers")
            if st == 429:
                hit_429 = True
                self.assertIn("Retry-After", hdrs)
                break
        self.assertTrue(hit_429)

    def test_admin_endpoints_auth_and_fail_closed(self) -> None:
        st_no, _, _ = self._req("/api/admin/ingest", method="POST")
        self.assertEqual(st_no, 401)

        st_bad, _, _ = self._req(
            "/api/admin/ingest",
            method="POST",
            headers={"Authorization": "Bearer wrong-token"},
        )
        self.assertEqual(st_bad, 403)

        st_ok, _, body_ok = self._req(
            "/api/admin/ingest",
            method="POST",
            headers={"Authorization": "Bearer test-admin-secret"},
        )
        self.assertEqual(st_ok, 200)
        res = json.loads(body_ok.decode("utf-8"))
        self.assertEqual(res["result"]["providers_ok"], 8)

        # Fail-closed when ADMIN_TOKEN is empty
        orig_cfg = self.server.config
        self.server.config = Config(
            host=orig_cfg.host,
            port=orig_cfg.port,
            db_path=orig_cfg.db_path,
            admin_token="",
        )
        st_closed, _, _ = self._req(
            "/api/admin/prune",
            method="POST",
            headers={"Authorization": "Bearer test-admin-secret"},
        )
        self.assertEqual(st_closed, 503)

    def test_sse_stream_capacity_and_disconnect_cleanup(self) -> None:
        req1 = urllib.request.Request(f"{self.base_url}/api/stream")
        resp1 = urllib.request.urlopen(req1, timeout=5)
        self.assertEqual(resp1.status, 200)
        self.assertIn("text/event-stream", resp1.headers.get("Content-Type", ""))

        line1 = resp1.readline().decode("utf-8").strip()
        line2 = resp1.readline().decode("utf-8").strip()
        self.assertEqual(line1, "event: snapshot")
        self.assertTrue(line2.startswith("data: "))
        snapshot = json.loads(line2[6:])
        self.assertEqual(len(snapshot["providers"]), 8)

        req2 = urllib.request.Request(f"{self.base_url}/api/stream")
        resp2 = urllib.request.urlopen(req2, timeout=5)
        self.assertEqual(resp2.status, 200)
        self.assertEqual(self.server.sse_broker.client_count(), 2)

        # 3rd client exceeds max_sse_clients=2 -> 503
        st3, _, _ = self._req("/api/stream")
        self.assertEqual(st3, 503)

        resp1.close()
        resp2.close()

        # Trigger broker check / wait briefly for handler cleanup
        deadline = threading.Event()
        for _ in range(20):
            if self.server.sse_broker.client_count() == 0:
                break
            self.server.sse_broker.broadcast("ping", {"ok": True})
            deadline.wait(0.05)
        self.assertEqual(self.server.sse_broker.client_count(), 0)
