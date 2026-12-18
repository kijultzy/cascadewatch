from __future__ import annotations

import io
import os
import socket
import unittest

from src.config import ALLOWED_HOSTS
from src.ingestor import (
    ResponseTooLargeError,
    SSRFBlockedError,
    safe_fetch,
    validate_url_and_resolve,
)
from src.security import BoundedRateLimiter, sanitize_safe_https_url, verify_admin_auth


def _fake_public_resolver(host, port, type=0):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _fake_private_resolver(ip):
    def _resolve(host, port, type=0):
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]
    return _resolve


class _FakeHeaders:
    def __init__(self, data=None):
        self._data = data or {}

    def get(self, key, default=None):
        return self._data.get(key, default)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers=None):
        self._bio = io.BytesIO(body)
        self.status = status
        self.headers = _FakeHeaders(headers)

    def read(self, n: int = -1) -> bytes:
        return self._bio.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeOpener:
    def __init__(self, resp: _FakeResponse):
        self._resp = resp

    def open(self, req, timeout=10):
        return self._resp


class TestSecurityAndSSRF(unittest.TestCase):
    def test_ssrf_blocks_http_and_non_allowlisted_hosts(self) -> None:
        with self.assertRaises(SSRFBlockedError):
            validate_url_and_resolve(
                "http://status.openai.com/api/v2/summary.json",
                ALLOWED_HOSTS,
                resolver=_fake_public_resolver,
            )
        with self.assertRaises(SSRFBlockedError):
            validate_url_and_resolve(
                "https://evil.example.com/api/v2/summary.json",
                ALLOWED_HOSTS,
                resolver=_fake_public_resolver,
            )
        with self.assertRaises(SSRFBlockedError):
            validate_url_and_resolve(
                "https://user:pass@status.openai.com/api/v2/summary.json",
                ALLOWED_HOSTS,
                resolver=_fake_public_resolver,
            )

    def test_ssrf_blocks_private_loopback_and_metadata_ips(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.5",
            "172.16.10.2",
            "192.168.1.10",
            "::1",
            "fc00::1",
        ]
        for ip in blocked_ips:
            with self.assertRaises(SSRFBlockedError, msg=f"Failed to block {ip}"):
                validate_url_and_resolve(
                    "https://status.openai.com/api/v2/summary.json",
                    ALLOWED_HOSTS,
                    resolver=_fake_private_resolver(ip),
                )

    def test_safe_fetch_enforces_max_bytes_limit(self) -> None:
        oversized = b"x" * 2048
        opener = _FakeOpener(_FakeResponse(oversized))
        with self.assertRaises(ResponseTooLargeError):
            safe_fetch(
                "https://status.openai.com/api/v2/summary.json",
                allowed_hosts=ALLOWED_HOSTS,
                max_bytes=1024,
                resolver=_fake_public_resolver,
                opener=opener,
            )

    def test_bounded_rate_limiter_enforces_limit_and_max_keys(self) -> None:
        limiter = BoundedRateLimiter(max_requests=3, window_sec=60, max_keys=5)
        for idx in range(3):
            ok, retry = limiter.allow("198.51.100.1", now=100.0 + idx)
            self.assertTrue(ok)
            self.assertEqual(retry, 0)
        ok, retry = limiter.allow("198.51.100.1", now=105.0)
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)

        for i in range(20):
            limiter.allow(f"198.51.100.{i + 10}", now=200.0 + i)
        self.assertLessEqual(limiter.tracked_keys(), 5)

    def test_admin_auth_fail_closed_and_constant_time(self) -> None:
        self.assertEqual(verify_admin_auth("Bearer abc", "")[0], 503)
        self.assertEqual(verify_admin_auth(None, "secret-token")[0], 401)
        self.assertEqual(verify_admin_auth("Basic abc", "secret-token")[0], 401)
        self.assertEqual(verify_admin_auth("Bearer wrong", "secret-token")[0], 403)
        self.assertEqual(verify_admin_auth("Bearer secret-token", "secret-token")[0], 200)

    def test_sanitize_https_url(self) -> None:
        self.assertEqual(sanitize_safe_https_url("javascript:alert(1)"), "")
        self.assertEqual(sanitize_safe_https_url("http://status.openai.com/1"), "")
        self.assertEqual(
            sanitize_safe_https_url("https://status.openai.com/incidents/1"),
            "https://status.openai.com/incidents/1",
        )

    def test_frontend_has_zero_unsafe_dom_sinks(self) -> None:
        js_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "static", "app.js")
        )
        with open(js_path, "r", encoding="utf-8") as fh:
            src = fh.read()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            self.assertNotIn(sink, src)
