from __future__ import annotations

from collections import OrderedDict
import hmac
import math
import threading
import time
from typing import Dict, Iterable, Mapping, Optional, Set, Tuple
from urllib.parse import urlparse


SECURITY_HEADERS: Dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "connect-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}

VALID_IMPACTS: FrozenSet[str] = frozenset({"none", "maintenance", "minor", "major", "critical"})


class ValidationError(ValueError):
    """Raised when public HTTP query parameters fail strict validation."""


class BoundedRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter with bounded memory."""

    def __init__(self, max_requests: int = 120, window_sec: int = 60, max_keys: int = 10000) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_sec = max(1, int(window_sec))
        self.max_keys = max(1, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: "OrderedDict[str, list]" = OrderedDict()

    def allow(self, key: str, now: Optional[float] = None) -> Tuple[bool, int]:
        """Return (allowed, retry_after_sec) and evict expired/LRU entries."""
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_sec
        clean_key = (key or "unknown")[:128]

        with self._lock:
            if clean_key in self._buckets:
                timestamps = [t for t in self._buckets[clean_key] if t > cutoff]
                if not timestamps:
                    del self._buckets[clean_key]
                else:
                    self._buckets[clean_key] = timestamps
                    self._buckets.move_to_end(clean_key)
            else:
                timestamps = []

            if len(timestamps) >= self.max_requests:
                oldest = timestamps[0]
                retry_after = max(1, int(math.ceil((oldest + self.window_sec) - ts)))
                return False, retry_after

            if clean_key not in self._buckets and len(self._buckets) >= self.max_keys:
                self._sweep_expired(cutoff)
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)

            timestamps.append(ts)
            self._buckets[clean_key] = timestamps
            self._buckets.move_to_end(clean_key)
            return True, 0

    def _sweep_expired(self, cutoff: float) -> None:
        expired_keys = [
            k for k, vals in self._buckets.items() if not vals or vals[-1] <= cutoff
        ]
        for k in expired_keys:
            del self._buckets[k]

    def tracked_keys(self) -> int:
        with self._lock:
            return len(self._buckets)


def extract_client_ip(
    remote_addr: str,
    headers: Mapping[str, str],
    trust_proxy: bool = False,
) -> str:
    """Resolve client IP safely, trusting proxy headers only from loopback."""
    addr = (remote_addr or "").strip() or "unknown"
    if trust_proxy and addr in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        real_ip = (headers.get("X-Real-IP") or "").strip()
        if real_ip:
            return real_ip[:64]
        xff = (headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()[:64]
    return addr[:64]


def verify_admin_auth(auth_header: Optional[str], configured_token: str) -> Tuple[int, str]:
    """Fail-closed constant-time Bearer token authentication."""
    if not configured_token:
        return 503, "Admin endpoints disabled: ADMIN_TOKEN is not configured"
    if not auth_header:
        return 401, "Missing Authorization header"
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return 401, "Invalid Authorization scheme; expected Bearer token"
    provided = parts[1].strip()
    if not hmac.compare_digest(provided.encode("utf-8"), configured_token.encode("utf-8")):
        return 403, "Invalid admin token"
    return 200, "ok"


def parse_int_param(
    raw: Optional[str],
    default: int,
    min_val: int,
    max_val: int,
    name: str,
) -> int:
    """Strictly parse bounded integer query parameters."""
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValidationError(f"Parameter '{name}' must be an integer") from exc
    if val < min_val or val > max_val:
        raise ValidationError(f"Parameter '{name}' must be between {min_val} and {max_val}")
    return val


def parse_enum_param(
    raw: Optional[str],
    allowed: Iterable[str],
    default: str,
    name: str,
) -> str:
    """Strictly validate enum query parameters."""
    if raw is None or raw == "":
        return default
    val = raw.strip().lower()
    allowed_set: Set[str] = {a.lower() for a in allowed}
    if val not in allowed_set:
        raise ValidationError(f"Parameter '{name}' has unsupported value '{raw}'")
    return val


def parse_simulate_param(
    raw: Optional[str],
    valid_providers: Iterable[str],
) -> Dict[str, str]:
    """Parse 'provider:severity,...' simulation spec safely."""
    if raw is None or not raw.strip():
        return {}
    valid_p = set(valid_providers)
    valid_sev = {"none", "maintenance", "minor", "major", "critical"}
    overrides: Dict[str, str] = {}
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if len(items) > 12:
        raise ValidationError("Too many simulation overrides (max 12)")
    for item in items:
        if ":" not in item:
            raise ValidationError("Simulation entry must follow 'provider:severity'")
        pid, sev = [x.strip().lower() for x in item.split(":", 1)]
        if pid not in valid_p:
            raise ValidationError(f"Unknown provider in simulate: '{pid}'")
        if sev not in valid_sev:
            raise ValidationError(f"Invalid severity in simulate: '{sev}'")
        overrides[pid] = sev
    return overrides


def sanitize_safe_https_url(url: Optional[str]) -> str:
    """Allow only clean https:// links for external incident references."""
    if not url or not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if len(cleaned) > 512:
        return ""
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return ""
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        return ""
    return cleaned
