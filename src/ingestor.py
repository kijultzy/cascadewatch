from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import random
import re
import socket
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

from src.config import ALLOWED_HOSTS, Config, PROVIDERS, ProviderSpec
from src.security import sanitize_safe_https_url
from src.storage import Storage


USER_AGENT = "CascadeWatch/1.0 (+https://github.com/kijultzy/cascadewatch)"


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL violates HTTPS/allowlist/IP safety guards."""


class ResponseTooLargeError(ValueError):
    """Raised when an upstream response exceeds MAX_RESPONSE_BYTES."""


class FetchError(RuntimeError):
    """Raised when an upstream HTTP fetch fails."""


class ParseError(ValueError):
    """Raised when an upstream JSON payload is invalid or missing core fields."""


@dataclass(frozen=True)
class FetchResult:
    status: int
    not_modified: bool
    body: bytes
    etag: Optional[str]
    last_modified: Optional[str]


_FRACTIONAL_RE = re.compile(r"\.(\d+)")


def parse_iso_timestamp(raw: Optional[str], fallback_ts: Optional[int] = None) -> Tuple[str, int]:
    """Parse ISO-8601 timestamps safely on Python 3.9+ and normalize to UTC."""
    fb_ts = int(datetime.now(timezone.utc).timestamp()) if fallback_ts is None else int(fallback_ts)
    if not raw or not isinstance(raw, str):
        dt = datetime.fromtimestamp(fb_ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), fb_ts

    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"

    # Trim sub-microsecond digits if an upstream emits > 6 fractional digits
    def _trim_frac(match: re.Match) -> str:
        return "." + match.group(1)[:6]

    s = _FRACTIONAL_RE.sub(_trim_frac, s, count=1)

    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = datetime.fromtimestamp(fb_ts, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), fb_ts

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), int(dt.timestamp())


def _is_forbidden_ip(ip_str: str) -> bool:
    clean = ip_str.split("%", 1)[0]
    addr = ipaddress.ip_address(clean)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_url_and_resolve(
    url: str,
    allowed_hosts: FrozenSet[str] = ALLOWED_HOSTS,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
) -> str:
    """Validate HTTPS scheme, host allowlist, and non-private DNS resolution."""
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Empty URL")
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise SSRFBlockedError(f"Blocked non-HTTPS scheme: {parsed.scheme or 'none'}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Blocked URL containing embedded credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise SSRFBlockedError("Blocked URL without hostname")
    if host not in allowed_hosts:
        raise SSRFBlockedError(f"Host '{host}' is not in ALLOWED_HOSTS")

    port = parsed.port or 443
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise FetchError(f"DNS returned no records for {host}")

    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        if _is_forbidden_ip(ip_str):
            raise SSRFBlockedError(f"Blocked private/reserved IP {ip_str} for {host}")

    return url.strip()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates every HTTP redirect target against SSRF rules."""

    def __init__(
        self,
        allowed_hosts: FrozenSet[str],
        resolver: Callable[..., List[Tuple[Any, ...]]],
        max_redirects: int = 2,
    ) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.resolver = resolver
        self.max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self._hops += 1
        if self._hops > self.max_redirects:
            raise SSRFBlockedError("Too many HTTP redirects")
        abs_url = urljoin(req.full_url, newurl)
        validate_url_and_resolve(abs_url, self.allowed_hosts, self.resolver)
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def safe_fetch(
    url: str,
    allowed_hosts: FrozenSet[str] = ALLOWED_HOSTS,
    timeout: int = 10,
    max_bytes: int = 5_242_880,
    etag: Optional[str] = None,
    last_modified: Optional[str] = None,
    resolver: Callable[..., List[Tuple[Any, ...]]] = socket.getaddrinfo,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> FetchResult:
    """Perform an SSRF-guarded, size-bounded HTTPS GET with conditional headers."""
    safe_url = validate_url_and_resolve(url, allowed_hosts, resolver)
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if etag:
        req_headers["If-None-Match"] = etag
    if last_modified:
        req_headers["If-Modified-Since"] = last_modified

    req = urllib.request.Request(safe_url, headers=req_headers, method="GET")
    active_opener = opener or urllib.request.build_opener(
        _SafeRedirectHandler(allowed_hosts=allowed_hosts, resolver=resolver)
    )

    try:
        with active_opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            hdrs = resp.headers
            resp_etag = hdrs.get("ETag") if hdrs else None
            resp_lm = hdrs.get("Last-Modified") if hdrs else None
            if status == 304:
                return FetchResult(
                    status=304,
                    not_modified=True,
                    body=b"",
                    etag=resp_etag,
                    last_modified=resp_lm,
                )

            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ResponseTooLargeError(f"Response exceeded {max_bytes} bytes limit")
                chunks.append(chunk)

            return FetchResult(
                status=status,
                not_modified=False,
                body=b"".join(chunks),
                etag=resp_etag,
                last_modified=resp_lm,
            )
    except urllib.error.HTTPError as err:
        if err.code == 304:
            hdrs = err.headers
            return FetchResult(
                status=304,
                not_modified=True,
                body=b"",
                etag=hdrs.get("ETag") if hdrs else etag,
                last_modified=hdrs.get("Last-Modified") if hdrs else last_modified,
            )
        raise FetchError(f"HTTP {err.code} from {url}") from err
    except urllib.error.URLError as err:
        raise FetchError(f"Network error from {url}: {err.reason}") from err
    except (OSError, ValueError) as err:
        if isinstance(err, (SSRFBlockedError, ResponseTooLargeError)):
            raise
        raise FetchError(f"Fetch error from {url}: {err}") from err


def parse_summary_payload(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse Statuspage v2 or incident.io summary.json safely."""
    if not raw_bytes:
        raise ParseError("Empty summary payload")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ParseError(f"Invalid summary JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ParseError("Summary JSON root must be an object")

    status_obj = data.get("status")
    if not isinstance(status_obj, dict):
        raise ParseError("Summary JSON missing 'status' object")

    indicator = str(status_obj.get("indicator") or "none").strip().lower()
    if indicator not in ("none", "minor", "major", "critical", "maintenance"):
        indicator = "unknown"
    description = str(status_obj.get("description") or "Operational").strip()

    components_raw = data.get("components")
    components = components_raw if isinstance(components_raw, list) else []
    degraded: List[Dict[str, str]] = []
    total_count = 0
    for comp in components:
        if not isinstance(comp, dict):
            continue
        total_count += 1
        c_status = str(comp.get("status") or "operational").strip().lower()
        if c_status != "operational":
            degraded.append(
                {
                    "id": str(comp.get("id") or "")[:64],
                    "name": str(comp.get("name") or "Component")[:120],
                    "status": c_status[:40],
                }
            )

    return {
        "indicator": indicator,
        "description": description,
        "components_total": total_count,
        "components_degraded": len(degraded),
        "degraded_components": degraded[:25],
    }


def parse_incidents_payload(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Parse Statuspage v2 or incident.io incidents.json safely."""
    if not raw_bytes:
        raise ParseError("Empty incidents payload")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ParseError(f"Invalid incidents JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ParseError("Incidents JSON root must be an object")

    incidents_raw = data.get("incidents")
    if incidents_raw is None:
        return []
    if not isinstance(incidents_raw, list):
        raise ParseError("Incidents JSON 'incidents' field must be a list")

    now_ts = int(datetime.now(timezone.utc).timestamp())
    parsed: List[Dict[str, Any]] = []

    for item in incidents_raw:
        if not isinstance(item, dict):
            continue
        ext_id = str(item.get("id") or "").strip()
        if not ext_id:
            continue

        name = str(item.get("name") or "Unnamed incident").strip()
        status = str(item.get("status") or "investigating").strip().lower()
        impact = str(item.get("impact") or "none").strip().lower()
        if impact not in ("none", "minor", "major", "critical", "maintenance"):
            impact = "minor"

        shortlink = sanitize_safe_https_url(item.get("shortlink"))

        started_raw = item.get("started_at") or item.get("created_at")
        started_at, started_ts = parse_iso_timestamp(started_raw, fallback_ts=now_ts)

        updated_raw = item.get("updated_at") or started_raw
        updated_at, updated_ts = parse_iso_timestamp(updated_raw, fallback_ts=started_ts)

        resolved_raw = item.get("resolved_at")
        resolved_at: Optional[str] = None
        resolved_ts: Optional[int] = None
        duration_sec: Optional[int] = None
        if resolved_raw:
            resolved_at, resolved_ts = parse_iso_timestamp(resolved_raw, fallback_ts=updated_ts)
            duration_sec = max(0, resolved_ts - started_ts)

        updates = item.get("incident_updates")
        latest_body = ""
        update_count = 0
        if isinstance(updates, list):
            update_count = len(updates)
            if updates and isinstance(updates[0], dict):
                latest_body = str(updates[0].get("body") or "").strip()

        comps_raw = item.get("components")
        affected: List[str] = []
        if isinstance(comps_raw, list):
            for c in comps_raw:
                if isinstance(c, dict) and c.get("name"):
                    affected.append(str(c["name"])[:100])

        parsed.append(
            {
                "external_id": ext_id[:128],
                "name": name,
                "status": status[:40],
                "impact": impact,
                "shortlink": shortlink,
                "started_at": started_at,
                "started_ts": started_ts,
                "updated_at": updated_at,
                "updated_ts": updated_ts,
                "resolved_at": resolved_at,
                "resolved_ts": resolved_ts,
                "duration_sec": duration_sec,
                "latest_update_body": latest_body,
                "update_count": update_count,
                "affected_components": affected,
            }
        )

    return parsed


@dataclass
class _ProviderFetchBundle:
    spec: ProviderSpec
    summary_res: Optional[FetchResult] = None
    incidents_res: Optional[FetchResult] = None
    error: Optional[str] = None


class Ingestor:
    """Real-time polling coordinator with conditional HTTP, backoff, and pruning."""

    def __init__(
        self,
        config: Config,
        storage: Storage,
        fetcher: Callable[..., FetchResult] = safe_fetch,
        on_cycle_complete: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self.fetcher = fetcher
        self.on_cycle_complete = on_cycle_complete
        self._cycle_counter = 0

    def _fetch_provider(self, spec: ProviderSpec, state: Dict[str, Any]) -> _ProviderFetchBundle:
        bundle = _ProviderFetchBundle(spec=spec)
        try:
            bundle.summary_res = self.fetcher(
                spec.summary_url,
                allowed_hosts=ALLOWED_HOSTS,
                timeout=self.config.http_timeout_sec,
                max_bytes=self.config.max_response_bytes,
                etag=state.get("etag_summary"),
                last_modified=state.get("last_modified_summary"),
            )
            bundle.incidents_res = self.fetcher(
                spec.incidents_url,
                allowed_hosts=ALLOWED_HOSTS,
                timeout=self.config.http_timeout_sec,
                max_bytes=self.config.max_response_bytes,
                etag=state.get("etag_incidents"),
                last_modified=state.get("last_modified_incidents"),
            )
        except Exception as exc:
            bundle.error = str(exc)[:240]
        return bundle

    def run_once(self, force: bool = False) -> Dict[str, Any]:
        """Run one poll cycle across eligible providers and persist serially to SQLite."""
        self._cycle_counter += 1
        t0 = time.monotonic()
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        now_ts = int(now_dt.timestamp())

        existing = {p["provider_id"]: p for p in self.storage.list_providers()}
        eligible: List[Tuple[ProviderSpec, Dict[str, Any]]] = []
        skipped_backoff: List[str] = []

        for spec in PROVIDERS:
            st = existing.get(spec.provider_id, {})
            backoff_until = int(st.get("backoff_until") or 0)
            if not force and backoff_until > now_ts:
                skipped_backoff.append(spec.provider_id)
                continue
            eligible.append((spec, st))

        bundles: List[_ProviderFetchBundle] = []
        if eligible:
            with ThreadPoolExecutor(max_workers=min(4, len(eligible))) as pool:
                futures = [pool.submit(self._fetch_provider, spec, st) for spec, st in eligible]
                for fut in futures:
                    bundles.append(fut.result())

        providers_ok = 0
        not_modified_count = 0
        incidents_upserted = 0
        transitions_recorded = 0
        parse_errors = 0
        provider_results: Dict[str, str] = {pid: "backoff_skipped" for pid in skipped_backoff}

        for bundle in bundles:
            pid = bundle.spec.provider_id
            state = existing.get(pid, {})
            if bundle.error is not None:
                failures = int(state.get("consecutive_failures") or 0) + 1
                exp = min(self.config.max_backoff_sec, self.config.base_backoff_sec * (2 ** min(failures - 1, 6)))
                jitter = random.randint(0, max(1, int(exp * 0.2)))
                self.storage.record_provider_error(pid, bundle.error, now_ts + exp + jitter, now_iso)
                provider_results[pid] = f"error:{bundle.error}"
                continue

            s_res = bundle.summary_res
            i_res = bundle.incidents_res
            if s_res is None or i_res is None:
                provider_results[pid] = "error:missing_fetch_result"
                continue

            both_304 = s_res.not_modified and i_res.not_modified
            if both_304:
                self.storage.touch_provider_not_modified(
                    pid,
                    now_iso,
                    etag_summary=s_res.etag,
                    etag_incidents=i_res.etag,
                )
                providers_ok += 1
                not_modified_count += 1
                provider_results[pid] = "not_modified"
                continue

            had_parse_err = False
            if not s_res.not_modified:
                try:
                    parsed_sum = parse_summary_payload(s_res.body)
                    t_sum = self.storage.upsert_provider_summary(
                        provider_id=pid,
                        indicator=parsed_sum["indicator"],
                        description=parsed_sum["description"],
                        components_total=parsed_sum["components_total"],
                        components_degraded=parsed_sum["components_degraded"],
                        degraded_components=parsed_sum["degraded_components"],
                        etag_summary=s_res.etag,
                        last_modified_summary=s_res.last_modified,
                        observed_at=now_iso,
                        observed_ts=now_ts,
                    )
                    transitions_recorded += t_sum
                except ParseError as exc:
                    parse_errors += 1
                    had_parse_err = True
                    self.storage.record_provider_error(pid, f"summary_parse:{exc}", now_ts + 30, now_iso)
            else:
                self.storage.touch_provider_not_modified(pid, now_iso, etag_summary=s_res.etag)

            if not i_res.not_modified and not had_parse_err:
                try:
                    parsed_incs = parse_incidents_payload(i_res.body)
                    up_cnt, t_inc = self.storage.upsert_incidents(pid, parsed_incs)
                    self.storage.update_incidents_cache_headers(pid, i_res.etag, i_res.last_modified)
                    incidents_upserted += up_cnt
                    transitions_recorded += t_inc
                except ParseError as exc:
                    parse_errors += 1
                    had_parse_err = True
                    self.storage.record_provider_error(pid, f"incidents_parse:{exc}", now_ts + 30, now_iso)

            if not had_parse_err:
                providers_ok += 1
                provider_results[pid] = "ok"
            else:
                provider_results[pid] = "parse_error"

        pruned_rows = 0
        if self._cycle_counter % self.config.prune_every_n_cycles == 0:
            prune_res = self.storage.prune_old_records(
                retention_days=self.config.retention_days,
                max_incidents=self.config.max_incidents,
                max_transitions=self.config.max_transitions,
                max_poll_runs=self.config.max_poll_runs,
                now_ts=now_ts,
            )
            pruned_rows = prune_res["total_pruned"]

        duration_ms = int((time.monotonic() - t0) * 1000)
        self.storage.record_poll_run(
            started_at=now_iso,
            started_ts=now_ts,
            duration_ms=duration_ms,
            providers_checked=len(eligible),
            providers_ok=providers_ok,
            not_modified_count=not_modified_count,
            incidents_upserted=incidents_upserted,
            transitions_recorded=transitions_recorded,
            parse_errors=parse_errors,
            pruned_rows=pruned_rows,
        )

        summary = {
            "checked_at": now_iso,
            "duration_ms": duration_ms,
            "providers_checked": len(eligible),
            "providers_ok": providers_ok,
            "not_modified_count": not_modified_count,
            "incidents_upserted": incidents_upserted,
            "transitions_recorded": transitions_recorded,
            "parse_errors": parse_errors,
            "pruned_rows": pruned_rows,
            "provider_results": provider_results,
        }
        if self.on_cycle_complete is not None:
            self.on_cycle_complete(summary)
        return summary
