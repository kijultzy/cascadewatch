from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import queue
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from src.analytics import (
    compute_blast_radius,
    compute_provider_metrics,
    detect_cascade_clusters,
)
from src.config import Config, PROVIDER_MAP
from src.ingestor import Ingestor
from src.security import (
    BoundedRateLimiter,
    SECURITY_HEADERS,
    ValidationError,
    extract_client_ip,
    parse_enum_param,
    parse_int_param,
    parse_simulate_param,
    verify_admin_auth,
)
from src.storage import Storage


STATIC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "static"))

STATIC_ALLOWLIST: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


class SSEBroker:
    """Thread-safe Server-Sent Events client registry with bounded capacity."""

    def __init__(self, max_clients: int = 100, heartbeat_sec: int = 20) -> None:
        self.max_clients = max(1, int(max_clients))
        self.heartbeat_sec = max(1, int(heartbeat_sec))
        self._lock = threading.Lock()
        self._clients: List["queue.Queue[str]"] = []

    def subscribe(self) -> Optional["queue.Queue[str]"]:
        q: "queue.Queue[str]" = queue.Queue(maxsize=32)
        with self._lock:
            if len(self._clients) >= self.max_clients:
                return None
            self._clients.append(q)
            return q

    def unsubscribe(self, q: "queue.Queue[str]") -> None:
        with self._lock:
            self._clients = [c for c in self._clients if c is not q]

    def broadcast(self, event_name: str, payload: Dict[str, Any]) -> None:
        frame = f"event: {event_name}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            try:
                q.put_nowait(frame)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(frame)
                except queue.Empty:
                    pass
                except queue.Full:
                    pass

    def client_count(self) -> int:
        with self._lock:
            return len(self._clients)


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class CascadeWatchServer:
    """Encapsulated HTTP + SSE server and background poller lifecycle."""

    def __init__(self, config: Config, storage: Storage, ingestor: Optional[Ingestor] = None) -> None:
        self.config = config
        self.storage = storage
        self.sse_broker = SSEBroker(
            max_clients=config.max_sse_clients,
            heartbeat_sec=config.sse_heartbeat_sec,
        )
        self.rate_limiter = BoundedRateLimiter(
            max_requests=config.rate_limit_requests,
            window_sec=config.rate_limit_window_sec,
            max_keys=config.rate_limit_max_keys,
        )
        self.ingestor = ingestor or Ingestor(
            config=config,
            storage=storage,
            on_cycle_complete=self._on_cycle_complete,
        )
        if self.ingestor.on_cycle_complete is None:
            self.ingestor.on_cycle_complete = self._on_cycle_complete

        self._stop_event = threading.Event()
        self._poller_thread: Optional[threading.Thread] = None
        self._httpd = _QuietThreadingHTTPServer(
            (config.host, config.port),
            self._build_handler(),
        )
        self.port = int(self._httpd.server_address[1])

    def _on_cycle_complete(self, poll_summary: Dict[str, Any]) -> None:
        if self.sse_broker.client_count() <= 0:
            return
        overview = self.build_overview()
        overview["poll_cycle"] = poll_summary
        self.sse_broker.broadcast("update", overview)

    def build_overview(self, overrides: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        providers = self.storage.list_providers()
        recent_incidents = self.storage.list_recent_incidents_window(days=30)
        provider_metrics = compute_provider_metrics(providers, recent_incidents)
        blast = compute_blast_radius(provider_metrics, overrides=overrides)
        cascades = detect_cascade_clusters(recent_incidents, window_min=self.config.cascade_window_min)
        last_poll = self.storage.get_last_poll_run()
        active_incidents = [i for i in recent_incidents if i.get("is_active")]
        return {
            "global_posture": blast["global_posture"],
            "global_risk_score": blast["global_risk_score"],
            "degraded_provider_count": blast["degraded_provider_count"],
            "active_incident_count": len(active_incidents),
            "cascade_cluster_count": len(cascades),
            "active_cascade_count": sum(1 for c in cascades if c["is_active"]),
            "sse_clients": self.sse_broker.client_count(),
            "ai_gateway_advice": blast["ai_gateway_advice"],
            "providers": provider_metrics,
            "workloads": blast["workloads"],
            "cascades": cascades[:10],
            "last_poll": last_poll,
        }

    def start_background_poller(self, initial_poll: bool = True) -> None:
        if self._poller_thread is not None and self._poller_thread.is_alive():
            return

        def _loop() -> None:
            if initial_poll and not self._stop_event.is_set():
                try:
                    self.ingestor.run_once(force=False)
                except Exception:
                    pass
            while not self._stop_event.wait(self.config.poll_interval_sec):
                try:
                    self.ingestor.run_once(force=False)
                except Exception:
                    pass

        self._poller_thread = threading.Thread(
            target=_loop,
            name="cascadewatch-poller",
            daemon=True,
        )
        self._poller_thread.start()

    def serve_forever(self) -> None:
        self._httpd.serve_forever(poll_interval=0.5)

    def shutdown(self) -> None:
        self._stop_event.set()
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._poller_thread is not None and self._poller_thread.is_alive():
            self._poller_thread.join(timeout=3.0)

    def _build_handler(self):
        app = self

        class RequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_security_headers(self) -> None:
                for k, v in SECURITY_HEADERS.items():
                    self.send_header(k, v)

            def _send_json(
                self,
                status: int,
                payload: Dict[str, Any],
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _send_static(self, filename: str, content_type: str) -> None:
                path = os.path.join(STATIC_DIR, filename)
                if not os.path.isfile(path):
                    self._send_json(404, {"error": "Static asset not found"})
                    return
                with open(path, "rb") as fh:
                    raw = fh.read()
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_rate_limit(self) -> bool:
                client_ip = extract_client_ip(
                    self.client_address[0] if self.client_address else "unknown",
                    self.headers,
                    trust_proxy=app.config.trust_proxy,
                )
                allowed, retry_after = app.rate_limiter.allow(client_ip)
                if not allowed:
                    self._send_json(
                        429,
                        {"error": "Rate limit exceeded", "retry_after_sec": retry_after},
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return False
                return True

            def _handle_sse(self) -> None:
                q = app.sse_broker.subscribe()
                if q is None:
                    self._send_json(503, {"error": "SSE client capacity reached"})
                    return

                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()

                try:
                    snapshot = app.build_overview()
                    init_frame = (
                        f"event: snapshot\ndata: {json.dumps(snapshot, separators=(',', ':'))}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(init_frame)
                    self.wfile.flush()

                    while not app._stop_event.is_set():
                        try:
                            frame = q.get(timeout=float(app.sse_broker.heartbeat_sec))
                            self.wfile.write(frame.encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keep-alive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    self.close_connection = True
                    app.sse_broker.unsubscribe(q)

            def do_GET(self) -> None:
                parsed = urlparse(self.path)
                route = parsed.path

                if route in STATIC_ALLOWLIST:
                    filename, ctype = STATIC_ALLOWLIST[route]
                    self._send_static(filename, ctype)
                    return

                if route == "/health":
                    snap = app.storage.health_snapshot()
                    snap["sse_clients"] = app.sse_broker.client_count()
                    self._send_json(200, snap)
                    return

                if route.startswith("/api/"):
                    if not self._check_rate_limit():
                        return

                qs = parse_qs(parsed.query, keep_blank_values=False)

                if route == "/api/overview":
                    self._send_json(200, app.build_overview())
                    return

                if route == "/api/providers":
                    providers = app.storage.list_providers()
                    recent = app.storage.list_recent_incidents_window(days=30)
                    metrics = compute_provider_metrics(providers, recent)
                    self._send_json(200, {"providers": metrics})
                    return

                if route == "/api/incidents":
                    try:
                        prov = (qs.get("provider", [""])[0] or "").strip().lower()
                        if prov and prov != "all" and prov not in PROVIDER_MAP:
                            raise ValidationError(f"Unknown provider '{prov}'")
                        status = parse_enum_param(
                            qs.get("status", [None])[0],
                            {"all", "active", "resolved"},
                            "all",
                            "status",
                        )
                        impact = parse_enum_param(
                            qs.get("impact", [None])[0],
                            {"all", "none", "maintenance", "minor", "major", "critical"},
                            "all",
                            "impact",
                        )
                        q_text = (qs.get("q", [""])[0] or "").strip()[:100]
                        limit = parse_int_param(qs.get("limit", [None])[0], 30, 1, 100, "limit")
                        offset = parse_int_param(qs.get("offset", [None])[0], 0, 0, 5000, "offset")
                    except ValidationError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return

                    items, total = app.storage.list_incidents(
                        provider=prov or None,
                        status=status,
                        impact=impact,
                        q=q_text or None,
                        limit=limit,
                        offset=offset,
                    )
                    self._send_json(
                        200,
                        {"total": total, "limit": limit, "offset": offset, "incidents": items},
                    )
                    return

                if route == "/api/transitions":
                    try:
                        prov = (qs.get("provider", [""])[0] or "").strip().lower()
                        if prov and prov != "all" and prov not in PROVIDER_MAP:
                            raise ValidationError(f"Unknown provider '{prov}'")
                        limit = parse_int_param(qs.get("limit", [None])[0], 30, 1, 100, "limit")
                    except ValidationError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return

                    rows = app.storage.list_transitions(limit=limit, provider=prov or None)
                    self._send_json(200, {"transitions": rows})
                    return

                if route == "/api/blast-radius":
                    try:
                        overrides = parse_simulate_param(
                            qs.get("simulate", [None])[0],
                            PROVIDER_MAP.keys(),
                        )
                    except ValidationError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return

                    providers = app.storage.list_providers()
                    recent = app.storage.list_recent_incidents_window(days=30)
                    metrics = compute_provider_metrics(providers, recent)
                    self._send_json(200, compute_blast_radius(metrics, overrides=overrides))
                    return

                if route == "/api/stream":
                    self._handle_sse()
                    return

                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                parsed = urlparse(self.path)
                route = parsed.path

                if route in ("/api/admin/ingest", "/api/admin/prune"):
                    if not self._check_rate_limit():
                        return
                    code, msg = verify_admin_auth(
                        self.headers.get("Authorization"),
                        app.config.admin_token,
                    )
                    if code != 200:
                        self._send_json(code, {"error": msg})
                        return

                    if route == "/api/admin/ingest":
                        result = app.ingestor.run_once(force=True)
                        self._send_json(200, {"action": "ingest", "result": result})
                        return

                    prune_res = app.storage.prune_old_records(
                        retention_days=app.config.retention_days,
                        max_incidents=app.config.max_incidents,
                        max_transitions=app.config.max_transitions,
                        max_poll_runs=app.config.max_poll_runs,
                    )
                    self._send_json(200, {"action": "prune", "result": prune_res})
                    return

                if route in STATIC_ALLOWLIST or route in (
                    "/health",
                    "/api/overview",
                    "/api/providers",
                    "/api/incidents",
                    "/api/transitions",
                    "/api/blast-radius",
                    "/api/stream",
                ):
                    self._send_json(405, {"error": "Method not allowed"})
                    return

                self._send_json(404, {"error": "Not found"})

            def do_PUT(self) -> None:
                self._send_json(405, {"error": "Method not allowed"})

            def do_DELETE(self) -> None:
                self._send_json(405, {"error": "Method not allowed"})

        return RequestHandler
