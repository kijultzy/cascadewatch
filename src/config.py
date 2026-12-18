from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Dict, FrozenSet, Tuple


@dataclass(frozen=True)
class ProviderSpec:
    """Static definition of an allowed upstream public status provider."""

    provider_id: str
    name: str
    layer: str
    base_url: str
    host: str

    @property
    def summary_url(self) -> str:
        return f"{self.base_url}/api/v2/summary.json"

    @property
    def incidents_url(self) -> str:
        return f"{self.base_url}/api/v2/incidents.json"


PROVIDERS: Tuple[ProviderSpec, ...] = (
    ProviderSpec(
        provider_id="openai",
        name="OpenAI",
        layer="AI Inference",
        base_url="https://status.openai.com",
        host="status.openai.com",
    ),
    ProviderSpec(
        provider_id="anthropic",
        name="Anthropic",
        layer="AI Inference",
        base_url="https://status.claude.com",
        host="status.claude.com",
    ),
    ProviderSpec(
        provider_id="cloudflare",
        name="Cloudflare",
        layer="Edge & DNS",
        base_url="https://www.cloudflarestatus.com",
        host="www.cloudflarestatus.com",
    ),
    ProviderSpec(
        provider_id="github",
        name="GitHub",
        layer="Dev & CI/CD",
        base_url="https://www.githubstatus.com",
        host="www.githubstatus.com",
    ),
    ProviderSpec(
        provider_id="vercel",
        name="Vercel",
        layer="Hosting & Edge",
        base_url="https://www.vercel-status.com",
        host="www.vercel-status.com",
    ),
    ProviderSpec(
        provider_id="supabase",
        name="Supabase",
        layer="Data & Auth",
        base_url="https://status.supabase.com",
        host="status.supabase.com",
    ),
    ProviderSpec(
        provider_id="digitalocean",
        name="DigitalOcean",
        layer="Cloud Compute",
        base_url="https://status.digitalocean.com",
        host="status.digitalocean.com",
    ),
    ProviderSpec(
        provider_id="npm",
        name="npm",
        layer="Build Supply Chain",
        base_url="https://status.npmjs.org",
        host="status.npmjs.org",
    ),
)

PROVIDER_MAP: Dict[str, ProviderSpec] = {p.provider_id: p for p in PROVIDERS}
ALLOWED_HOSTS: FrozenSet[str] = frozenset(p.host.lower() for p in PROVIDERS)


def _env_int(name: str, default: int, min_val: int, max_val: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(min_val, min(max_val, val))


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    """Runtime configuration parsed from environment variables."""

    host: str = "127.0.0.1"
    port: int = 8090
    db_path: str = "./cascadewatch.db"
    poll_interval_sec: int = 120
    retention_days: int = 30
    max_incidents: int = 5000
    max_transitions: int = 10000
    max_poll_runs: int = 2000
    prune_every_n_cycles: int = 30
    http_timeout_sec: int = 10
    max_response_bytes: int = 5_242_880
    max_sse_clients: int = 100
    sse_heartbeat_sec: int = 20
    rate_limit_requests: int = 120
    rate_limit_window_sec: int = 60
    rate_limit_max_keys: int = 10000
    trust_proxy: bool = False
    admin_token: str = ""
    cascade_window_min: int = 90
    base_backoff_sec: int = 30
    max_backoff_sec: int = 900

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            host=os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_env_int("PORT", 8090, 0, 65535),
            db_path=os.environ.get("DB_PATH", "./cascadewatch.db").strip() or "./cascadewatch.db",
            poll_interval_sec=_env_int("POLL_INTERVAL_SEC", 120, 15, 86400),
            retention_days=_env_int("RETENTION_DAYS", 30, 1, 3650),
            max_incidents=_env_int("MAX_INCIDENTS", 5000, 100, 100000),
            max_transitions=_env_int("MAX_TRANSITIONS", 10000, 100, 200000),
            max_poll_runs=_env_int("MAX_POLL_RUNS", 2000, 50, 50000),
            prune_every_n_cycles=_env_int("PRUNE_EVERY_N_CYCLES", 30, 1, 1000),
            http_timeout_sec=_env_int("HTTP_TIMEOUT_SEC", 10, 2, 60),
            max_response_bytes=_env_int("MAX_RESPONSE_BYTES", 5_242_880, 65536, 20_971_520),
            max_sse_clients=_env_int("MAX_SSE_CLIENTS", 100, 1, 2000),
            sse_heartbeat_sec=_env_int("SSE_HEARTBEAT_SEC", 20, 5, 120),
            rate_limit_requests=_env_int("RATE_LIMIT_REQUESTS", 120, 1, 10000),
            rate_limit_window_sec=_env_int("RATE_LIMIT_WINDOW_SEC", 60, 1, 3600),
            rate_limit_max_keys=_env_int("RATE_LIMIT_MAX_KEYS", 10000, 10, 100000),
            trust_proxy=_env_bool("TRUST_PROXY", False),
            admin_token=os.environ.get("ADMIN_TOKEN", "").strip(),
            cascade_window_min=_env_int("CASCADE_WINDOW_MIN", 90, 5, 720),
            base_backoff_sec=_env_int("BASE_BACKOFF_SEC", 30, 5, 600),
            max_backoff_sec=_env_int("MAX_BACKOFF_SEC", 900, 30, 7200),
        )
