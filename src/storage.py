from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sqlite3
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from src.config import ProviderSpec


def _utc_now() -> Tuple[str, int]:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ"), int(now.timestamp())


class Storage:
    """SQLite WAL storage layer with idempotent deduplication and auto-pruning."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.execute("PRAGMA cache_size = -8000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self, providers: Iterable[ProviderSpec] = ()) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS providers (
                    provider_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    indicator TEXT NOT NULL DEFAULT 'unknown',
                    description TEXT NOT NULL DEFAULT 'Pending initial poll',
                    components_total INTEGER NOT NULL DEFAULT 0,
                    components_degraded INTEGER NOT NULL DEFAULT 0,
                    degraded_list_json TEXT NOT NULL DEFAULT '[]',
                    etag_summary TEXT,
                    etag_incidents TEXT,
                    last_modified_summary TEXT,
                    last_modified_incidents TEXT,
                    last_poll_at TEXT,
                    last_ok_at TEXT,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    backoff_until INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE,
                    external_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    impact TEXT NOT NULL,
                    shortlink TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    started_ts INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    updated_ts INTEGER NOT NULL,
                    resolved_at TEXT,
                    resolved_ts INTEGER,
                    duration_sec INTEGER,
                    latest_update_body TEXT NOT NULL DEFAULT '',
                    update_count INTEGER NOT NULL DEFAULT 0,
                    affected_components_json TEXT NOT NULL DEFAULT '[]',
                    UNIQUE(provider_id, external_id)
                );

                CREATE TABLE IF NOT EXISTS state_transitions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedup_key TEXT NOT NULL UNIQUE,
                    provider_id TEXT NOT NULL REFERENCES providers(provider_id) ON DELETE CASCADE,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    entity_name TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    observed_ts INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS poll_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    started_ts INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    providers_checked INTEGER NOT NULL,
                    providers_ok INTEGER NOT NULL,
                    not_modified_count INTEGER NOT NULL,
                    incidents_upserted INTEGER NOT NULL,
                    transitions_recorded INTEGER NOT NULL,
                    parse_errors INTEGER NOT NULL,
                    pruned_rows INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_updated_ts
                    ON incidents(updated_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_provider_status
                    ON incidents(provider_id, status, updated_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_started_ts
                    ON incidents(started_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_transitions_observed_ts
                    ON state_transitions(observed_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_poll_runs_started_ts
                    ON poll_runs(started_ts DESC);
                """
            )
            for p in providers:
                conn.execute(
                    """
                    INSERT INTO providers (provider_id, name, layer, base_url)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(provider_id) DO UPDATE SET
                        name = excluded.name,
                        layer = excluded.layer,
                        base_url = excluded.base_url
                    """,
                    (p.provider_id, p.name, p.layer, p.base_url),
                )

    def list_providers(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM providers
                ORDER BY CASE provider_id
                    WHEN 'openai' THEN 1
                    WHEN 'anthropic' THEN 2
                    WHEN 'cloudflare' THEN 3
                    WHEN 'github' THEN 4
                    WHEN 'vercel' THEN 5
                    WHEN 'supabase' THEN 6
                    WHEN 'digitalocean' THEN 7
                    WHEN 'npm' THEN 8
                    ELSE 99
                END, provider_id
                """
            ).fetchall()
        result: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["degraded_components"] = json.loads(item.pop("degraded_list_json") or "[]")
            except json.JSONDecodeError:
                item["degraded_components"] = []
            result.append(item)
        return result

    def get_provider(self, provider_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM providers WHERE provider_id = ?",
                (provider_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        try:
            item["degraded_components"] = json.loads(item.pop("degraded_list_json") or "[]")
        except json.JSONDecodeError:
            item["degraded_components"] = []
        return item

    def upsert_provider_summary(
        self,
        provider_id: str,
        indicator: str,
        description: str,
        components_total: int,
        components_degraded: int,
        degraded_components: List[Dict[str, str]],
        etag_summary: Optional[str],
        last_modified_summary: Optional[str],
        observed_at: str,
        observed_ts: int,
    ) -> int:
        """Update provider summary and record provider-level transitions idempotently."""
        transitions = 0
        degraded_json = json.dumps(degraded_components[:25], separators=(",", ":"))
        with self._connect() as conn:
            prev = conn.execute(
                "SELECT indicator, name FROM providers WHERE provider_id = ?",
                (provider_id,),
            ).fetchone()
            prev_ind = prev["indicator"] if prev else "unknown"
            prov_name = prev["name"] if prev else provider_id

            conn.execute(
                """
                UPDATE providers SET
                    indicator = ?,
                    description = ?,
                    components_total = ?,
                    components_degraded = ?,
                    degraded_list_json = ?,
                    etag_summary = COALESCE(?, etag_summary),
                    last_modified_summary = COALESCE(?, last_modified_summary),
                    last_poll_at = ?,
                    last_ok_at = ?,
                    consecutive_failures = 0,
                    backoff_until = 0,
                    last_error = NULL
                WHERE provider_id = ?
                """,
                (
                    indicator,
                    description[:240],
                    int(components_total),
                    int(components_degraded),
                    degraded_json,
                    etag_summary,
                    last_modified_summary,
                    observed_at,
                    observed_at,
                    provider_id,
                ),
            )

            if prev_ind != indicator:
                dedup_key = f"provider:{provider_id}:{prev_ind}->{indicator}:{observed_ts // 60}"
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO state_transitions (
                        dedup_key, provider_id, entity_type, entity_id, entity_name,
                        from_state, to_state, severity, observed_at, observed_ts
                    ) VALUES (?, ?, 'provider', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dedup_key,
                        provider_id,
                        provider_id,
                        prov_name,
                        prev_ind,
                        indicator,
                        indicator,
                        observed_at,
                        observed_ts,
                    ),
                )
                transitions += cur.rowcount
        return transitions

    def touch_provider_not_modified(
        self,
        provider_id: str,
        observed_at: str,
        etag_summary: Optional[str] = None,
        etag_incidents: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE providers SET
                    etag_summary = COALESCE(?, etag_summary),
                    etag_incidents = COALESCE(?, etag_incidents),
                    last_poll_at = ?,
                    last_ok_at = ?,
                    consecutive_failures = 0,
                    backoff_until = 0,
                    last_error = NULL
                WHERE provider_id = ?
                """,
                (etag_summary, etag_incidents, observed_at, observed_at, provider_id),
            )

    def update_incidents_cache_headers(
        self,
        provider_id: str,
        etag_incidents: Optional[str],
        last_modified_incidents: Optional[str],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE providers SET
                    etag_incidents = COALESCE(?, etag_incidents),
                    last_modified_incidents = COALESCE(?, last_modified_incidents)
                WHERE provider_id = ?
                """,
                (etag_incidents, last_modified_incidents, provider_id),
            )

    def record_provider_error(
        self,
        provider_id: str,
        error_msg: str,
        backoff_until: int,
        observed_at: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE providers SET
                    last_poll_at = ?,
                    consecutive_failures = consecutive_failures + 1,
                    backoff_until = ?,
                    last_error = ?
                WHERE provider_id = ?
                """,
                (observed_at, int(backoff_until), error_msg[:240], provider_id),
            )

    def upsert_incidents(self, provider_id: str, incidents: List[Dict[str, Any]]) -> Tuple[int, int]:
        """Idempotently upsert incidents and record incident status transitions."""
        if not incidents:
            return 0, 0
        upserted = 0
        transitions = 0
        with self._connect() as conn:
            for inc in incidents:
                ext_id = inc["external_id"]
                existing = conn.execute(
                    "SELECT status, updated_ts FROM incidents WHERE provider_id = ? AND external_id = ?",
                    (provider_id, ext_id),
                ).fetchone()
                prev_status = existing["status"] if existing else None

                affected_json = json.dumps(inc.get("affected_components", [])[:20], separators=(",", ":"))
                cur = conn.execute(
                    """
                    INSERT INTO incidents (
                        provider_id, external_id, name, status, impact, shortlink,
                        started_at, started_ts, updated_at, updated_ts,
                        resolved_at, resolved_ts, duration_sec,
                        latest_update_body, update_count, affected_components_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(provider_id, external_id) DO UPDATE SET
                        name = excluded.name,
                        status = excluded.status,
                        impact = excluded.impact,
                        shortlink = CASE WHEN excluded.shortlink != '' THEN excluded.shortlink ELSE incidents.shortlink END,
                        started_at = excluded.started_at,
                        started_ts = excluded.started_ts,
                        updated_at = excluded.updated_at,
                        updated_ts = excluded.updated_ts,
                        resolved_at = excluded.resolved_at,
                        resolved_ts = excluded.resolved_ts,
                        duration_sec = excluded.duration_sec,
                        latest_update_body = excluded.latest_update_body,
                        update_count = excluded.update_count,
                        affected_components_json = excluded.affected_components_json
                    WHERE excluded.updated_ts >= incidents.updated_ts
                    """,
                    (
                        provider_id,
                        ext_id,
                        inc["name"][:300],
                        inc["status"],
                        inc["impact"],
                        inc.get("shortlink", ""),
                        inc["started_at"],
                        int(inc["started_ts"]),
                        inc["updated_at"],
                        int(inc["updated_ts"]),
                        inc.get("resolved_at"),
                        inc.get("resolved_ts"),
                        inc.get("duration_sec"),
                        inc.get("latest_update_body", "")[:1000],
                        int(inc.get("update_count", 0)),
                        affected_json,
                    ),
                )
                if cur.rowcount > 0:
                    upserted += 1

                if prev_status != inc["status"]:
                    from_st = prev_status if prev_status is not None else "new"
                    dedup_key = f"inc:{provider_id}:{ext_id}:{from_st}->{inc['status']}:{inc['updated_ts']}"
                    tcur = conn.execute(
                        """
                        INSERT OR IGNORE INTO state_transitions (
                            dedup_key, provider_id, entity_type, entity_id, entity_name,
                            from_state, to_state, severity, observed_at, observed_ts
                        ) VALUES (?, ?, 'incident', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dedup_key,
                            provider_id,
                            ext_id,
                            inc["name"][:240],
                            from_st,
                            inc["status"],
                            inc["impact"],
                            inc["updated_at"],
                            int(inc["updated_ts"]),
                        ),
                    )
                    transitions += tcur.rowcount
        return upserted, transitions

    def list_incidents(
        self,
        provider: Optional[str] = None,
        status: str = "all",
        impact: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 30,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        where: List[str] = []
        params: List[Any] = []

        if provider and provider != "all":
            where.append("i.provider_id = ?")
            params.append(provider)

        if status == "active":
            where.append("i.status NOT IN ('resolved', 'completed', 'postmortem')")
        elif status == "resolved":
            where.append("i.status IN ('resolved', 'completed', 'postmortem')")

        if impact and impact != "all":
            where.append("i.impact = ?")
            params.append(impact)

        if q:
            like = f"%{q}%"
            where.append("(i.name LIKE ? OR i.latest_update_body LIKE ? OR p.name LIKE ?)")
            params.extend([like, like, like])

        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        with self._connect() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM incidents i JOIN providers p ON p.provider_id = i.provider_id {where_sql}",
                params,
            ).fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            rows = conn.execute(
                f"""
                SELECT i.*, p.name AS provider_name, p.layer AS provider_layer
                FROM incidents i
                JOIN providers p ON p.provider_id = i.provider_id
                {where_sql}
                ORDER BY
                    CASE WHEN i.status NOT IN ('resolved', 'completed', 'postmortem') THEN 0 ELSE 1 END,
                    i.updated_ts DESC,
                    i.id DESC
                LIMIT ? OFFSET ?
                """,
                params + [int(limit), int(offset)],
            ).fetchall()

        items: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["affected_components"] = json.loads(item.pop("affected_components_json") or "[]")
            except json.JSONDecodeError:
                item["affected_components"] = []
            item["is_active"] = item["status"] not in ("resolved", "completed", "postmortem")
            items.append(item)
        return items, total

    def list_recent_incidents_window(self, days: int = 30, now_ts: Optional[int] = None) -> List[Dict[str, Any]]:
        ts = int(datetime.now(timezone.utc).timestamp()) if now_ts is None else int(now_ts)
        cutoff = ts - (max(1, int(days)) * 86400)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT i.*, p.name AS provider_name, p.layer AS provider_layer
                FROM incidents i
                JOIN providers p ON p.provider_id = i.provider_id
                WHERE i.started_ts >= ? OR i.status NOT IN ('resolved', 'completed', 'postmortem')
                ORDER BY i.started_ts DESC
                """,
                (cutoff,),
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item.pop("affected_components_json", None)
            item["is_active"] = item["status"] not in ("resolved", "completed", "postmortem")
            items.append(item)
        return items

    def list_transitions(self, limit: int = 30, provider: Optional[str] = None) -> List[Dict[str, Any]]:
        where_sql = ""
        params: List[Any] = []
        if provider and provider != "all":
            where_sql = "WHERE t.provider_id = ?"
            params.append(provider)
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT t.*, p.name AS provider_name
                FROM state_transitions t
                JOIN providers p ON p.provider_id = t.provider_id
                {where_sql}
                ORDER BY t.observed_ts DESC, t.id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def record_poll_run(
        self,
        started_at: str,
        started_ts: int,
        duration_ms: int,
        providers_checked: int,
        providers_ok: int,
        not_modified_count: int,
        incidents_upserted: int,
        transitions_recorded: int,
        parse_errors: int,
        pruned_rows: int = 0,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO poll_runs (
                    started_at, started_ts, duration_ms, providers_checked, providers_ok,
                    not_modified_count, incidents_upserted, transitions_recorded,
                    parse_errors, pruned_rows
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    started_at,
                    int(started_ts),
                    int(duration_ms),
                    int(providers_checked),
                    int(providers_ok),
                    int(not_modified_count),
                    int(incidents_upserted),
                    int(transitions_recorded),
                    int(parse_errors),
                    int(pruned_rows),
                ),
            )

    def get_last_poll_run(self) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM poll_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    def prune_old_records(
        self,
        retention_days: int = 30,
        max_incidents: int = 5000,
        max_transitions: int = 10000,
        max_poll_runs: int = 2000,
        now_ts: Optional[int] = None,
    ) -> Dict[str, int]:
        """Delete expired resolved records and enforce table row caps."""
        ts = int(datetime.now(timezone.utc).timestamp()) if now_ts is None else int(now_ts)
        cutoff = ts - (max(1, int(retention_days)) * 86400)
        deleted_incidents = 0
        deleted_transitions = 0
        deleted_polls = 0

        with self._connect() as conn:
            c1 = conn.execute(
                """
                DELETE FROM incidents
                WHERE status IN ('resolved', 'completed', 'postmortem')
                  AND updated_ts < ?
                """,
                (cutoff,),
            )
            deleted_incidents += max(0, c1.rowcount)

            c2 = conn.execute(
                """
                DELETE FROM incidents
                WHERE id IN (
                    SELECT id FROM incidents
                    WHERE status IN ('resolved', 'completed', 'postmortem')
                    ORDER BY updated_ts DESC, id DESC
                    LIMIT -1 OFFSET ?
                )
                """,
                (max(1, int(max_incidents)),),
            )
            deleted_incidents += max(0, c2.rowcount)

            c3 = conn.execute(
                "DELETE FROM state_transitions WHERE observed_ts < ?",
                (cutoff,),
            )
            deleted_transitions += max(0, c3.rowcount)

            c4 = conn.execute(
                """
                DELETE FROM state_transitions
                WHERE id IN (
                    SELECT id FROM state_transitions
                    ORDER BY observed_ts DESC, id DESC
                    LIMIT -1 OFFSET ?
                )
                """,
                (max(1, int(max_transitions)),),
            )
            deleted_transitions += max(0, c4.rowcount)

            c5 = conn.execute(
                "DELETE FROM poll_runs WHERE started_ts < ?",
                (cutoff,),
            )
            deleted_polls += max(0, c5.rowcount)

            c6 = conn.execute(
                """
                DELETE FROM poll_runs
                WHERE id IN (
                    SELECT id FROM poll_runs
                    ORDER BY started_ts DESC, id DESC
                    LIMIT -1 OFFSET ?
                )
                """,
                (max(1, int(max_poll_runs)),),
            )
            deleted_polls += max(0, c6.rowcount)

        total_pruned = deleted_incidents + deleted_transitions + deleted_polls
        return {
            "incidents_pruned": deleted_incidents,
            "transitions_pruned": deleted_transitions,
            "poll_runs_pruned": deleted_polls,
            "total_pruned": total_pruned,
        }

    def health_snapshot(self) -> Dict[str, Any]:
        now_iso, _ = _utc_now()
        with self._connect() as conn:
            ping = conn.execute("SELECT 1").fetchone()[0]
            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            providers_count = conn.execute("SELECT COUNT(*) FROM providers").fetchone()[0]
            incidents_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            active_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('resolved', 'completed', 'postmortem')"
            ).fetchone()[0]
            transitions_count = conn.execute("SELECT COUNT(*) FROM state_transitions").fetchone()[0]
            last_poll = conn.execute(
                "SELECT started_at, duration_ms, providers_ok, parse_errors FROM poll_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            last_ok = conn.execute(
                "SELECT MAX(last_ok_at) FROM providers"
            ).fetchone()[0]
        return {
            "status": "ok" if ping == 1 else "degraded",
            "checked_at": now_iso,
            "db_path": self.db_path,
            "journal_mode": str(journal_mode),
            "counts": {
                "providers": int(providers_count),
                "incidents": int(incidents_count),
                "active_incidents": int(active_incidents),
                "transitions": int(transitions_count),
            },
            "last_ok_at": last_ok,
            "last_poll": dict(last_poll) if last_poll else None,
        }
