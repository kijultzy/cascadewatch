from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import tempfile
import unittest

from src.analytics import (
    compute_blast_radius,
    compute_provider_metrics,
    detect_cascade_clusters,
)
from src.config import PROVIDERS
from src.ingestor import (
    ParseError,
    parse_incidents_payload,
    parse_iso_timestamp,
    parse_summary_payload,
)
from src.storage import Storage


class TestStorageAndParser(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.storage = Storage(self.db_path)
        self.storage.init_db(PROVIDERS)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_wal_mode_and_provider_seed(self) -> None:
        snap = self.storage.health_snapshot()
        self.assertEqual(snap["status"], "ok")
        self.assertEqual(snap["journal_mode"].lower(), "wal")
        self.assertEqual(snap["counts"]["providers"], 8)

    def test_parse_summary_valid_and_incidentio(self) -> None:
        payload = json.dumps(
            {
                "status": {"indicator": "minor", "description": "Partial Degradation"},
                "components": [
                    {"id": "c1", "name": "Chat API", "status": "degraded_performance"},
                    {"id": "c2", "name": "Embeddings", "status": "operational"},
                ],
            }
        ).encode("utf-8")
        res = parse_summary_payload(payload)
        self.assertEqual(res["indicator"], "minor")
        self.assertEqual(res["components_total"], 2)
        self.assertEqual(res["components_degraded"], 1)
        self.assertEqual(res["degraded_components"][0]["name"], "Chat API")

    def test_parse_summary_empty_and_malformed(self) -> None:
        with self.assertRaises(ParseError):
            parse_summary_payload(b"")
        with self.assertRaises(ParseError):
            parse_summary_payload(b"{bad json")
        with self.assertRaises(ParseError):
            parse_summary_payload(b'{"no_status": true}')

    def test_parse_incidents_valid_and_missing_optional_fields(self) -> None:
        payload = json.dumps(
            {
                "incidents": [
                    {
                        "id": "inc-100",
                        "name": "Elevated 5xx errors",
                        "status": "resolved",
                        "impact": "major",
                        "created_at": "2026-12-18T10:00:00.123456789Z",
                        "updated_at": "2026-12-18T10:30:00Z",
                        "resolved_at": "2026-12-18T10:30:00Z",
                        "incident_updates": [{"body": "Mitigated via failover."}],
                    },
                    {
                        "id": "inc-101",
                        "name": "Active investigation",
                        "status": "investigating",
                        "impact": "minor",
                        "created_at": "2026-12-18T11:00:00-08:00",
                        "updated_at": "2026-12-18T11:05:00-08:00",
                    },
                ]
            }
        ).encode("utf-8")
        items = parse_incidents_payload(payload)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["duration_sec"], 1800)
        self.assertEqual(items[0]["shortlink"], "")
        self.assertEqual(items[1]["started_at"], "2026-12-18T19:00:00Z")
        self.assertIsNone(items[1]["resolved_at"])

        empty_items = parse_incidents_payload(b'{"incidents": null}')
        self.assertEqual(empty_items, [])

        with self.assertRaises(ParseError):
            parse_incidents_payload(b"")
        with self.assertRaises(ParseError):
            parse_incidents_payload(b'{"incidents": "not-a-list"}')

    def test_iso_timestamp_normalization(self) -> None:
        iso, ts = parse_iso_timestamp("2026-12-18T12:00:00Z")
        self.assertEqual(iso, "2026-12-18T12:00:00Z")
        self.assertEqual(ts, int(datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc).timestamp()))

    def test_incident_and_transition_deduplication(self) -> None:
        sample = [
            {
                "external_id": "dup-1",
                "name": "API Latency Spike",
                "status": "investigating",
                "impact": "minor",
                "shortlink": "https://status.openai.com/incidents/dup-1",
                "started_at": "2026-12-18T10:00:00Z",
                "started_ts": 1797588000,
                "updated_at": "2026-12-18T10:05:00Z",
                "updated_ts": 1797588300,
                "resolved_at": None,
                "resolved_ts": None,
                "duration_sec": None,
                "latest_update_body": "Investigating elevated latency",
                "update_count": 1,
                "affected_components": ["API"],
            }
        ]
        up1, tr1 = self.storage.upsert_incidents("openai", sample)
        up2, tr2 = self.storage.upsert_incidents("openai", sample)
        self.assertEqual(up1, 1)
        self.assertEqual(tr1, 1)
        self.assertEqual(up2, 1)
        self.assertEqual(tr2, 0)

        items, total = self.storage.list_incidents(provider="openai")
        self.assertEqual(total, 1)
        self.assertEqual(len(items), 1)
        transitions = self.storage.list_transitions(provider="openai")
        self.assertEqual(len(transitions), 1)

    def test_auto_pruning_deletes_expired_keeps_recent_and_active(self) -> None:
        now_ts = 1797600000
        old_ts = now_ts - (40 * 86400)
        recent_ts = now_ts - (2 * 86400)

        self.storage.upsert_incidents(
            "cloudflare",
            [
                {
                    "external_id": "old-resolved",
                    "name": "Old edge issue",
                    "status": "resolved",
                    "impact": "minor",
                    "shortlink": "",
                    "started_at": "2026-11-01T00:00:00Z",
                    "started_ts": old_ts,
                    "updated_at": "2026-11-01T01:00:00Z",
                    "updated_ts": old_ts,
                    "resolved_at": "2026-11-01T01:00:00Z",
                    "resolved_ts": old_ts,
                    "duration_sec": 3600,
                    "latest_update_body": "Fixed",
                    "update_count": 1,
                    "affected_components": [],
                },
                {
                    "external_id": "old-still-active",
                    "name": "Long running maintenance",
                    "status": "monitoring",
                    "impact": "minor",
                    "shortlink": "",
                    "started_at": "2026-11-01T00:00:00Z",
                    "started_ts": old_ts,
                    "updated_at": "2026-11-01T01:00:00Z",
                    "updated_ts": old_ts,
                    "resolved_at": None,
                    "resolved_ts": None,
                    "duration_sec": None,
                    "latest_update_body": "Monitoring",
                    "update_count": 1,
                    "affected_components": [],
                },
                {
                    "external_id": "recent-resolved",
                    "name": "Recent edge blip",
                    "status": "resolved",
                    "impact": "minor",
                    "shortlink": "",
                    "started_at": "2026-12-16T00:00:00Z",
                    "started_ts": recent_ts,
                    "updated_at": "2026-12-16T00:10:00Z",
                    "updated_ts": recent_ts,
                    "resolved_at": "2026-12-16T00:10:00Z",
                    "resolved_ts": recent_ts,
                    "duration_sec": 600,
                    "latest_update_body": "Resolved",
                    "update_count": 1,
                    "affected_components": [],
                },
            ],
        )

        res = self.storage.prune_old_records(retention_days=30, now_ts=now_ts)
        self.assertGreaterEqual(res["incidents_pruned"], 1)
        remaining, _ = self.storage.list_incidents(provider="cloudflare")
        ids = {r["external_id"] for r in remaining}
        self.assertNotIn("old-resolved", ids)
        self.assertIn("old-still-active", ids)
        self.assertIn("recent-resolved", ids)

    def test_analytics_blast_radius_failover_and_cascade_clusters(self) -> None:
        now_ts = 1797600000
        self.storage.upsert_provider_summary(
            provider_id="openai",
            indicator="major",
            description="API errors",
            components_total=10,
            components_degraded=2,
            degraded_components=[{"id": "1", "name": "Chat", "status": "major_outage"}],
            etag_summary=None,
            last_modified_summary=None,
            observed_at="2026-12-18T12:00:00Z",
            observed_ts=now_ts,
        )
        self.storage.upsert_provider_summary(
            provider_id="anthropic",
            indicator="none",
            description="All Systems Operational",
            components_total=10,
            components_degraded=0,
            degraded_components=[],
            etag_summary=None,
            last_modified_summary=None,
            observed_at="2026-12-18T12:00:00Z",
            observed_ts=now_ts,
        )
        self.storage.upsert_incidents(
            "openai",
            [
                {
                    "external_id": "oa-1",
                    "name": "Chat outage",
                    "status": "investigating",
                    "impact": "major",
                    "shortlink": "",
                    "started_at": "2026-12-18T11:50:00Z",
                    "started_ts": now_ts - 600,
                    "updated_at": "2026-12-18T12:00:00Z",
                    "updated_ts": now_ts,
                    "resolved_at": None,
                    "resolved_ts": None,
                    "duration_sec": None,
                    "latest_update_body": "Investigating",
                    "update_count": 1,
                    "affected_components": [],
                }
            ],
        )
        self.storage.upsert_incidents(
            "cloudflare",
            [
                {
                    "external_id": "cf-1",
                    "name": "Edge routing issue",
                    "status": "resolved",
                    "impact": "minor",
                    "shortlink": "",
                    "started_at": "2026-12-18T12:10:00Z",
                    "started_ts": now_ts + 600,
                    "updated_at": "2026-12-18T12:30:00Z",
                    "updated_ts": now_ts + 1800,
                    "resolved_at": "2026-12-18T12:30:00Z",
                    "resolved_ts": now_ts + 1800,
                    "duration_sec": 1200,
                    "latest_update_body": "Resolved",
                    "update_count": 2,
                    "affected_components": [],
                }
            ],
        )

        providers = self.storage.list_providers()
        recent = self.storage.list_recent_incidents_window(days=30, now_ts=now_ts + 2000)
        metrics = compute_provider_metrics(providers, recent, now_ts=now_ts + 2000)
        blast = compute_blast_radius(metrics)
        self.assertEqual(blast["ai_gateway_advice"]["status"], "FAILOVER_ACTIVE")
        self.assertEqual(blast["ai_gateway_advice"]["primary"], "anthropic")

        sim_dual = compute_blast_radius(metrics, overrides={"anthropic": "critical"})
        self.assertEqual(sim_dual["ai_gateway_advice"]["status"], "DUAL_AI_DEGRADATION")

        cascades = detect_cascade_clusters(recent, window_min=90)
        self.assertEqual(len(cascades), 1)
        self.assertEqual(cascades[0]["provider_count"], 2)
        self.assertTrue(cascades[0]["is_active"])
