from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import statistics
from typing import Any, Dict, List, Mapping, Optional, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "none": 0,
    "maintenance": 20,
    "minor": 40,
    "major": 75,
    "critical": 100,
    "unknown": 15,
}

SEVERITY_RANK: Dict[str, int] = {
    "none": 0,
    "unknown": 1,
    "maintenance": 2,
    "minor": 3,
    "major": 4,
    "critical": 5,
}


@dataclass(frozen=True)
class WorkloadSpec:
    workload_id: str
    name: str
    description: str
    weights: Tuple[Tuple[str, float], ...]
    ai_failover_pair: bool = False


WORKLOADS: Tuple[WorkloadSpec, ...] = (
    WorkloadSpec(
        workload_id="ai-agent-pipelines",
        name="AI Agent & Coding Pipelines",
        description="Autonomous coding, tool-calling, and multi-model orchestration workflows",
        weights=(
            ("openai", 0.35),
            ("anthropic", 0.30),
            ("cloudflare", 0.15),
            ("github", 0.10),
            ("supabase", 0.10),
        ),
        ai_failover_pair=True,
    ),
    WorkloadSpec(
        workload_id="saas-edge-web",
        name="Production SaaS & Edge Web",
        description="Customer-facing web applications, edge routing, and serverless APIs",
        weights=(
            ("cloudflare", 0.35),
            ("vercel", 0.30),
            ("supabase", 0.25),
            ("digitalocean", 0.10),
        ),
        ai_failover_pair=False,
    ),
    WorkloadSpec(
        workload_id="cicd-supply-chain",
        name="CI/CD & Package Release Flows",
        description="Source control, container builds, automated tests, and npm package installs",
        weights=(
            ("github", 0.45),
            ("npm", 0.35),
            ("cloudflare", 0.10),
            ("vercel", 0.10),
        ),
        ai_failover_pair=False,
    ),
    WorkloadSpec(
        workload_id="realtime-data-auth",
        name="Realtime Auth & Database Backends",
        description="Session issuance, Postgres storage, edge auth, and real-time subscriptions",
        weights=(
            ("supabase", 0.45),
            ("cloudflare", 0.25),
            ("digitalocean", 0.20),
            ("vercel", 0.10),
        ),
        ai_failover_pair=False,
    ),
    WorkloadSpec(
        workload_id="llm-support-apis",
        name="LLM Customer Support & Chat APIs",
        description="High-throughput inference gateways with primary/fallback LLM routing",
        weights=(
            ("openai", 0.40),
            ("anthropic", 0.35),
            ("cloudflare", 0.15),
            ("digitalocean", 0.10),
        ),
        ai_failover_pair=True,
    ),
    WorkloadSpec(
        workload_id="cloud-compute-mesh",
        name="Cloud Compute & Microservices",
        description="Core VMs, managed Kubernetes clusters, DNS ingress, and artifact pulls",
        weights=(
            ("digitalocean", 0.45),
            ("cloudflare", 0.30),
            ("github", 0.15),
            ("npm", 0.10),
        ),
        ai_failover_pair=False,
    ),
)


def _max_severity(a: str, b: str) -> str:
    ra = SEVERITY_RANK.get(a, 0)
    rb = SEVERITY_RANK.get(b, 0)
    return a if ra >= rb else b


def _risk_band(score: int) -> str:
    if score >= 60:
        return "critical"
    if score >= 30:
        return "elevated"
    if score > 0:
        return "guarded"
    return "nominal"


def compute_provider_metrics(
    providers: List[Dict[str, Any]],
    recent_incidents: List[Dict[str, Any]],
    now_ts: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Enrich providers with 30-day reliability stats, MTTR, and effective severity."""
    ts = int(datetime.now(timezone.utc).timestamp()) if now_ts is None else int(now_ts)
    window_cutoff = ts - (30 * 86400)

    by_provider: Dict[str, List[Dict[str, Any]]] = {}
    for inc in recent_incidents:
        by_provider.setdefault(inc["provider_id"], []).append(inc)

    enriched: List[Dict[str, Any]] = []
    for p in providers:
        pid = p["provider_id"]
        incs = by_provider.get(pid, [])
        active = [i for i in incs if i.get("is_active")]
        recent_30d = [i for i in incs if int(i.get("started_ts") or 0) >= window_cutoff]
        major_30d = [i for i in recent_30d if i.get("impact") in ("major", "critical")]

        durations_min: List[float] = []
        for i in recent_30d:
            d = i.get("duration_sec")
            if isinstance(d, int) and 0 < d < (30 * 86400):
                durations_min.append(d / 60.0)

        mttr_median = round(statistics.median(durations_min), 1) if durations_min else None
        mttr_mean = round(sum(durations_min) / len(durations_min), 1) if durations_min else None

        eff_sev = (p.get("indicator") or "unknown").lower()
        for a in active:
            eff_sev = _max_severity(eff_sev, (a.get("impact") or "none").lower())

        total_c = int(p.get("components_total") or 0)
        deg_c = int(p.get("components_degraded") or 0)
        degraded_ratio = round((deg_c / total_c) * 100.0, 1) if total_c > 0 else 0.0

        row = dict(p)
        row["effective_severity"] = eff_sev
        row["severity_score"] = SEVERITY_WEIGHTS.get(eff_sev, 15)
        row["active_incidents"] = len(active)
        row["incidents_30d"] = len(recent_30d)
        row["major_incidents_30d"] = len(major_30d)
        row["mttr_median_min"] = mttr_median
        row["mttr_mean_min"] = mttr_mean
        row["degraded_ratio_pct"] = degraded_ratio
        enriched.append(row)
    return enriched


def compute_ai_gateway_advice(sev_by_provider: Mapping[str, str]) -> Dict[str, Any]:
    """Generate actionable LLM failover advice based on OpenAI vs Anthropic health."""
    oa = sev_by_provider.get("openai", "unknown")
    an = sev_by_provider.get("anthropic", "unknown")
    oa_bad = oa in ("minor", "major", "critical")
    an_bad = an in ("minor", "major", "critical")

    if oa_bad and an_bad:
        return {
            "status": "DUAL_AI_DEGRADATION",
            "action": "Shed non-critical AI traffic & switch to local/cached fallback",
            "primary": "none",
            "fallback": "cached-or-local",
            "reason": f"Both OpenAI ({oa}) and Anthropic ({an}) are degraded simultaneously.",
        }
    if oa_bad and not an_bad:
        return {
            "status": "FAILOVER_ACTIVE",
            "action": "Route 100% LLM traffic to Anthropic",
            "primary": "anthropic",
            "fallback": "openai",
            "reason": f"OpenAI is experiencing {oa} degradation while Anthropic is {an}.",
        }
    if an_bad and not oa_bad:
        return {
            "status": "FAILOVER_ACTIVE",
            "action": "Route 100% LLM traffic to OpenAI",
            "primary": "openai",
            "fallback": "anthropic",
            "reason": f"Anthropic is experiencing {an} degradation while OpenAI is {oa}.",
        }
    return {
        "status": "HEALTHY_DUAL_ACTIVE",
        "action": "Dual-active routing healthy (load balance OpenAI + Anthropic)",
        "primary": "openai",
        "fallback": "anthropic",
        "reason": "Both primary AI inference providers report normal availability.",
    }


def compute_blast_radius(
    provider_metrics: List[Dict[str, Any]],
    overrides: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Compute weighted dependency blast-radius scores across 6 workload archetypes."""
    sev_map: Dict[str, str] = {}
    name_map: Dict[str, str] = {}
    for p in provider_metrics:
        pid = p["provider_id"]
        name_map[pid] = p["name"]
        sev_map[pid] = p.get("effective_severity", p.get("indicator", "unknown"))

    applied_overrides: Dict[str, str] = {}
    if overrides:
        for pid, sev in overrides.items():
            if pid in sev_map:
                sev_map[pid] = sev
                applied_overrides[pid] = sev

    workloads_out: List[Dict[str, Any]] = []
    for spec in WORKLOADS:
        oa_sev = sev_map.get("openai", "none")
        an_sev = sev_map.get("anthropic", "none")
        single_ai_failover = spec.ai_failover_pair and (
            (oa_sev in ("minor", "major", "critical") and an_sev == "none")
            or (an_sev in ("minor", "major", "critical") and oa_sev == "none")
        )
        dual_ai_fail = spec.ai_failover_pair and (
            oa_sev in ("minor", "major", "critical") and an_sev in ("minor", "major", "critical")
        )

        raw_score = 0.0
        contributors: List[Dict[str, Any]] = []
        for pid, weight in spec.weights:
            sev = sev_map.get(pid, "unknown")
            base_w = SEVERITY_WEIGHTS.get(sev, 15)
            effective_w = float(base_w)
            mitigated = False
            if single_ai_failover and pid in ("openai", "anthropic") and base_w > 0:
                effective_w = base_w * 0.65
                mitigated = True
            contribution = effective_w * weight
            raw_score += contribution
            if base_w > 0:
                contributors.append(
                    {
                        "provider_id": pid,
                        "provider_name": name_map.get(pid, pid),
                        "severity": sev,
                        "weight": weight,
                        "contribution": round(contribution, 1),
                        "failover_mitigated": mitigated,
                    }
                )

        if dual_ai_fail:
            raw_score = min(100.0, raw_score * 1.15)

        score = min(100, int(round(raw_score)))
        contributors.sort(key=lambda c: c["contribution"], reverse=True)
        workloads_out.append(
            {
                "workload_id": spec.workload_id,
                "name": spec.name,
                "description": spec.description,
                "risk_score": score,
                "risk_band": _risk_band(score),
                "ai_failover_mitigated": single_ai_failover,
                "dual_ai_cascade": dual_ai_fail,
                "contributors": contributors,
            }
        )

    workloads_out.sort(key=lambda w: w["risk_score"], reverse=True)
    global_risk_score = max((w["risk_score"] for w in workloads_out), default=0)

    degraded_providers = [
        pid for pid, sev in sev_map.items() if sev in ("minor", "major", "critical")
    ]
    if any(sev == "critical" for sev in sev_map.values()) or global_risk_score >= 60:
        global_posture = "critical"
    elif degraded_providers or global_risk_score >= 25:
        global_posture = "degraded"
    else:
        global_posture = "operational"

    return {
        "simulated": bool(applied_overrides),
        "overrides": applied_overrides,
        "global_posture": global_posture,
        "global_risk_score": global_risk_score,
        "degraded_provider_count": len(degraded_providers),
        "ai_gateway_advice": compute_ai_gateway_advice(sev_map),
        "workloads": workloads_out,
    }


def detect_cascade_clusters(
    recent_incidents: List[Dict[str, Any]],
    window_min: int = 90,
) -> List[Dict[str, Any]]:
    """Detect multi-provider incident clusters occurring within a sliding window."""
    if not recent_incidents:
        return []
    window_sec = max(60, int(window_min) * 60)

    ordered = sorted(recent_incidents, key=lambda i: int(i.get("started_ts") or 0))
    clusters_raw: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []

    for inc in ordered:
        ts = int(inc.get("started_ts") or 0)
        if ts <= 0:
            continue
        if not current:
            current = [inc]
            continue
        prev_ts = int(current[-1].get("started_ts") or 0)
        if ts - prev_ts <= window_sec:
            current.append(inc)
        else:
            clusters_raw.append(current)
            current = [inc]
    if current:
        clusters_raw.append(current)

    cascades: List[Dict[str, Any]] = []
    for group in clusters_raw:
        distinct_providers = sorted({g["provider_id"] for g in group})
        if len(distinct_providers) < 2:
            continue
        start_ts = min(int(g["started_ts"]) for g in group)
        end_ts = max(int(g["started_ts"]) for g in group)
        max_impact = "none"
        for g in group:
            max_impact = _max_severity(max_impact, (g.get("impact") or "none").lower())
        is_active = any(g.get("is_active") for g in group)
        cascades.append(
            {
                "cluster_id": f"cascade-{start_ts}-{len(distinct_providers)}p",
                "providers": distinct_providers,
                "provider_count": len(distinct_providers),
                "incident_count": len(group),
                "window_start": datetime.fromtimestamp(start_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "window_end": datetime.fromtimestamp(end_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "span_minutes": round((end_ts - start_ts) / 60.0, 1),
                "max_impact": max_impact,
                "is_active": is_active,
                "incidents": [
                    {
                        "provider_id": g["provider_id"],
                        "provider_name": g.get("provider_name", g["provider_id"]),
                        "external_id": g["external_id"],
                        "name": g["name"],
                        "impact": g["impact"],
                        "status": g["status"],
                        "started_at": g["started_at"],
                    }
                    for g in reversed(group)
                ],
            }
        )

    cascades.sort(key=lambda c: c["window_end"], reverse=True)
    return cascades
