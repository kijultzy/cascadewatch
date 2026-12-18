"use strict";

(function () {
  var state = {
    overview: null,
    simulationSpec: "",
    sse: null,
    reconnectTimer: null
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function setSseStatus(mode, label) {
    var badge = document.getElementById("sse-badge");
    var txt = document.getElementById("sse-text");
    badge.className = "sse-badge " + mode;
    txt.textContent = label;
  }

  function fmtTime(iso) {
    if (!iso) {
      return "—";
    }
    return String(iso).replace("T", " ").replace("Z", " UTC");
  }

  function fmtDuration(sec) {
    if (sec === null || sec === undefined) {
      return "ongoing";
    }
    var mins = Math.round(sec / 60);
    if (mins < 60) {
      return mins + "m";
    }
    var hrs = Math.floor(mins / 60);
    var rem = mins % 60;
    return hrs + "h " + rem + "m";
  }

  function renderOverview(data) {
    state.overview = data;

    var postureEl = document.getElementById("kpi-posture");
    postureEl.textContent = data.global_posture || "unknown";
    postureEl.className = "kpi-value badge badge-" + (data.global_posture || "unknown");

    document.getElementById("kpi-risk-score").textContent =
      "Max Blast Risk: " + String(data.global_risk_score || 0) + "/100";
    document.getElementById("kpi-degraded").textContent =
      String(data.degraded_provider_count || 0) + " / " + String((data.providers || []).length || 8);
    document.getElementById("kpi-active-incidents").textContent =
      "Active incidents: " + String(data.active_incident_count || 0);
    document.getElementById("kpi-cascades").textContent =
      String(data.cascade_cluster_count || 0);
    document.getElementById("kpi-active-cascades").textContent =
      "Active multi-vendor clusters: " + String(data.active_cascade_count || 0);

    var gw = data.ai_gateway_advice || {};
    document.getElementById("kpi-ai-status").textContent = gw.status || "—";
    document.getElementById("kpi-ai-action").textContent = gw.action || "";

    var lastPoll = data.last_poll;
    document.getElementById("last-poll-label").textContent = lastPoll
      ? "Last poll: " + fmtTime(lastPoll.started_at) + " (" + lastPoll.duration_ms + "ms)"
      : "Last poll: awaiting cycle";

    renderProviders(data.providers || []);
    if (!state.simulationSpec) {
      renderWorkloads({
        simulated: false,
        workloads: data.workloads || []
      });
    }
    renderCascades(data.cascades || []);
  }

  function renderProviders(providers) {
    var grid = document.getElementById("provider-grid");
    clearNode(grid);

    if (!providers.length) {
      grid.appendChild(el("div", "empty-state", "No provider telemetry recorded yet."));
      return;
    }

    providers.forEach(function (p) {
      var sev = p.effective_severity || p.indicator || "unknown";
      var card = el("article", "provider-card sev-" + sev);

      var top = el("div", "card-top");
      var left = el("div");
      left.appendChild(el("div", "provider-name", p.name));
      left.appendChild(el("div", "layer-tag", p.layer));
      top.appendChild(left);
      top.appendChild(el("span", "badge badge-" + sev, sev));
      card.appendChild(top);

      card.appendChild(el("p", "provider-desc", p.description || "Operational"));

      var mttrTxt = p.mttr_median_min !== null && p.mttr_median_min !== undefined
        ? p.mttr_median_min + "m MTTR"
        : "MTTR n/a";
      var stats = el(
        "div",
        "provider-stats",
        "Active: " + p.active_incidents +
        " | 30d: " + p.incidents_30d +
        " | Comps degraded: " + p.components_degraded + "/" + p.components_total +
        " | " + mttrTxt
      );
      card.appendChild(stats);

      if (Array.isArray(p.degraded_components) && p.degraded_components.length > 0) {
        var names = p.degraded_components.slice(0, 3).map(function (c) {
          return c.name + " (" + c.status + ")";
        }).join(", ");
        card.appendChild(el("div", "muted-small", "Affected: " + names));
      }

      grid.appendChild(card);
    });
  }

  function renderWorkloads(blastData) {
    var list = document.getElementById("workload-list");
    var badge = document.getElementById("sim-active-badge");
    clearNode(list);

    if (blastData.simulated) {
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    var workloads = blastData.workloads || [];
    if (!workloads.length) {
      list.appendChild(el("div", "empty-state", "No workload model available."));
      return;
    }

    workloads.forEach(function (w) {
      var row = el("div", "workload-row");
      var top = el("div", "workload-top");
      top.appendChild(el("strong", "", w.name));
      top.appendChild(
        el("span", "badge badge-" + w.risk_band, w.risk_score + "/100 " + w.risk_band)
      );
      row.appendChild(top);

      var track = el("div", "bar-track");
      var fill = el("div", "bar-fill " + w.risk_band);
      fill.style.width = Math.max(4, w.risk_score) + "%";
      track.appendChild(fill);
      row.appendChild(track);

      var contribMsg = "All upstream dependencies nominal.";
      if (Array.isArray(w.contributors) && w.contributors.length > 0) {
        contribMsg = "Drivers: " + w.contributors.map(function (c) {
          var suffix = c.failover_mitigated ? " [failover mitigated]" : "";
          return c.provider_name + " (" + c.severity + ", +" + c.contribution + ")" + suffix;
        }).join(" • ");
      }
      row.appendChild(el("div", "contrib-text", contribMsg));
      list.appendChild(row);
    });
  }

  function renderCascades(cascades) {
    var box = document.getElementById("cascade-list");
    clearNode(box);

    if (!cascades.length) {
      box.appendChild(
        el("div", "empty-state", "No multi-provider cascade clusters detected in the 30-day window.")
      );
      return;
    }

    cascades.slice(0, 5).forEach(function (c) {
      var item = el("div", "cascade-item");
      var top = el("div", "card-top");
      top.appendChild(
        el("strong", "", c.provider_count + " providers • " + c.incident_count + " incidents")
      );
      top.appendChild(el("span", "badge badge-" + c.max_impact, c.max_impact));
      item.appendChild(top);

      item.appendChild(
        el("div", "muted-small", "Providers: " + (c.providers || []).join(", "))
      );
      item.appendChild(
        el(
          "div",
          "muted-small",
          "Window: " + fmtTime(c.window_start) + " -> " + fmtTime(c.window_end) +
          " (" + c.span_minutes + "m)"
        )
      );
      box.appendChild(item);
    });
  }

  function renderTransitions(transitions) {
    var box = document.getElementById("transition-list");
    clearNode(box);

    if (!transitions.length) {
      box.appendChild(el("div", "empty-state", "No state transitions logged yet."));
      return;
    }

    transitions.slice(0, 12).forEach(function (t) {
      var row = el("div", "transition-item");
      var top = el("div", "card-top");
      top.appendChild(
        el("strong", "", (t.provider_name || t.provider_id) + " • " + t.entity_name)
      );
      top.appendChild(el("span", "badge badge-" + (t.severity || "none"), t.from_state + " -> " + t.to_state));
      row.appendChild(top);
      row.appendChild(el("div", "muted-small", fmtTime(t.observed_at)));
      box.appendChild(row);
    });
  }

  function renderIncidents(payload) {
    var meta = document.getElementById("incident-meta");
    var list = document.getElementById("incident-list");
    clearNode(list);

    var items = payload.incidents || [];
    meta.textContent = "Showing " + items.length + " of " + String(payload.total || 0) + " stored incidents";

    if (!items.length) {
      list.appendChild(el("div", "empty-state", "No incidents match the selected filters."));
      return;
    }

    items.forEach(function (inc) {
      var card = el("article", "incident-item");
      var top = el("div", "incident-title-row");
      top.appendChild(
        el("span", "incident-title", "[" + (inc.provider_name || inc.provider_id) + "] " + inc.name)
      );

      var badges = el("div", "status-controls");
      badges.appendChild(el("span", "badge badge-" + inc.impact, inc.impact));
      badges.appendChild(
        el("span", "badge " + (inc.is_active ? "badge-major" : "badge-none"), inc.status)
      );
      top.appendChild(badges);
      card.appendChild(top);

      card.appendChild(
        el(
          "div",
          "muted-small",
          "Started: " + fmtTime(inc.started_at) +
          " | Updated: " + fmtTime(inc.updated_at) +
          " | Duration: " + fmtDuration(inc.duration_sec)
        )
      );

      if (inc.latest_update_body) {
        card.appendChild(el("p", "incident-body", inc.latest_update_body));
      }

      if (inc.shortlink && inc.shortlink.indexOf("https://") === 0) {
        var a = el("a", "incident-link", "Official status update ->");
        a.href = inc.shortlink;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        card.appendChild(a);
      }

      list.appendChild(card);
    });
  }

  function fetchJson(url) {
    return fetch(url, { headers: { Accept: "application/json" } }).then(function (resp) {
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status);
      }
      return resp.json();
    });
  }

  function refreshAuxLists() {
    var prov = document.getElementById("filter-provider").value;
    var status = document.getElementById("filter-status").value;
    var impact = document.getElementById("filter-impact").value;
    var q = document.getElementById("filter-q").value.trim();

    var params = new URLSearchParams({
      provider: prov,
      status: status,
      impact: impact,
      limit: "25",
      offset: "0"
    });
    if (q) {
      params.set("q", q);
    }

    fetchJson("/api/incidents?" + params.toString())
      .then(renderIncidents)
      .catch(function () {});

    fetchJson("/api/transitions?limit=12")
      .then(function (d) {
        renderTransitions(d.transitions || []);
      })
      .catch(function () {});
  }

  function runSimulation(spec) {
    state.simulationSpec = spec;
    var url = spec ? "/api/blast-radius?simulate=" + encodeURIComponent(spec) : "/api/blast-radius";
    fetchJson(url)
      .then(renderWorkloads)
      .catch(function () {});
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
    }
    setSseStatus("connecting", "Connecting SSE...");
    var es = new EventSource("/api/stream");
    state.sse = es;

    es.onopen = function () {
      setSseStatus("live", "SSE Live");
    };

    es.addEventListener("snapshot", function (ev) {
      setSseStatus("live", "SSE Live");
      try {
        renderOverview(JSON.parse(ev.data));
        refreshAuxLists();
      } catch (e) {}
    });

    es.addEventListener("update", function (ev) {
      setSseStatus("live", "SSE Live");
      try {
        renderOverview(JSON.parse(ev.data));
        refreshAuxLists();
      } catch (e) {}
    });

    es.onerror = function () {
      setSseStatus("offline", "SSE Reconnecting...");
    };
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("filter-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      refreshAuxLists();
    });

    document.getElementById("sim-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var p = document.getElementById("sim-provider").value;
      var s = document.getElementById("sim-severity").value;
      runSimulation(p + ":" + s);
    });

    document.getElementById("sim-reset").addEventListener("click", function () {
      state.simulationSpec = "";
      runSimulation("");
    });

    fetchJson("/api/overview")
      .then(function (data) {
        renderOverview(data);
        refreshAuxLists();
      })
      .catch(function () {});

    connectSse();
  });
})();
