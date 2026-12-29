/* NetTriage Local NOC Dashboard Application */

const state = {
  health: null,
  datasets: [],
  activeDatasetId: null,
  currentPayload: null,
  triageResult: null,
  selectedIncidentId: "ALL",
  isRunning: false,
};

const els = {
  modelSelect: document.getElementById("modelSelect"),
  apiStatusPill: document.getElementById("apiStatusPill"),
  apiStatusText: document.getElementById("apiStatusText"),
  datasetButtons: document.getElementById("datasetButtons"),
  datasetMetaBar: document.getElementById("datasetMetaBar"),
  toggleEditorBtn: document.getElementById("toggleEditorBtn"),
  runTriageBtn: document.getElementById("runTriageBtn"),
  runBtnLabel: document.getElementById("runBtnLabel"),
  jsonEditorDrawer: document.getElementById("jsonEditorDrawer"),
  payloadTextarea: document.getElementById("payloadTextarea"),
  formatJsonBtn: document.getElementById("formatJsonBtn"),
  applyJsonBtn: document.getElementById("applyJsonBtn"),
  editorError: document.getElementById("editorError"),
  errorBanner: document.getElementById("errorBanner"),
  warningBanner: document.getElementById("warningBanner"),
  kpiIncidents: document.getElementById("kpiIncidents"),
  kpiCompression: document.getElementById("kpiCompression"),
  kpiDevicesCount: document.getElementById("kpiDevicesCount"),
  kpiDevicesChips: document.getElementById("kpiDevicesChips"),
  kpiSeverity: document.getElementById("kpiSeverity"),
  kpiAlertTotal: document.getElementById("kpiAlertTotal"),
  kpiConfidence: document.getElementById("kpiConfidence"),
  kpiEngineMeta: document.getElementById("kpiEngineMeta"),
  topologySubtitle: document.getElementById("topologySubtitle"),
  topologySvg: document.getElementById("topologySvg"),
  timelineSubtitle: document.getElementById("timelineSubtitle"),
  timelineModeBadge: document.getElementById("timelineModeBadge"),
  timelineList: document.getElementById("timelineList"),
  triageOverviewText: document.getElementById("triageOverviewText"),
  copyAllSummaryBtn: document.getElementById("copyAllSummaryBtn"),
  incidentFilterTabs: document.getElementById("incidentFilterTabs"),
  incidentsContainer: document.getElementById("incidentsContainer"),
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function severityRank(sev) {
  return { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 }[sev] ?? 0;
}

function formatTime(iso) {
  if (!iso) return "";
  const idx = iso.indexOf("T");
  return idx >= 0 ? iso.slice(idx + 1).replace("Z", " UTC") : iso;
}

async function copyText(text, btnEl) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    if (btnEl) {
      const prev = btnEl.textContent;
      btnEl.textContent = "Copied!";
      setTimeout(() => {
        btnEl.textContent = prev;
      }, 1500);
    }
  } catch {
    if (btnEl) btnEl.textContent = "Copy failed";
  }
}

function hideBanners() {
  els.errorBanner.classList.add("hidden");
  els.errorBanner.innerHTML = "";
  els.warningBanner.classList.add("hidden");
  els.warningBanner.innerHTML = "";
}

function showErrorBanner(title, message, details = "", errorCode = "") {
  const codeBadge = errorCode ? `<span class="mini-badge">${escapeHtml(errorCode)}</span>` : "";
  const detailsHtml = details ? `<p><code>${escapeHtml(details)}</code></p>` : "";
  const guidance =
    errorCode === "API_KEY_MISSING"
      ? `<p>Set <code>export GEMINI_API_KEY="your_event_key"</code> in the shell where <code>server.py</code> runs (or place it in <code>.env</code>) and restart the server. Raw topology and alert timeline remain inspectable below — NetTriage never fabricates AI root causes when Gemini is unavailable.</p>`
      : `<p>Raw alerts, topology graph, and chronological timeline remain inspectable below without simulated AI output.</p>`;

  els.errorBanner.innerHTML = `
    <h3>${escapeHtml(title)} ${codeBadge}</h3>
    <p>${escapeHtml(message)}</p>
    ${detailsHtml}
    ${guidance}
  `;
  els.errorBanner.classList.remove("hidden");
}

function showWarningBanner(warnings) {
  if (!warnings || warnings.length === 0) {
    els.warningBanner.classList.add("hidden");
    return;
  }
  const items = warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("");
  els.warningBanner.innerHTML = `
    <h3>Validation &amp; Safety Guardrail Notices (${warnings.length})</h3>
    <ul>${items}</ul>
  `;
  els.warningBanner.classList.remove("hidden");
}

async function fetchHealth() {
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    state.health = data;
    if (data.hosted_demo) {
      const badge = document.querySelector(".safety-badge");
      badge.innerHTML = '<span class="dot dot-safe"></span> HOSTED SYNTHETIC • READ-ONLY';
      badge.title = "Built-in synthetic demo only; no production device access.";
      els.toggleEditorBtn.style.display = "none";
      els.modelSelect.disabled = true;
    }

    // Populate model selector
    const models = Array.isArray(data.available_models) && data.available_models.length
      ? data.available_models
      : ["gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen"];
    if (data.active_model && !models.includes(data.active_model)) {
      models.unshift(data.active_model);
    }

    els.modelSelect.innerHTML = models
      .map(
        (m) =>
          `<option value="${escapeHtml(m)}" ${m === data.active_model ? "selected" : ""}>${escapeHtml(m)}</option>`
      )
      .join("");

    els.apiStatusPill.classList.remove("status-checking", "status-ok", "status-warn");
    if (data.offline_fixture) {
      els.apiStatusPill.classList.add("status-warn");
      els.apiStatusText.textContent = "OFFLINE TEST FIXTURE • NOT LIVE GEMINI";
      els.runBtnLabel.textContent = "View Offline Test Fixture";
      els.modelSelect.disabled = true;
      document.querySelector(".footer span").textContent = "Hosted synthetic test fixtures • No live Gemini calls • Read-only diagnostics";
      renderAll();
    } else if (data.api_key_configured) {
      els.apiStatusPill.classList.add("status-ok");
      els.apiStatusText.textContent = `Gemini 4 Ready (${data.active_model})`;
    } else {
      els.apiStatusPill.classList.add("status-warn");
      els.apiStatusText.textContent = "GEMINI_API_KEY Not Set";
    }
  } catch (err) {
    els.apiStatusPill.classList.remove("status-checking");
    els.apiStatusPill.classList.add("status-warn");
    els.apiStatusText.textContent = "Server Unreachable";
  }
}

async function fetchDatasets() {
  const res = await fetch("/api/datasets");
  const data = await res.json();
  state.datasets = data.datasets || [];
  renderDatasetButtons();
  if (state.datasets.length > 0) {
    selectDataset(state.datasets[0].id);
  }
}

function renderDatasetButtons() {
  els.datasetButtons.innerHTML = state.datasets
    .map((ds) => {
      const isActive = ds.id === state.activeDatasetId;
      const alertCount = (ds.alerts || []).length;
      const label =
        ds.id === "dataset_a"
          ? "Demo A: WAN Cascade (1 Incident)"
          : ds.id === "dataset_b"
          ? "Demo B: WAN + DNS Outage (2 Incidents)"
          : "Sparse Evidence Check";
      return `
        <button
          type="button"
          role="tab"
          aria-selected="${isActive}"
          class="dataset-tab ${isActive ? "active" : ""}"
          data-dataset-id="${escapeHtml(ds.id)}"
        >
          <span>${escapeHtml(label)}</span>
          <span class="tab-count">${alertCount} alert${alertCount === 1 ? "" : "s"}</span>
        </button>
      `;
    })
    .join("");

  els.datasetButtons.querySelectorAll(".dataset-tab").forEach((btn) => {
    btn.addEventListener("click", () => selectDataset(btn.dataset.datasetId));
  });
}

function selectDataset(datasetId) {
  const ds = state.datasets.find((d) => d.id === datasetId);
  if (!ds) return;
  state.activeDatasetId = ds.id;
  state.currentPayload = JSON.parse(JSON.stringify(ds));
  state.triageResult = null;
  state.selectedIncidentId = "ALL";
  hideBanners();
  els.editorError.classList.add("hidden");
  els.payloadTextarea.value = JSON.stringify(
    {
      id: ds.id,
      name: ds.name,
      topology: ds.topology,
      alerts: ds.alerts,
    },
    null,
    2
  );
  renderDatasetButtons();
  renderAll();
}

function renderDatasetMeta() {
  const p = state.currentPayload;
  if (!p) return;
  const ds = state.datasets.find((d) => d.id === state.activeDatasetId);
  const desc = ds && p.id === ds.id ? ds.description : "Custom synthetic topology and alert payload.";
  const nodeCount = (p.topology?.nodes || []).length;
  const linkCount = (p.topology?.links || []).length;
  const alertCount = (p.alerts || []).length;
  els.datasetMetaBar.innerHTML = `
    <span><strong>${escapeHtml(p.name || "Synthetic Payload")}:</strong> ${escapeHtml(desc)}</span>
    <span class="mini-badge">${nodeCount} devices • ${linkCount} links • ${alertCount} alerts</span>
  `;
}

function renderKpis() {
  const p = state.currentPayload;
  const tr = state.triageResult;
  const alerts = p?.alerts || [];

  els.kpiAlertTotal.textContent = `${alerts.length} alert${alerts.length === 1 ? "" : "s"} loaded`;

  if (!tr) {
    els.kpiIncidents.textContent = "—";
    els.kpiCompression.textContent = state.health?.offline_fixture ? "View Offline Test Fixture" : "Click 'Run Gemini 4 Triage'";
    const rawDevices = [...new Set(alerts.map((a) => a.device))];
    els.kpiDevicesCount.textContent = String(rawDevices.length);
    els.kpiDevicesChips.innerHTML = rawDevices
      .map((d) => `<span class="chip">${escapeHtml(d)}</span>`)
      .join("");

    const peakRaw = alerts.reduce(
      (best, a) => (severityRank(a.severity) > severityRank(best) ? a.severity : best),
      "unknown"
    );
    els.kpiSeverity.className = `severity-badge sev-${peakRaw}`;
    els.kpiSeverity.textContent = `${peakRaw.toUpperCase()} (RAW)`;

    els.kpiConfidence.textContent = "—";
    els.kpiEngineMeta.textContent = state.health?.offline_fixture ? "Offline fixture" : `${els.modelSelect.value || "gemini-4-neon"} ready`;
    return;
  }

  els.kpiIncidents.textContent = String(tr.incident_count);
  const reduction =
    tr.alert_count > 0 ? Math.max(0, Math.round(((tr.alert_count - tr.incident_count) / tr.alert_count) * 100)) : 0;
  els.kpiCompression.textContent = `${tr.alert_count} alerts → ${tr.incident_count} incident${
    tr.incident_count === 1 ? "" : "s"
  } (${reduction}% reduction)`;

  const affected = tr.affected_devices || [];
  els.kpiDevicesCount.textContent = String(affected.length);
  els.kpiDevicesChips.innerHTML = affected
    .map((d) => `<span class="chip">${escapeHtml(d)}</span>`)
    .join("");

  const peak = tr.highest_severity || "unknown";
  els.kpiSeverity.className = `severity-badge sev-${peak}`;
  els.kpiSeverity.textContent = peak.toUpperCase();

  const scores = (tr.incidents || []).map((i) => i.root_cause?.confidence_score ?? 0);
  const avgConf = scores.length ? Math.round((scores.reduce((a, b) => a + b, 0) / scores.length) * 100) : 0;
  els.kpiConfidence.textContent = `${avgConf}%`;
  const latency = tr.metadata?.latency_ms ? `${(tr.metadata.latency_ms / 1000).toFixed(1)}s` : "";
  els.kpiEngineMeta.textContent = `${tr.metadata?.model || els.modelSelect.value}${latency ? ` • ${latency}` : ""}`;
}

function getVisibleIncidents() {
  if (!state.triageResult) return [];
  const list = state.triageResult.incidents || [];
  if (state.selectedIncidentId === "ALL") return list;
  return list.filter((inc) => inc.incident_id === state.selectedIncidentId);
}

function renderTopology() {
  const topology = state.currentPayload?.topology;
  if (!topology || !Array.isArray(topology.nodes)) {
    els.topologySvg.innerHTML = "";
    return;
  }

  const nodes = topology.nodes;
  const links = topology.links || [];
  const alerts = state.currentPayload?.alerts || [];
  const visibleIncidents = getVisibleIncidents();

  const rootDevices = new Set();
  const affectedDevices = new Set();

  if (state.triageResult) {
    for (const inc of visibleIncidents) {
      if (inc.root_cause?.root_device) rootDevices.add(inc.root_cause.root_device);
      for (const dev of inc.affected_devices || []) affectedDevices.add(dev);
    }
    els.topologySubtitle.textContent =
      state.selectedIncidentId === "ALL"
        ? `Site: ${topology.site} • Highlighting all ${visibleIncidents.length} correlated incident(s)`
        : `Site: ${topology.site} • Focused on ${state.selectedIncidentId}`;
  } else {
    for (const al of alerts) affectedDevices.add(al.device);
    els.topologySubtitle.textContent = `Site: ${topology.site} • Highlighting devices with raw alerts`;
  }

  // Deterministic tier-based layout
  const tiers = new Map();
  for (const node of nodes) {
    const t = typeof node.tier === "number" ? node.tier : 2;
    if (!tiers.has(t)) tiers.set(t, []);
    tiers.get(t).push(node);
  }
  const sortedTiers = [...tiers.keys()].sort((a, b) => a - b);
  const svgW = 680;
  const svgH = 430;
  const padY = 48;
  const usableH = svgH - padY * 2;
  const stepY = sortedTiers.length > 1 ? usableH / (sortedTiers.length - 1) : 0;

  const pos = new Map();
  sortedTiers.forEach((tierKey, tIdx) => {
    const rowNodes = tiers.get(tierKey);
    const y = sortedTiers.length > 1 ? padY + tIdx * stepY : svgH / 2;
    const stepX = svgW / (rowNodes.length + 1);
    rowNodes.forEach((node, nIdx) => {
      pos.set(node.id, { x: Math.round(stepX * (nIdx + 1)), y: Math.round(y) });
    });
  });

  const parts = [];
  parts.push(`
    <defs>
      <filter id="glowRed" x="-40%" y="-40%" width="180%" height="180%">
        <feGaussianBlur stdDeviation="4" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
  `);

  // Render links
  for (const link of links) {
    const p1 = pos.get(link.source);
    const p2 = pos.get(link.target);
    if (!p1 || !p2) continue;

    const srcFault = rootDevices.has(link.source) || affectedDevices.has(link.source);
    const dstFault = rootDevices.has(link.target) || affectedDevices.has(link.target);
    const isRootLink =
      (rootDevices.has(link.source) && link.type === "wan_uplink") ||
      (rootDevices.has(link.target) && link.type === "wan_uplink") ||
      (rootDevices.has(link.source) && dstFault) ||
      (rootDevices.has(link.target) && srcFault);
    const isAffectedLink = srcFault && dstFault;

    const stroke = isRootLink ? "#ef4444" : isAffectedLink ? "#f97316" : "#334155";
    const dash = isRootLink ? 'stroke-dasharray="6 4"' : "";
    const width = isRootLink ? "2.6" : isAffectedLink ? "2.2" : "1.6";

    parts.push(
      `<line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="${stroke}" stroke-width="${width}" ${dash} />`
    );

    const mx = Math.round((p1.x + p2.x) / 2);
    const my = Math.round((p1.y + p2.y) / 2);
    const ifaceLabel = link.source_interface || link.id;
    parts.push(`
      <rect x="${mx - 42}" y="${my - 9}" width="84" height="17" rx="4" fill="#0b1220" stroke="#1e293b" stroke-width="1" />
      <text x="${mx}" y="${my + 3}" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-family="SF Mono, Menlo, monospace">${escapeHtml(ifaceLabel)}</text>
    `);
  }

  // Render nodes
  for (const node of nodes) {
    const pt = pos.get(node.id);
    if (!pt) continue;
    const isRoot = rootDevices.has(node.id);
    const isAffected = affectedDevices.has(node.id);
    const border = isRoot ? "#ef4444" : isAffected ? "#f97316" : "#10b981";
    const fill = isRoot ? "#26121a" : isAffected ? "#251a12" : "#102122";
    const statusDot = isRoot ? "#ef4444" : isAffected ? "#f97316" : "#10b981";
    const alertCount = alerts.filter((a) => a.device === node.id).length;

    const w = 136;
    const h = 44;
    const x = pt.x - w / 2;
    const y = pt.y - h / 2;

    if (isRoot) {
      parts.push(
        `<rect x="${x - 3}" y="${y - 3}" width="${w + 6}" height="${h + 6}" rx="11" fill="none" stroke="#ef4444" stroke-width="1.8" opacity="0.65" filter="url(#glowRed)" />`
      );
    }

    parts.push(`
      <g>
        <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="8" fill="${fill}" stroke="${border}" stroke-width="1.6" />
        <circle cx="${x + 13}" cy="${y + 15}" r="4" fill="${statusDot}" />
        <text x="${x + 23}" y="${y + 18}" fill="#f1f5f9" font-size="11.5" font-weight="700" font-family="SF Mono, Menlo, monospace">${escapeHtml(node.id)}</text>
        <text x="${x + 11}" y="${y + 34}" fill="#94a3b8" font-size="9.5" font-family="-apple-system, sans-serif">${escapeHtml(node.role.replaceAll("_", " "))}${node.os ? ` • ${escapeHtml(node.os)}` : ""}</text>
      </g>
    `);

    if (isRoot) {
      parts.push(`
        <rect x="${x + w - 66}" y="${y - 11}" width="64" height="15" rx="4" fill="#ef4444" />
        <text x="${x + w - 34}" y="${y - 1}" text-anchor="middle" fill="#ffffff" font-size="8.5" font-weight="700" font-family="SF Mono, Menlo, monospace">ROOT CAUSE</text>
      `);
    } else if (alertCount > 0) {
      parts.push(`
        <rect x="${x + w - 42}" y="${y - 10}" width="40" height="14" rx="4" fill="#f97316" />
        <text x="${x + w - 22}" y="${y - 0.5}" text-anchor="middle" fill="#0b1220" font-size="8.5" font-weight="700" font-family="SF Mono, Menlo, monospace">${alertCount} ALT</text>
      `);
    }
  }

  els.topologySvg.innerHTML = parts.join("");
}

function renderTimeline() {
  const alerts = state.currentPayload?.alerts || [];

  if (!state.triageResult) {
    els.timelineModeBadge.textContent = "RAW ALERTS";
    els.timelineSubtitle.textContent = "Chronological synthetic alert stream (pre-correlation)";
    const sorted = [...alerts].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    els.timelineList.innerHTML = sorted
      .map(
        (al) => `
        <li class="timeline-item">
          <div class="timeline-meta">
            <span class="timeline-ts">${escapeHtml(formatTime(al.timestamp))}</span>
            <span class="chip chip-alert">${escapeHtml(al.alert_id)}</span>
            <span class="chip">${escapeHtml(al.device)}</span>
            <span class="severity-badge sev-${escapeHtml(al.severity)}">${escapeHtml(al.severity)}</span>
          </div>
          <p class="timeline-text">${escapeHtml(al.message)}</p>
        </li>
      `
      )
      .join("");
    return;
  }

  els.timelineModeBadge.textContent = state.health?.offline_fixture ? "OFFLINE FIXTURE" : "AI CORRELATED";
  els.timelineSubtitle.textContent = state.health?.offline_fixture ? "Causal timeline from validated acceptance fixture (not live AI)" : "Causal cascade progression classified by Gemini 4";

  const entries = [];
  for (const inc of getVisibleIncidents()) {
    for (const ev of inc.timeline || []) {
      entries.push({ ...ev, incident_id: inc.incident_id });
    }
  }
  entries.sort((a, b) => (a.timestamp || "").localeCompare(b.timestamp || ""));

  els.timelineList.innerHTML = entries
    .map(
      (ev) => `
      <li class="timeline-item role-${escapeHtml(ev.role || "symptom")}">
        <div class="timeline-meta">
          <span class="timeline-ts">${escapeHtml(formatTime(ev.timestamp))}</span>
          <span class="role-pill role-${escapeHtml(ev.role || "symptom")}">${escapeHtml(ev.role || "symptom")}</span>
          <span class="mini-badge">${escapeHtml(ev.incident_id)}</span>
          ${ev.alert_id ? `<span class="chip chip-alert">${escapeHtml(ev.alert_id)}</span>` : ""}
          ${ev.device ? `<span class="chip">${escapeHtml(ev.device)}</span>` : ""}
        </div>
        <p class="timeline-text">${escapeHtml(ev.summary)}</p>
      </li>
    `
    )
    .join("");
}

function renderIncidents() {
  const tr = state.triageResult;
  if (!tr) {
    els.triageOverviewText.textContent =
      state.health?.offline_fixture ? "Live Gemini quota is unavailable. Select a built-in dataset to view a validated offline test fixture." : "Select a synthetic dataset (Demo A or Demo B) and click 'Run Gemini 4 Triage' to correlate alerts.";
    els.copyAllSummaryBtn.classList.add("hidden");
    els.incidentFilterTabs.classList.add("hidden");
    els.incidentsContainer.innerHTML = `
      <div class="empty-state">
        <h3>Ready for Incident Triage</h3>
        <p>${state.health?.offline_fixture ? "This demonstration replays hand-authored acceptance test fixtures through the real schema and safety validator. No Gemini inference is performed." : "NetTriage will send only the synthetic alerts and topology above to Gemini 4 via the backend server, validate the structured JSON response, filter all commands to safe read-only diagnostics, and surface the recommended first action."}</p>
      </div>
    `;
    return;
  }

  els.triageOverviewText.textContent = tr.triage_overview || "";
  els.copyAllSummaryBtn.classList.remove("hidden");

  const incidents = tr.incidents || [];
  if (incidents.length > 1) {
    els.incidentFilterTabs.classList.remove("hidden");
    const tabs = [
      `<button type="button" class="incident-tab ${state.selectedIncidentId === "ALL" ? "active" : ""}" data-inc-id="ALL">All Incidents (${incidents.length})</button>`,
      ...incidents.map(
        (inc) =>
          `<button type="button" class="incident-tab ${
            state.selectedIncidentId === inc.incident_id ? "active" : ""
          }" data-inc-id="${escapeHtml(inc.incident_id)}">${escapeHtml(inc.incident_id)}: ${escapeHtml(
            inc.root_cause?.root_device || inc.affected_devices?.[0] || "Incident"
          )}</button>`
      ),
    ];
    els.incidentFilterTabs.innerHTML = tabs.join("");
    els.incidentFilterTabs.querySelectorAll(".incident-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedIncidentId = btn.dataset.incId;
        renderTopology();
        renderTimeline();
        renderIncidents();
      });
    });
  } else {
    els.incidentFilterTabs.classList.add("hidden");
  }

  const visible = getVisibleIncidents();
  els.incidentsContainer.innerHTML = visible
    .map((inc, cardIdx) => {
      const rc = inc.root_cause || {};
      const fa = inc.recommended_first_action || {};
      const confPct = Math.round((rc.confidence_score ?? 0) * 100);
      const confLabel = (rc.confidence_label || "low").replaceAll("_", " ").toUpperCase();

      const alertChips = (inc.correlated_alert_ids || [])
        .map((id) => `<span class="chip chip-alert">${escapeHtml(id)}</span>`)
        .join("");

      const deviceChips = (inc.affected_devices || [])
        .map((d) => {
          const isRoot = rc.root_device === d;
          return `<span class="chip ${isRoot ? "chip-root" : ""}">${escapeHtml(d)}${isRoot ? " ★" : ""}</span>`;
        })
        .join("");

      const evidenceItems = (rc.evidence || []).length
        ? rc.evidence
            .map(
              (ev) => `
              <li class="evidence-item">
                <span class="chip chip-alert">${escapeHtml(ev.source_id)}</span>
                <span>${escapeHtml(ev.detail)}</span>
              </li>
            `
            )
            .join("")
        : `<li class="evidence-item"><span>No direct corroborating telemetry cited.</span></li>`;

      const missingHtml =
        Array.isArray(rc.missing_evidence) && rc.missing_evidence.length > 0
          ? `
          <div class="missing-evidence-box">
            <strong>Missing Evidence / Verification Gaps</strong>
            <ul>${rc.missing_evidence.map((m) => `<li>${escapeHtml(m)}</li>`).join("")}</ul>
          </div>
        `
          : "";

      const cmdsHtml = (inc.safe_commands || []).length
        ? inc.safe_commands
            .map(
              (c, cIdx) => `
              <div class="cmd-item">
                <div class="cmd-top">
                  <div>
                    <span class="chip">${escapeHtml(c.device)}</span>
                    <code class="cmd-code">${escapeHtml(c.command)}</code>
                  </div>
                  <button type="button" class="btn btn-secondary btn-xs copy-cmd-btn" data-card-idx="${cardIdx}" data-cmd-idx="${cIdx}">Copy</button>
                </div>
                <span class="cmd-purpose">${escapeHtml(c.purpose)}</span>
              </div>
            `
            )
            .join("")
        : `<div class="muted">No read-only commands passed safety validation for this incident.</div>`;

      return `
        <article class="incident-card">
          <div class="incident-card-header">
            <div>
              <div class="incident-id">${escapeHtml(inc.incident_id)}</div>
              <h3 class="incident-title">${escapeHtml(inc.title)}</h3>
            </div>
            <span class="severity-badge sev-${escapeHtml(inc.severity)}">${escapeHtml(inc.severity)}</span>
          </div>

          <div class="chip-list">
            ${alertChips}
            ${deviceChips}
          </div>

          <div class="first-action-box">
            <div class="box-kicker">
              <span>Recommended First Action</span>
              <span class="chip">${escapeHtml(fa.target_device || "verify")}</span>
            </div>
            <p class="first-action-text">${escapeHtml(fa.action)}</p>
            ${fa.rationale ? `<p class="first-action-rationale">${escapeHtml(fa.rationale)}</p>` : ""}
          </div>

          <div class="section-block">
            <div class="section-label">
              <span>Probable Root Cause &amp; Confidence</span>
              <span>${rc.root_device ? `Origin: ${escapeHtml(rc.root_device)}` : "Origin: Undetermined"}</span>
            </div>
            <p style="margin:0; font-size:13px;">${escapeHtml(rc.hypothesis)}</p>
            <div class="confidence-row">
              <div class="confidence-track">
                <div class="confidence-fill conf-${escapeHtml(rc.confidence_label || "low")}" style="width: ${confPct}%"></div>
              </div>
              <span class="confidence-text">${confPct}% • ${escapeHtml(confLabel)}</span>
            </div>
            <ul class="evidence-list">${evidenceItems}</ul>
            ${missingHtml}
          </div>

          <div class="section-block">
            <div class="section-label">
              <span>Safe Read-Only Troubleshooting Commands</span>
              <span class="ro-shield">READ-ONLY VERIFIED</span>
            </div>
            <div class="cmd-list">${cmdsHtml}</div>
          </div>

          <div class="summary-box">
            <div class="section-label">
              <span>Copyable Incident Summary (Markdown)</span>
              <button type="button" class="btn btn-secondary btn-xs copy-summary-btn" data-card-idx="${cardIdx}">Copy Summary</button>
            </div>
            <pre class="summary-pre">${escapeHtml(inc.incident_summary_markdown)}</pre>
          </div>
        </article>
      `;
    })
    .join("");

  // Wire copy handlers
  els.incidentsContainer.querySelectorAll(".copy-cmd-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const inc = visible[Number(btn.dataset.cardIdx)];
      const cmd = inc?.safe_commands?.[Number(btn.dataset.cmdIdx)]?.command || "";
      copyText(cmd, btn);
    });
  });

  els.incidentsContainer.querySelectorAll(".copy-summary-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const inc = visible[Number(btn.dataset.cardIdx)];
      copyText(inc?.incident_summary_markdown || "", btn);
    });
  });
}

function renderAll() {
  renderDatasetMeta();
  renderKpis();
  renderTopology();
  renderTimeline();
  renderIncidents();
}

async function runTriage() {
  if (state.isRunning || !state.currentPayload) return;
  hideBanners();

  // If editor is open, sync valid edits before calling API
  if (!els.jsonEditorDrawer.classList.contains("hidden")) {
    try {
      state.currentPayload = JSON.parse(els.payloadTextarea.value);
      els.editorError.classList.add("hidden");
    } catch (err) {
      els.editorError.textContent = `JSON parse error: ${err.message}`;
      els.editorError.classList.remove("hidden");
      return;
    }
  }

  state.isRunning = true;
  els.runTriageBtn.disabled = true;
  els.runBtnLabel.textContent = state.health?.offline_fixture ? "Validating offline test fixture..." : "Correlating with Gemini 4...";

  try {
    const body = {
      ...state.currentPayload,
      model: els.modelSelect.value || undefined,
    };
    const res = await fetch("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();

    if (!res.ok) {
      state.triageResult = null;
      showErrorBanner(
        "Gemini 4 Triage Unavailable",
        data.message || `Server returned HTTP ${res.status}`,
        data.details || "",
        data.error_code || `HTTP_${res.status}`
      );
      renderAll();
      return;
    }

    state.triageResult = data;
    state.selectedIncidentId = "ALL";
    if (data.validation?.warnings?.length) {
      showWarningBanner(data.validation.warnings);
    }
    renderAll();
  } catch (err) {
    state.triageResult = null;
    showErrorBanner(
      "Server Connection Error",
      "Could not reach the NetTriage backend.",
      err.message,
      "NETWORK_ERROR"
    );
    renderAll();
  } finally {
    state.isRunning = false;
    els.runTriageBtn.disabled = false;
    els.runBtnLabel.textContent = state.health?.offline_fixture ? "View Offline Test Fixture" : "Run Gemini 4 Triage";
  }
}

function wireEvents() {
  els.runTriageBtn.addEventListener("click", runTriage);

  els.toggleEditorBtn.addEventListener("click", () => {
    const hidden = els.jsonEditorDrawer.classList.toggle("hidden");
    els.toggleEditorBtn.textContent = hidden ? "Inspect / Edit Synthetic JSON" : "Hide Synthetic JSON";
  });

  els.formatJsonBtn.addEventListener("click", () => {
    try {
      const parsed = JSON.parse(els.payloadTextarea.value);
      els.payloadTextarea.value = JSON.stringify(parsed, null, 2);
      els.editorError.classList.add("hidden");
    } catch (err) {
      els.editorError.textContent = `Cannot format invalid JSON: ${err.message}`;
      els.editorError.classList.remove("hidden");
    }
  });

  els.applyJsonBtn.addEventListener("click", () => {
    try {
      const parsed = JSON.parse(els.payloadTextarea.value);
      if (!parsed.topology || !Array.isArray(parsed.alerts)) {
        throw new Error("Payload must include 'topology' object and 'alerts' array.");
      }
      state.currentPayload = parsed;
      state.triageResult = null;
      state.selectedIncidentId = "ALL";
      els.editorError.classList.add("hidden");
      hideBanners();
      renderAll();
    } catch (err) {
      els.editorError.textContent = `Invalid synthetic payload: ${err.message}`;
      els.editorError.classList.remove("hidden");
    }
  });

  els.copyAllSummaryBtn.addEventListener("click", () => {
    if (!state.triageResult?.incidents?.length) return;
    const header = `# NetTriage Incident Report (${state.triageResult.incident_count} Incident(s) from ${state.triageResult.alert_count} Alerts)\n\n${state.triageResult.triage_overview}\n\n`;
    const body = state.triageResult.incidents.map((i) => i.incident_summary_markdown).join("\n\n---\n\n");
    copyText(header + body, els.copyAllSummaryBtn);
  });

  els.modelSelect.addEventListener("change", () => {
    if (state.health?.api_key_configured) {
      els.apiStatusText.textContent = `Gemini 4 Ready (${els.modelSelect.value})`;
    }
    renderKpis();
  });
}

async function init() {
  wireEvents();
  await Promise.all([fetchHealth(), fetchDatasets()]);
}

init();
