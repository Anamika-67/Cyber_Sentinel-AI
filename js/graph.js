// =========================================================================
// CyberSentinel AI — Interactive Database-Driven Knowledge Graph
// Warm ivory canvas & muted earthy palette using Cytoscape.js (offline).
// =========================================================================

let cyInstance = null;

function computeHierarchicalPositions(nodes) {
  const tiers = { 0: [], 1: [], 2: [], 3: [], 4: [] };
  nodes.forEach((n) => {
    const t = Number(n.data.tier ?? 2);
    if (!tiers[t]) tiers[t] = [];
    tiers[t].push(n);
  });

  const rowHeight = 122;
  const positions = {};

  Object.keys(tiers).forEach((tierKey) => {
    const list = tiers[tierKey];
    const tierNum = Number(tierKey);
    const spacingX = tierNum === 3 ? 215 : 185;
    const totalWidth = (list.length - 1) * spacingX;
    const startX = -totalWidth / 2;
    list.forEach((node, idx) => {
      positions[node.data.id] = {
        x: startX + idx * spacingX,
        y: tierNum * rowHeight,
      };
    });
  });

  return positions;
}

function renderNodeInspector(nodeData) {
  const inspector = document.getElementById("graph-inspector");
  if (!inspector) return;

  if (!nodeData) {
    inspector.innerHTML = `
      <strong>Node Details</strong>
      <p style="margin-top:0.35rem;">Click any node in the Knowledge Graph to inspect its stored attributes or open its associated analysis report.</p>
    `;
    return;
  }

  const typeLabels = {
    scan: "Scan Record",
    module: "Detection Module",
    input_type: "Input Type",
    risk_level: "Risk Classification",
    indicator: "Detected Indicator",
    report: "Analysis Report",
  };

  let extra = "";
  if (nodeData.scan_id) {
    extra = `
      <div style="margin-top:0.75rem;">
        <button type="button" class="btn btn-sm" onclick="window.openStoredReportModal(${Number(nodeData.scan_id)})">
          Open Stored Analysis Report (#${escapeHtml(nodeData.scan_id)})
        </button>
      </div>
    `;
  }

  inspector.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
      <strong style="color:var(--text-primary);">${escapeHtml(nodeData.full_label || nodeData.label)}</strong>
      <span class="tag tag-module">${escapeHtml(typeLabels[nodeData.node_type] || nodeData.node_type)}</span>
    </div>
    <p style="margin-top:0.45rem; color:var(--text-secondary);">${escapeHtml(nodeData.details || "")}</p>
    ${extra}
  `;
}

function populateScanSelector(availableScans, selectedScanId) {
  const sel = document.getElementById("graph-scan-filter");
  if (!sel) return;
  const currentVal = selectedScanId !== undefined ? String(selectedScanId) : sel.value;

  const options = ['<option value="">Recent Scans (up to 12)</option>'];
  (availableScans || []).forEach((s) => {
    const label = `Scan #${s.scan_id} — ${formatModuleName(s.module_type)} (${s.risk_level})`;
    const isSel = String(s.scan_id) === currentVal ? "selected" : "";
    options.push(`<option value="${escapeHtml(s.scan_id)}" ${isSel}>${escapeHtml(label)}</option>`);
  });
  sel.innerHTML = options.join("");
}

window.loadKnowledgeGraph = async function (overrideScanId) {
  const container = document.getElementById("cy-container");
  const emptyEl = document.getElementById("graph-empty-state");
  const statsEl = document.getElementById("graph-stats-pill");

  const moduleVal = document.getElementById("graph-module-filter")?.value || "";
  const riskVal = document.getElementById("graph-risk-filter")?.value || "";
  const scanSel = document.getElementById("graph-scan-filter");
  const scanVal = overrideScanId !== undefined ? String(overrideScanId) : (scanSel?.value || "");

  renderNodeInspector(null);

  const data = await CyberAPI.getGraph({
    module: moduleVal,
    risk_level: riskVal,
    scan_id: scanVal,
  });

  if (data.error) {
    emptyEl.textContent = data.error;
    emptyEl.style.display = "block";
    container.style.display = "none";
    if (statsEl) statsEl.textContent = "";
    return;
  }

  populateScanSelector(data.available_scans, scanVal);

  if (data.empty || !data.nodes || data.nodes.length === 0) {
    if (cyInstance) {
      cyInstance.destroy();
      cyInstance = null;
    }
    container.style.display = "none";
    emptyEl.textContent =
      data.message ||
      "No scan data available. Complete a detection scan to generate the Knowledge Graph.";
    emptyEl.style.display = "block";
    if (statsEl) statsEl.textContent = "0 scans | 0 nodes | 0 edges";
    return;
  }

  emptyEl.style.display = "none";
  container.style.display = "block";
  if (statsEl && data.stats) {
    statsEl.textContent = `${data.stats.scan_count} scans | ${data.stats.node_count} nodes | ${data.stats.edge_count} edges`;
  }

  if (typeof cytoscape !== "function") {
    emptyEl.textContent = "Cytoscape.js library failed to load.";
    emptyEl.style.display = "block";
    container.style.display = "none";
    return;
  }

  if (cyInstance) {
    cyInstance.destroy();
    cyInstance = null;
  }

  const positions = computeHierarchicalPositions(data.nodes);
  const positionedNodes = data.nodes.map((n) => ({
    ...n,
    position: positions[n.data.id] || { x: 0, y: 0 },
  }));

  cyInstance = cytoscape({
    container,
    elements: [...positionedNodes, ...data.edges],
    minZoom: 0.3,
    maxZoom: 2.5,
    wheelSensitivity: 0.25,
    style: [
      {
        selector: "node",
        style: {
          "label": "data(label)",
          "color": "#F1F5F9",
          "font-family": "Inter, Arial, sans-serif",
          "font-size": "11px",
          "font-weight": "500",
          "text-valign": "bottom",
          "text-halign": "center",
          "text-margin-y": 6,
          "text-wrap": "wrap",
          "text-max-width": "145px",
          "width": 32,
          "height": 32,
          "border-width": 1.5,
          "border-color": "#061229",
          "background-color": "#60A5FA",
        },
      },
      { selector: 'node[node_type="scan"]', style: { "background-color": "#60A5FA", "shape": "round-rectangle", "width": 44, "height": 28 } },
      { selector: 'node[node_type="module"]', style: { "background-color": "#2563EB", "shape": "ellipse" } },
      { selector: 'node[node_type="input_type"]', style: { "background-color": "#94A3B8", "shape": "diamond" } },
      { selector: 'node[node_type="risk_level"][risk_category="low"]', style: { "background-color": "#34D399", "shape": "hexagon" } },
      { selector: 'node[node_type="risk_level"][risk_category="suspicious"]', style: { "background-color": "#FBBF24", "shape": "hexagon" } },
      { selector: 'node[node_type="risk_level"][risk_category="high"]', style: { "background-color": "#F87171", "shape": "hexagon" } },
      { selector: 'node[node_type="risk_level"][risk_category="uncertain"]', style: { "background-color": "#64748B", "shape": "hexagon" } },
      { selector: 'node[node_type="indicator"]', style: { "background-color": "#818CF8", "shape": "round-rectangle", "width": 32, "height": 24 } },
      { selector: 'node[node_type="report"]', style: { "background-color": "#38BDF8", "shape": "rectangle", "width": 36, "height": 26 } },
      {
        selector: "node:selected",
        style: {
          "border-width": 3,
          "border-color": "#FFFFFF",
        },
      },
      {
        selector: "edge",
        style: {
          "width": 1.5,
          "line-color": "#2A4B84",
          "target-arrow-color": "#60A5FA",
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "label": "data(label)",
          "font-family": "Inter, Arial, sans-serif",
          "font-size": "9px",
          "color": "#CBD5E1",
          "text-background-color": "#061229",
          "text-background-opacity": 0.92,
          "text-background-padding": "2px",
          "text-rotation": "autorotate",
        },
      },
    ],
    layout: {
      name: "preset",
      fit: true,
      padding: 40,
      animate: false,
    },
  });

  cyInstance.on("tap", "node", (evt) => {
    renderNodeInspector(evt.target.data());
  });
  cyInstance.on("tap", (evt) => {
    if (evt.target === cyInstance) {
      renderNodeInspector(null);
    }
  });
};

window.openScanInGraph = function (scanId) {
  if (window.navigateToView) {
    window.navigateToView("view-graph", { skipAutoLoad: true });
  }
  const modEl = document.getElementById("graph-module-filter");
  const riskEl = document.getElementById("graph-risk-filter");
  if (modEl) modEl.value = "";
  if (riskEl) riskEl.value = "";
  window.loadKnowledgeGraph(scanId);
};

document.addEventListener("DOMContentLoaded", () => {
  const modEl = document.getElementById("graph-module-filter");
  const riskEl = document.getElementById("graph-risk-filter");
  const scanEl = document.getElementById("graph-scan-filter");

  if (modEl) modEl.addEventListener("change", () => {
    if (scanEl) scanEl.value = "";
    window.loadKnowledgeGraph("");
  });
  if (riskEl) riskEl.addEventListener("change", () => {
    if (scanEl) scanEl.value = "";
    window.loadKnowledgeGraph("");
  });
  if (scanEl) scanEl.addEventListener("change", () => window.loadKnowledgeGraph());

  const zoomIn = document.getElementById("graph-zoom-in");
  if (zoomIn) zoomIn.addEventListener("click", () => {
    if (cyInstance) cyInstance.zoom({ level: cyInstance.zoom() * 1.2, renderedPosition: { x: cyInstance.width() / 2, y: cyInstance.height() / 2 } });
  });
  const zoomOut = document.getElementById("graph-zoom-out");
  if (zoomOut) zoomOut.addEventListener("click", () => {
    if (cyInstance) cyInstance.zoom({ level: cyInstance.zoom() * 0.8, renderedPosition: { x: cyInstance.width() / 2, y: cyInstance.height() / 2 } });
  });
  const fitBtn = document.getElementById("graph-fit");
  if (fitBtn) fitBtn.addEventListener("click", () => {
    if (cyInstance) cyInstance.fit(undefined, 40);
  });
  const resetBtn = document.getElementById("graph-reset");
  if (resetBtn) resetBtn.addEventListener("click", () => {
    if (modEl) modEl.value = "";
    if (riskEl) riskEl.value = "";
    if (scanEl) scanEl.value = "";
    window.loadKnowledgeGraph("");
  });
  const refBtn = document.getElementById("graph-refresh");
  if (refBtn) refBtn.addEventListener("click", () => window.loadKnowledgeGraph());
});
