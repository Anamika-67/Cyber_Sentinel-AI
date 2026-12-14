// =========================================================================
// CyberSentinel AI — Dashboard & User Profile Views
// All KPIs, charts, and model metrics come strictly from SQLite via FastAPI.
// =========================================================================

let modChart = null;
let riskChart = null;

async function populateModuleMetricBadges() {
  const res = await CyberAPI.getModelMetrics();
  if (!res || res.error) return;
  const byMod = {};
  (res.metrics || []).forEach(m => { byMod[m.module_type] = m; });

  ["phishing", "deepfake", "url", "email"].forEach(mod => {
    const el = document.getElementById(`metric-badge-${mod}`);
    if (!el) return;
    const m = byMod[mod];
    if (m) {
      el.textContent = `Test accuracy: ${(m.accuracy * 100).toFixed(2)}% (F1: ${(m.f1_score * 100).toFixed(2)}%)`;
    } else {
      el.textContent = "Test accuracy: Not evaluated yet";
    }
  });
}

window.loadDashboard = async function () {
  const d = await CyberAPI.getDashboard();
  if (!d || d.error) return;

  const k = d.kpis || {};
  document.getElementById("kpi-total").textContent = k.total_completed_scans ?? 0;
  document.getElementById("kpi-low").textContent = k.low_risk_scans ?? 0;
  document.getElementById("kpi-suspicious").textContent = k.suspicious_scans ?? 0;
  document.getElementById("kpi-high").textContent = k.high_risk_scans ?? 0;
  document.getElementById("kpi-uncertain").textContent = k.uncertain_scans ?? 0;

  populateModuleMetricBadges();

  // Render Recent Scans table (empty state if 0 scans)
  const recentBox = document.getElementById("recent-scans-container");
  const scans = d.recent_scans || [];
  if (!scans.length) {
    recentBox.innerHTML = `<div class="empty-state">No scans recorded yet. Choose one of the four detection modules above to run your first scan.</div>`;
  } else {
    recentBox.innerHTML = `
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Date &amp; Time</th>
              <th>Module</th>
              <th>Preview</th>
              <th>Verdict</th>
              <th>Risk Level</th>
              <th>Risk Score</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${scans.map(s => `
              <tr>
                <td style="white-space:nowrap;">${escapeHtml(formatDateTime(s.scan_date))}</td>
                <td><span class="tag tag-blue">${escapeHtml(formatModuleName(s.module_type))}</span></td>
                <td style="max-width:220px; word-break:break-word;">${escapeHtml(s.input_preview || "Submitted input")}</td>
                <td>${escapeHtml(s.verdict)}</td>
                <td><span class="tag ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
                <td>${s.risk_score !== null && s.risk_score !== undefined ? escapeHtml(s.risk_score) + "/100" : "N/A"}</td>
                <td><button type="button" class="btn-outline btn-sm" onclick="window.openStoredReportModal(${Number(s.scan_id)})">View Report</button></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  // Render Chart.js charts (if Chart loaded offline)
  if (typeof Chart === "function") {
    const bm = d.by_module || {};
    if (modChart) modChart.destroy();
    modChart = new Chart(document.getElementById("chart-modules"), {
      type: "bar",
      data: {
        labels: ["Phishing", "Deepfake", "URL Scanner", "Email"],
        datasets: [
          {
            label: "Completed Scans",
            data: [bm.phishing || 0, bm.deepfake || 0, bm.url || 0, bm.email || 0],
            backgroundColor: ["#3b82f6", "#00e5ff", "#a855f7", "#06b6d4"],
          },
        ],
      },
      options: {
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { precision: 0, color: "#94a3b8" }, grid: { color: "#1e293b" } },
          x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
        },
      },
    });

    const rd = d.risk_distribution || {};
    if (riskChart) riskChart.destroy();
    riskChart = new Chart(document.getElementById("chart-risk"), {
      type: "doughnut",
      data: {
        labels: ["Low Detected Risk", "Suspicious", "High Risk", "Uncertain"],
        datasets: [
          {
            data: [
              rd["Low detected risk"] || 0,
              rd["Suspicious"] || 0,
              rd["High risk"] || 0,
              rd["Uncertain"] || 0,
            ],
            backgroundColor: ["#10b981", "#f59e0b", "#ef4444", "#94a3b8"],
            borderColor: "#0f172a",
            borderWidth: 2,
          },
        ],
      },
      options: {
        animation: false,
        plugins: {
          legend: { labels: { color: "#cbd5e1" } },
        },
      },
    });
  }
};

window.loadProfile = async function () {
  const me = await CyberAPI.getMe();
  if (me && me.user) {
    document.getElementById("profile-name").textContent = me.user.name || "-";
    document.getElementById("profile-email").textContent = me.user.email || "-";
    document.getElementById("profile-created").textContent = formatDateTime(me.user.created_at);
    document.getElementById("profile-total-scans").textContent = me.summary?.total_completed_scans ?? 0;
    document.getElementById("profile-high-scans").textContent = me.summary?.high_risk_scans ?? 0;
  }

  const metricsBox = document.getElementById("profile-metrics-container");
  const mRes = await CyberAPI.getModelMetrics();
  if (!mRes || mRes.error || !(mRes.metrics || []).length) {
    metricsBox.innerHTML = `<div class="empty-state">No model evaluation metrics recorded in SQLite yet.</div>`;
    return;
  }

  metricsBox.innerHTML = `
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Module</th>
            <th>Model</th>
            <th>Dataset</th>
            <th>Accuracy</th>
            <th>Precision</th>
            <th>Recall</th>
            <th>F1-Score</th>
            <th>FPR</th>
            <th>FNR</th>
          </tr>
        </thead>
        <tbody>
          ${mRes.metrics.map(m => `
            <tr>
              <td><span class="tag tag-blue">${escapeHtml(formatModuleName(m.module_type))}</span></td>
              <td>${escapeHtml(m.model_name)} <span style="color:var(--muted); font-size:0.78rem;">(${escapeHtml(m.model_version)})</span></td>
              <td style="font-size:0.82rem;">${escapeHtml(m.dataset_name)}</td>
              <td><strong>${(m.accuracy * 100).toFixed(2)}%</strong></td>
              <td>${(m.precision * 100).toFixed(2)}%</td>
              <td>${(m.recall * 100).toFixed(2)}%</td>
              <td>${(m.f1_score * 100).toFixed(2)}%</td>
              <td>${(m.false_positive_rate * 100).toFixed(2)}%</td>
              <td>${(m.false_negative_rate * 100).toFixed(2)}%</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
};
