// =========================================================================
// CyberSentinel AI — Functional Security Dashboard
// Warm Aesop-inspired Chart.js visualizations & real SQLite statistics.
// =========================================================================

let modChart = null;
let riskChart = null;

async function populateModuleMetricBadges() {
  const res = await CyberAPI.getModelMetrics();
  if (!res || res.error) return;
  const byMod = {};
  (res.metrics || []).forEach((m) => {
    byMod[m.module_type] = m;
  });

  ["phishing", "deepfake", "url", "email"].forEach((mod) => {
    const el = document.getElementById(`metric-badge-${mod}`);
    if (!el) return;
    const m = byMod[mod];
    if (m) {
      el.textContent = `Test accuracy: ${(m.accuracy * 100).toFixed(2)}% (F1: ${(m.f1_score * 100).toFixed(2)}%)`;
    } else {
      el.textContent = "Test accuracy: Pending evaluation";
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

  const recentBox = document.getElementById("recent-scans-container");
  const scans = d.recent_scans || [];
  if (!scans.length) {
    recentBox.innerHTML = `<div class="empty-state">No scans recorded yet. Select one of the four detection tools below to run your first analysis.</div>`;
  } else {
    recentBox.innerHTML = `
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Date &amp; Time</th>
              <th>Module</th>
              <th>Activity</th>
              <th>Verdict</th>
              <th>Risk Level</th>
              <th>Risk Score</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${scans
              .map(
                (s) => `
              <tr>
                <td style="white-space:nowrap;">${escapeHtml(formatDateTime(s.scan_date))}</td>
                <td><span class="tag tag-module">${escapeHtml(formatModuleName(s.module_type))}</span></td>
                <td style="max-width:220px; word-break:break-word;">${escapeHtml(s.activity_title || s.input_preview || "Submitted input")}</td>
                <td>${escapeHtml(s.verdict)}</td>
                <td><span class="tag ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
                <td>${s.risk_score !== null && s.risk_score !== undefined ? escapeHtml(s.risk_score) + "/100" : "N/A"}</td>
                <td><button type="button" class="btn-outline btn-sm" onclick="window.openStoredReportModal(${Number(s.scan_id)})">View Report</button></td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;
  }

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
            backgroundColor: ["#0F3A68", "#1B5694", "#286EB0", "#0C2D52"],
            borderRadius: 4,
          },
        ],
      },
      options: {
        animation: false,
        plugins: { legend: { display: false } },
        scales: {
          y: {
            beginAtZero: true,
            ticks: { precision: 0, color: "#081C30" },
            grid: { color: "rgba(8, 28, 48, 0.16)" },
          },
          x: {
            ticks: { color: "#081C30" },
            grid: { display: false },
          },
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
            backgroundColor: ["#0A5C30", "#B45309", "#991B1B", "#334E68"],
            borderColor: "#6EB6D4",
            borderWidth: 2,
          },
        ],
      },
      options: {
        animation: false,
        plugins: {
          legend: { labels: { color: "#081C30" } },
        },
      },
    });
  }
};
