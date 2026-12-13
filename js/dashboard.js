let modChart = null, sevChart = null;

window.loadDashboard = async function () {
  const d = await CyberAPI.getDashboard();
  document.getElementById("kpi-scans").textContent = d.kpis.total_scans;
  document.getElementById("kpi-threats").textContent = d.kpis.threats_blocked;
  document.getElementById("kpi-forensics").textContent = d.kpis.forensic_artifacts;

  document.getElementById("recent-scans-tbody").innerHTML = d.recent_scans.map(s => {
    const cls = s.risk_score >= 65 ? "tag-high" : (s.risk_score >= 35 ? "tag-med" : "tag-low");
    return `<tr><td>${s.module}</td><td>${s.target}</td><td><span class="tag ${cls}">${s.verdict}</span></td><td>${s.risk_score}/100</td><td>${s.mitre_id || "T1566"}</td></tr>`;
  }).join("");

  if (modChart) modChart.destroy();
  modChart = new Chart(document.getElementById("chart-modules"), {
    type: "bar",
    data: {
      labels: Object.keys(d.by_module),
      datasets: [{ label: "Scans", data: Object.values(d.by_module), backgroundColor: "#00e5ff" }]
    },
    options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } }
  });

  if (sevChart) sevChart.destroy();
  sevChart = new Chart(document.getElementById("chart-severity"), {
    type: "doughnut",
    data: {
      labels: ["High Risk", "Medium Risk", "Safe / Low"],
      datasets: [{ data: [d.severity.high, d.severity.medium, d.severity.low], backgroundColor: ["#ef4444", "#f59e0b", "#10b981"] }]
    }
  });
};

window.loadReports = async function () {
  const d = await CyberAPI.getDashboard();
  document.getElementById("reports-tbody").innerHTML = d.recent_scans.map(s =>
    `<tr><td>${new Date(s.created_at).toLocaleString()}</td><td>${s.module}</td><td>${s.target}</td><td>${s.verdict}</td><td>${s.risk_score}/100</td></tr>`
  ).join("");
};

window.loadNotifications = async function () {
  const list = await CyberAPI.getNotifications();
  document.getElementById("notif-badge").textContent = list.length;
  document.getElementById("notifications-list").innerHTML = list.map(n => `
    <div class="card" style="background:var(--bg-input); border-left:3px solid var(--danger);">
      <strong>${n.title}</strong> <span style="font-size:0.78rem; color:var(--muted);">(${n.created_at})</span>
      <p style="font-size:0.88rem; color:var(--muted); margin-top:0.3rem;">${n.message}</p>
    </div>`).join("");
};

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("export-csv-btn").addEventListener("click", async () => {
    const d = await CyberAPI.getDashboard();
    const csv = ["Timestamp,Module,Target,Verdict,RiskScore", ...d.recent_scans.map(s => `"${s.created_at}","${s.module}","${s.target.replace(/"/g, "'")}","${s.verdict}",${s.risk_score}`)].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "CyberSentinel_Threat_Report.csv";
    a.click();
  });
});
