let cachedCves = [];

function renderCves(list) {
  document.getElementById("intel-cve-tbody").innerHTML = list.map(c =>
    `<tr><td><strong>${c.cve}</strong></td><td><span class="tag ${c.severity === 'CRITICAL' ? 'tag-high' : 'tag-med'}">${c.severity}</span></td><td>${c.cvss}</td><td>${c.product}</td><td>${c.summary}</td></tr>`
  ).join("");
}

window.loadThreatIntel = async function () {
  const data = await CyberAPI.getIntel();
  cachedCves = data.cves;

  document.getElementById("intel-feed-tbody").innerHTML = data.live_feed.map(f =>
    `<tr><td>${f.time}</td><td><code>${f.indicator}</code></td><td>${f.type}</td><td>${f.threat}</td><td><span class="tag tag-high">${f.confidence}</span></td></tr>`
  ).join("");

  renderCves(cachedCves);

  document.getElementById("intel-mitre-tbody").innerHTML = data.mitre.map(m =>
    `<tr><td><strong>${m.id}</strong></td><td>${m.name}</td><td><span class="tag tag-med">${m.tactic}</span></td><td>${m.description}</td></tr>`
  ).join("");
};

window.loadKnowledgeGraph = async function () {
  const data = await CyberAPI.getGraph();
  cytoscape({
    container: document.getElementById("cy-container"),
    elements: [...data.nodes, ...data.edges],
    style: [
      { selector: "node", style: { "background-color": "#00e5ff", "label": "data(label)", "color": "#f8fafc", "font-size": "11px", "text-valign": "bottom", "text-margin-y": 5 } },
      { selector: 'node[type="threat"]', style: { "background-color": "#ef4444" } },
      { selector: 'node[type="mitre"]', style: { "background-color": "#f59e0b" } },
      { selector: 'node[type="safe"]', style: { "background-color": "#10b981" } },
      { selector: "edge", style: { "width": 2, "line-color": "#334155", "target-arrow-color": "#334155", "target-arrow-shape": "triangle", "curve-style": "bezier", "label": "data(label)", "font-size": "9px", "color": "#94a3b8" } }
    ],
    layout: { name: "cose", animate: true }
  });
};

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("cve-search-input").addEventListener("input", (e) => {
    const q = e.target.value.toLowerCase();
    renderCves(cachedCves.filter(c => c.cve.toLowerCase().includes(q) || c.product.toLowerCase().includes(q) || c.summary.toLowerCase().includes(q)));
  });

  document.getElementById("form-ioc").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await CyberAPI.searchIoc(document.getElementById("ioc-query").value);
    const box = document.getElementById("res-ioc");
    const cls = res.reputation === "MALICIOUS" ? "tag-high" : "tag-low";
    box.innerHTML = `
      <strong>Indicator:</strong> <code>${res.indicator}</code> &nbsp;|&nbsp;
      <strong>Reputation:</strong> <span class="tag ${cls}">${res.reputation}</span> &nbsp;|&nbsp;
      <strong>Detections:</strong> ${res.malicious_engines ?? 0}/${res.total_engines ?? 72} engines
    `;
    box.classList.add("show");
  });

  document.getElementById("refresh-graph-btn").addEventListener("click", window.loadKnowledgeGraph);
});