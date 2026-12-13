function renderScanResult(elId, res) {
  const box = document.getElementById(elId);
  const cls = res.risk_score >= 65 ? "tag-high" : (res.risk_score >= 35 ? "tag-med" : "tag-low");
  box.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <strong>Verdict: <span class="tag ${cls}">${res.verdict}</span></strong>
      <span>Risk Score: <strong>${res.risk_score}/100</strong> | Confidence: <strong>${Math.round(res.confidence * 100)}%</strong></span>
    </div>
    <ul>${res.indicators.map(i => `<li>${i}</li>`).join("")}</ul>
  `;
  box.classList.add("show");
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("form-phishing").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await CyberAPI.scanPhishing(
      document.getElementById("phish-text").value,
      document.getElementById("phish-sender").value
    );
    renderScanResult("res-phishing", res);
  });

  document.getElementById("form-deepfake").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = document.getElementById("deepfake-file").files[0];
    if (!file) return;
    const res = await CyberAPI.scanDeepfake(file);
    renderScanResult("res-deepfake", res);
  });

  document.getElementById("form-url").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await CyberAPI.scanUrl(document.getElementById("url-target").value);
    renderScanResult("res-url", res);
  });

  document.getElementById("form-email").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await CyberAPI.scanEmail(document.getElementById("email-raw").value);
    renderScanResult("res-email", res);
  });
});