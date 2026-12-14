// =========================================================================
// CyberSentinel AI — Persistent Scan History & Stored Report Modal
// =========================================================================

let activeModalBlobUrls = [];

function cleanupModalBlobs() {
  activeModalBlobUrls.forEach(u => URL.revokeObjectURL(u));
  activeModalBlobUrls = [];
}

window.openStoredReportModal = async function (scanId) {
  const modal = document.getElementById("report-modal");
  const titleEl = document.getElementById("report-modal-title");
  const bodyEl = document.getElementById("report-modal-body");

  cleanupModalBlobs();
  titleEl.textContent = `Stored Analysis Report — Scan #${scanId}`;
  bodyEl.innerHTML = `<p style="color:var(--accent);">Loading stored report from SQLite...</p>`;
  modal.classList.remove("hidden");

  const detail = await CyberAPI.getScanDetail(scanId);
  if (detail.error) {
    bodyEl.innerHTML = `<div class="error-banner">${escapeHtml(detail.error)}</div>`;
    return;
  }

  let fileSection = "";
  if (detail.has_file) {
    fileSection = `
      <div style="margin-bottom:1rem; padding:0.85rem; background:var(--bg-input); border:1px solid var(--border); border-radius:8px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
          <strong>Stored File: ${escapeHtml(detail.original_filename || "file")} (${escapeHtml(detail.file_size || 0)} bytes)</strong>
          <button type="button" id="modal-download-file-btn" class="btn-outline btn-sm">Download Original File</button>
        </div>
        <div id="modal-image-preview-slot" style="margin-top:0.65rem;"></div>
      </div>
    `;
  }

  let submittedInputSection = "";
  if (detail.text_content) {
    submittedInputSection = `
      <h4>Stored Submitted Content</h4>
      <pre style="background:var(--bg-input); border:1px solid var(--border); border-radius:6px; padding:0.75rem; font-size:0.82rem; white-space:pre-wrap; word-break:break-word; max-height:180px; overflow-y:auto; margin-bottom:1rem;">${escapeHtml(detail.text_content)}</pre>
    `;
  }

  const actionsHtml = `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-top:1rem; padding-top:0.85rem; border-top:1px solid var(--border);">
      <div>
        ${detail.analysis_status === "completed" ? `<button type="button" class="btn-outline btn-sm" id="modal-open-graph-btn">Open in Knowledge Graph</button>` : ""}
      </div>
      <button type="button" class="btn-danger btn-sm" id="modal-delete-scan-btn">Delete Scan Record</button>
    </div>
  `;

  bodyEl.innerHTML = fileSection + buildDetailedReportHtml(detail, { hideGraphAction: true }) + submittedInputSection + actionsHtml;

  // Bind download & image preview if file exists
  if (detail.has_file) {
    const dlBtn = document.getElementById("modal-download-file-btn");
    if (dlBtn) {
      dlBtn.addEventListener("click", async () => {
        try {
          const { blob } = await CyberAPI.fetchScanFileBlob(scanId, true);
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = detail.original_filename || `scan_${scanId}`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (err) {
          alert(err.message || "Failed to download file.");
        }
      });
    }

    if (detail.file_type && detail.file_type.startsWith("image/")) {
      const slot = document.getElementById("modal-image-preview-slot");
      try {
        const { blob } = await CyberAPI.fetchScanFileBlob(scanId, false);
        const objUrl = URL.createObjectURL(blob);
        activeModalBlobUrls.push(objUrl);
        const img = document.createElement("img");
        img.src = objUrl;
        img.alt = "Stored uploaded image preview";
        img.style.maxWidth = "320px";
        img.style.maxHeight = "220px";
        img.style.borderRadius = "6px";
        img.style.border = "1px solid var(--border)";
        slot.appendChild(img);
      } catch {
        slot.textContent = "Image preview unavailable.";
      }
    }
  }

  const graphBtn = document.getElementById("modal-open-graph-btn");
  if (graphBtn) {
    graphBtn.addEventListener("click", () => {
      modal.classList.add("hidden");
      cleanupModalBlobs();
      window.openScanInGraph(scanId);
    });
  }

  const delBtn = document.getElementById("modal-delete-scan-btn");
  if (delBtn) {
    delBtn.addEventListener("click", async () => {
      if (!confirm(`Permanently delete Scan #${scanId} and its stored data?`)) return;
      const res = await CyberAPI.deleteScan(scanId);
      if (res.error) {
        alert(res.error);
        return;
      }
      modal.classList.add("hidden");
      cleanupModalBlobs();
      if (window.loadHistory) window.loadHistory();
      if (window.loadDashboard) window.loadDashboard();
    });
  }
};

window.loadHistory = async function () {
  const container = document.getElementById("history-table-container");
  if (!container) return;

  const search = (document.getElementById("history-search")?.value || "").trim();
  const module = document.getElementById("history-module-filter")?.value || "";
  const risk_level = document.getElementById("history-risk-filter")?.value || "";

  container.innerHTML = `<p style="color:var(--muted);">Loading scan history...</p>`;
  const res = await CyberAPI.getHistory({ module, risk_level, search });

  if (res.error) {
    container.innerHTML = `<div class="error-banner">${escapeHtml(res.error)}</div>`;
    return;
  }

  const scans = res.scans || [];
  if (!scans.length) {
    container.innerHTML = `<div class="empty-state">No scan records match your filters. Run a detection scan to populate Scan History.</div>`;
    return;
  }

  container.innerHTML = `
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Date &amp; Time</th>
            <th>Module</th>
            <th>Input Preview</th>
            <th>Verdict</th>
            <th>Risk Level</th>
            <th>Risk Score</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${scans.map(s => `
            <tr>
              <td>#${escapeHtml(s.scan_id)}</td>
              <td style="white-space:nowrap;">${escapeHtml(formatDateTime(s.scan_date))}</td>
              <td><span class="tag tag-blue">${escapeHtml(formatModuleName(s.module_type))}</span></td>
              <td style="max-width:240px; word-break:break-word;">${escapeHtml(s.input_preview || "Submitted input")}</td>
              <td>${escapeHtml(s.verdict)}</td>
              <td><span class="tag ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
              <td>${s.risk_score !== null && s.risk_score !== undefined ? escapeHtml(s.risk_score) + "/100" : "N/A"}</td>
              <td style="white-space:nowrap;">
                <button type="button" class="btn-outline btn-sm" onclick="window.openStoredReportModal(${Number(s.scan_id)})">Report</button>
                ${s.analysis_status === "completed" ? `<button type="button" class="btn-outline btn-sm" onclick="window.openScanInGraph(${Number(s.scan_id)})">Graph</button>` : ""}
                <button type="button" class="btn-danger btn-sm" onclick="window.deleteHistoryRow(${Number(s.scan_id)})">Delete</button>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
};

window.deleteHistoryRow = async function (scanId) {
  if (!confirm(`Delete Scan #${scanId} permanently from SQLite?`)) return;
  const res = await CyberAPI.deleteScan(scanId);
  if (res.error) {
    alert(res.error);
    return;
  }
  window.loadHistory();
  if (window.loadDashboard) window.loadDashboard();
};

document.addEventListener("DOMContentLoaded", () => {
  const modal = document.getElementById("report-modal");
  const closeBtn = document.getElementById("close-report-modal");
  if (closeBtn) {
    closeBtn.addEventListener("click", () => {
      modal.classList.add("hidden");
      cleanupModalBlobs();
    });
  }
  if (modal) {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) {
        modal.classList.add("hidden");
        cleanupModalBlobs();
      }
    });
  }

  let searchTimer = null;
  const searchEl = document.getElementById("history-search");
  if (searchEl) {
    searchEl.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => window.loadHistory(), 220);
    });
  }
  const modEl = document.getElementById("history-module-filter");
  if (modEl) modEl.addEventListener("change", () => window.loadHistory());
  const riskEl = document.getElementById("history-risk-filter");
  if (riskEl) riskEl.addEventListener("change", () => window.loadHistory());
  const refBtn = document.getElementById("refresh-history-btn");
  if (refBtn) refBtn.addEventListener("click", () => window.loadHistory());
});
