// =========================================================================
// CyberSentinel AI — Persistent Scan History (with Date Range Filter)
// =========================================================================

let activeModalBlobUrls = [];

function cleanupModalBlobs() {
  activeModalBlobUrls.forEach((u) => URL.revokeObjectURL(u));
  activeModalBlobUrls = [];
}

window.openStoredReportModal = async function (scanId) {
  const modal = document.getElementById("report-modal");
  const titleEl = document.getElementById("report-modal-title");
  const bodyEl = document.getElementById("report-modal-body");

  cleanupModalBlobs();
  titleEl.textContent = `Stored Analysis Report — Scan #${scanId}`;
  bodyEl.innerHTML = `<p style="color:var(--earthy-brown);">Loading stored report from SQLite...</p>`;
  modal.classList.remove("hidden");

  const detail = await CyberAPI.getScanDetail(scanId);
  if (detail.error) {
    bodyEl.innerHTML = `<div class="error-banner">${escapeHtml(detail.error)}</div>`;
    return;
  }

  let fileSection = "";
  if (detail.has_file) {
    fileSection = `
      <div style="margin-bottom:1rem; padding:0.9rem; background:var(--bg-surface); border:1px solid var(--border); border-radius:2px;">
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
      <pre style="background:var(--bg-surface); border:1px solid var(--border); border-radius:2px; padding:0.8rem; font-size:0.82rem; white-space:pre-wrap; word-break:break-word; max-height:180px; overflow-y:auto; margin-bottom:1rem;">${escapeHtml(detail.text_content)}</pre>
    `;
  }

  const actionsHtml = `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.6rem; margin-top:1.1rem; padding-top:0.9rem; border-top:1px solid var(--border);">
      <div>
        ${detail.analysis_status === "completed" ? `<button type="button" class="btn-outline btn-sm" id="modal-open-graph-btn">Open in Knowledge Graph</button>` : ""}
      </div>
      <button type="button" class="btn-danger btn-sm" id="modal-delete-scan-btn">Delete Scan Record</button>
    </div>
  `;

  bodyEl.innerHTML =
    fileSection +
    buildDetailedReportHtml(detail, { hideGraphAction: true, isModal: true }) +
    submittedInputSection +
    actionsHtml;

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
        img.style.borderRadius = "2px";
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
      if (window.loadRecentActivity) window.loadRecentActivity();
    });
  }
};

window.loadHistory = async function () {
  const container = document.getElementById("history-table-container");
  if (!container) return;

  const search = (document.getElementById("history-search")?.value || "").trim();
  const module = document.getElementById("history-module-filter")?.value || "";
  const risk_level = document.getElementById("history-risk-filter")?.value || "";
  const date_from = document.getElementById("history-date-from")?.value || "";
  const date_to = document.getElementById("history-date-to")?.value || "";

  container.innerHTML = `<p style="color:var(--text-secondary);">Loading scan history...</p>`;
  const res = await CyberAPI.getHistory({ module, risk_level, search, date_from, date_to });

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
            <th>Scan Title</th>
            <th>Module</th>
            <th>Date &amp; Time</th>
            <th>Verdict</th>
            <th>Risk Level</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          ${scans
            .map(
              (s) => `
            <tr>
              <td style="max-width:240px; word-break:break-word;">
                <strong>${escapeHtml(s.activity_title || "Scan #" + s.scan_id)}</strong>
                <div style="font-size:0.78rem; color:var(--text-secondary);">${escapeHtml(s.input_preview || "")}</div>
              </td>
              <td><span class="tag tag-module">${escapeHtml(formatModuleName(s.module_type))}</span></td>
              <td style="white-space:nowrap;">${escapeHtml(formatDateTime(s.scan_date))}</td>
              <td>${escapeHtml(s.verdict)}</td>
              <td><span class="tag ${riskBadgeClass(s.risk_level)}">${escapeHtml(s.risk_level)}</span></td>
              <td style="white-space:nowrap;">
                <button type="button" class="btn-outline btn-sm" onclick="window.openStoredReportModal(${Number(s.scan_id)})">View Report</button>
                <button type="button" class="btn-danger btn-sm" onclick="window.deleteHistoryRow(${Number(s.scan_id)})">Delete</button>
              </td>
            </tr>`
            )
            .join("")}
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
  if (window.loadRecentActivity) window.loadRecentActivity();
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
  ["history-module-filter", "history-risk-filter", "history-date-from", "history-date-to"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("change", () => window.loadHistory());
  });
  const refBtn = document.getElementById("refresh-history-btn");
  if (refBtn) refBtn.addEventListener("click", () => window.loadHistory());
});
