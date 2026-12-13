window.loadForensics = async function () {
  const items = await CyberAPI.getForensics();
  const metaEl = document.getElementById("forensics-meta-list");
  const ocrEl = document.getElementById("forensics-ocr-list");
  const timeEl = document.getElementById("forensics-timeline-list");

  if (!items.length) {
    const empty = "<p style='color:var(--muted);'>No evidence uploaded yet. Use the Evidence Upload tab first.</p>";
    metaEl.innerHTML = empty;
    ocrEl.innerHTML = empty;
    timeEl.innerHTML = empty;
    return;
  }

  metaEl.innerHTML = items.map(i => `
    <div class="card" style="background:var(--bg-input);">
      <strong>${i.filename}</strong> (${i.case_id})<br/>
      <span style="font-size:0.8rem; color:var(--accent);">SHA-256: ${i.sha256}</span>
      <pre style="font-size:0.8rem; color:var(--muted); margin-top:0.5rem; overflow-x:auto;">${JSON.stringify(i.metadata, null, 2)}</pre>
    </div>`).join("");

  ocrEl.innerHTML = items.map(i => `
    <div class="card" style="background:var(--bg-input);">
      <strong>${i.filename}</strong>
      <pre style="font-size:0.84rem; color:var(--text); margin-top:0.5rem; white-space:pre-wrap;">${i.ocr_text}</pre>
    </div>`).join("");

  timeEl.innerHTML = items.map(i => `
    <div class="timeline-item">
      <div class="timeline-time">${new Date(i.created_at).toLocaleString()} — ${i.case_id}</div>
      <div>Artifact <strong>${i.filename}</strong> ingested (${i.file_size} bytes)</div>
    </div>`).join("");
};

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("form-forensics").addEventListener("submit", async (e) => {
    e.preventDefault();
    const caseId = document.getElementById("for-case-id").value;
    const file = document.getElementById("for-file").files[0];
    if (!file) return;
    await CyberAPI.uploadForensic(caseId, file);
    alert(`Evidence '${file.name}' hashed and acquired under ${caseId}.`);
    window.loadForensics();
  });
});