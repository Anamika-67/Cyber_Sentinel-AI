// =========================================================================
// CyberSentinel AI — Four Detection Modules UI & Safe Report Renderer
// =========================================================================

function buildKvRows(obj) {
  return Object.entries(obj)
    .map(([k, v]) => {
      const displayVal = v === null || v === undefined || v === "" ? "Unavailable" : String(v);
      return `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(displayVal)}</td></tr>`;
    })
    .join("");
}

function buildDetailedReportHtml(res, options = {}) {
  const badgeCls = riskBadgeClass(res.risk_level);
  const indicators = Array.isArray(res.detected_indicators) ? res.detected_indicators : [];
  const report = res.analysis_report || res;
  const meta = res.metadata || report.metadata || {};
  const features = res.extracted_features || report.extracted_features || {};

  const riskScoreText = res.risk_score !== null && res.risk_score !== undefined ? `${res.risk_score} / 100` : "Unavailable";
  const modelScoreText = res.model_score !== null && res.model_score !== undefined ? Number(res.model_score).toFixed(4) : "Unavailable";
  const durationText = res.analysis_duration !== null && res.analysis_duration !== undefined ? `${res.analysis_duration} s` : "Unavailable";

  let html = "";

  if (!options.isModal && res.scan_id && res.analysis_status === "completed") {
    html += `<div class="success-banner">Analysis report saved to your persistent Scan History (Scan #${escapeHtml(res.scan_id)}).</div>`;
  }

  html += `
    <div class="result-header">
      <div>
        <strong style="font-size:1.05rem; color:var(--text-primary);">${escapeHtml(res.verdict || "Unavailable")}</strong>
        <span class="tag ${badgeCls}" style="margin-left:0.5rem;">${escapeHtml(res.risk_level || "Unavailable")}</span>
      </div>
      <div style="font-size:0.82rem; color:var(--text-secondary);">
        Scan #${escapeHtml(res.scan_id || "-")} &bull; ${escapeHtml(formatDateTime(res.scan_date))}
      </div>
    </div>

    <div class="metrics-strip">
      <div class="metric-chip"><span class="m-label">Risk Score</span><span class="m-val">${escapeHtml(riskScoreText)}</span></div>
      <div class="metric-chip"><span class="m-label">Actual Model Score</span><span class="m-val">${escapeHtml(modelScoreText)}</span></div>
      <div class="metric-chip"><span class="m-label">Model</span><span class="m-val" style="font-size:0.83rem;">${escapeHtml(res.model_name || "Unavailable")} (${escapeHtml(res.model_version || "N/A")})</span></div>
      <div class="metric-chip"><span class="m-label">Analysis Duration</span><span class="m-val">${escapeHtml(durationText)}</span></div>
    </div>
  `;

  if (report.explanation) {
    html += `<p style="font-size:0.92rem; color:var(--text-primary); margin-bottom:0.85rem;">${escapeHtml(report.explanation)}</p>`;
  }

  if (report.scope_notice) {
    html += `<div class="info-banner" style="margin-bottom:0.85rem;">${escapeHtml(report.scope_notice)}</div>`;
  }

  if (indicators.length > 0) {
    html += `<h4>Supporting Evidence &amp; Detected Indicators</h4><ul>${indicators.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>`;
  }

  if (res.module_type === "deepfake") {
    const forensics = report.forensic_observations || features.forensic_observations || {};
    const fileHash = res.file_hash || report.file_hash || forensics.sha256 || "Unavailable";

    html += `
      <h4>File Integrity</h4>
      <table class="kv-table"><tbody>
        <tr><td>SHA-256 Hash</td><td><code>${escapeHtml(fileHash)}</code></td></tr>
        <tr><td>Original Filename</td><td>${escapeHtml(res.original_filename || "Unavailable")}</td></tr>
      </tbody></table>
    `;

    html += `
      <h4>Image Metadata (Genuine Extracted Fields)</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "Image Format": meta.image_format,
          "Dimensions": meta.image_dimensions,
          "File Size (bytes)": meta.file_size_bytes,
          "Color Mode": meta.color_mode,
          "Camera Manufacturer": meta.camera_manufacturer,
          "Camera Model": meta.camera_model,
          "Capture Date & Time": meta.capture_date_time,
          "Software": meta.software,
          "ISO": meta.iso,
          "Exposure Time": meta.exposure_time,
          "Aperture": meta.aperture,
          "Focal Length": meta.focal_length,
          "Orientation": meta.orientation,
          "Compression": meta.compression,
          "ICC Color Profile": meta.icc_color_profile,
          "XMP Metadata": meta.xmp_metadata,
          "XMP Creator Tool": meta.xmp_creator_tool,
          "GPS Privacy Policy": meta.gps_privacy_notice,
        })}
      </tbody></table>
    `;

    const ela = forensics.error_level_analysis || {};
    const noise = forensics.noise_statistics || {};
    const intensity = forensics.pixel_intensity_distribution || {};
    const rgb = forensics.rgb_channel_analysis || {};
    const tex = forensics.texture_analysis || {};
    const freq = forensics.frequency_domain_analysis || {};
    const jpegObs = forensics.jpeg_compression_observations || {};

    html += `
      <h4>Supporting Forensic Observations (Not Definitive Proof)</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "Error Level Analysis (ELA)": ela.applicable
            ? `Mean: ${ela.mean_error_level}, Std: ${ela.std_error_level}, Max: ${ela.max_error_level}, High-diff pixels: ${ela.high_difference_pixel_pct}% (Q=${ela.resave_quality})`
            : (ela.note || "Unavailable"),
          "Noise Statistics": noise.laplacian_variance !== undefined
            ? `Laplacian variance: ${noise.laplacian_variance}, Residual noise std: ${noise.residual_noise_std}`
            : "Unavailable",
          "Pixel Intensity (Grayscale)": intensity.grayscale_mean !== undefined
            ? `Mean: ${intensity.grayscale_mean}, Std: ${intensity.grayscale_std}, Dark clip: ${intensity.dark_clipping_pct}%, Bright clip: ${intensity.bright_clipping_pct}%`
            : "Unavailable",
          "RGB Channel Means / Stds": rgb.red_mean !== undefined
            ? `R(${rgb.red_mean}/${rgb.red_std}), G(${rgb.green_mean}/${rgb.green_std}), B(${rgb.blue_mean}/${rgb.blue_std})`
            : "Unavailable",
          "RGB Channel Correlations": rgb.rg_correlation !== undefined
            ? `R-G: ${rgb.rg_correlation}, G-B: ${rgb.gb_correlation}, R-B: ${rgb.rb_correlation}`
            : "Unavailable",
          "Texture (Sobel Gradient)": tex.sobel_gradient_mean !== undefined
            ? `Mean: ${tex.sobel_gradient_mean}, Std: ${tex.sobel_gradient_std}`
            : "Unavailable",
          "Frequency Domain (2D FFT)": freq.high_to_low_frequency_ratio !== undefined
            ? `High/Low energy ratio: ${freq.high_to_low_frequency_ratio} (Low: ${freq.low_frequency_log_energy}, High: ${freq.high_frequency_log_energy})`
            : "Unavailable",
          "JPEG Compression Info": jpegObs.applicable
            ? `Quantization tables: ${jpegObs.quantization_tables_count}, Progressive: ${jpegObs.progressive}, JFIF: ${jpegObs.jfif_version}`
            : (jpegObs.note || "Unavailable"),
        })}
      </tbody></table>
      <p style="font-size:0.8rem; margin-top:0.5rem;">${escapeHtml(forensics.forensic_disclaimer || "Forensic observations support review and are not standalone proof.")}</p>
    `;
  } else if (res.module_type === "url") {
    html += `
      <h4>Static URL Structure &amp; Extracted Features</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "Submitted URL": res.target || report.url || res.text_content || "Unavailable",
          "Scheme": meta.scheme,
          "Hostname": meta.hostname,
          "Top-Level Domain": meta.tld,
          "URL Length": features.url_length,
          "Subdomains": features.num_subdomains,
          "HTTPS Present": features.has_https ? "Yes (does not guarantee safety)" : "No",
          "IP Address Host": features.uses_ip_address ? "Yes" : "No",
          "Query Parameters": features.num_query_params,
          "URL Encoded Sequences": features.url_encoding_count,
          "Suspicious Keyword Count": features.suspicious_keyword_count,
          "Hostname Entropy": features.hostname_entropy,
        })}
      </tbody></table>
    `;
  } else if (res.module_type === "email") {
    const sender = report.sender_info || meta.sender_info || {};
    const auth = report.authentication_observations || meta.authentication_observations || {};
    const attachments = report.attachments || meta.attachments || [];
    const urls = report.embedded_url_analysis || meta.embedded_url_analysis || [];

    html += `
      <h4>Sender Information</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "From": sender.from_raw,
          "From Domain": sender.from_domain,
          "Subject": sender.subject,
          "Reply-To": sender.reply_to_address,
          "Return-Path": sender.return_path_address,
          "Date Header": sender.date,
        })}
      </tbody></table>

      <h4>Reported Email Authentication Headers (Not Independently Verified)</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "Reported SPF": auth.reported_spf,
          "Reported DKIM": auth.reported_dkim,
          "Reported DMARC": auth.reported_dmarc,
          "Verification Scope": auth.verification_note,
        })}
      </tbody></table>
    `;

    if (urls.length > 0) {
      html += `
        <h4>Embedded URL Analysis (${urls.length})</h4>
        <div style="overflow-x:auto;">
          <table>
            <thead><tr><th>URL</th><th>Verdict</th><th>Risk Score</th><th>Model Score</th></tr></thead>
            <tbody>
              ${urls
                .map(
                  (u) => `
                <tr>
                  <td style="word-break:break-all;"><code>${escapeHtml(u.url)}</code></td>
                  <td><span class="tag ${riskBadgeClass(u.risk_level)}">${escapeHtml(u.verdict)}</span></td>
                  <td>${u.risk_score !== null && u.risk_score !== undefined ? escapeHtml(u.risk_score) + "/100" : "N/A"}</td>
                  <td>${u.model_score !== null && u.model_score !== undefined ? escapeHtml(Number(u.model_score).toFixed(4)) : "N/A"}</td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `;
    }

    if (attachments.length > 0) {
      html += `
        <h4>Declared Attachments (${attachments.length} &mdash; Never Executed)</h4>
        <div style="overflow-x:auto;">
          <table>
            <thead><tr><th>Filename</th><th>Declared MIME Type</th><th>Size (bytes)</th><th>Risk Flag</th></tr></thead>
            <tbody>
              ${attachments
                .map(
                  (a) => `
                <tr>
                  <td>${escapeHtml(a.filename)}</td>
                  <td>${escapeHtml(a.declared_content_type)}</td>
                  <td>${escapeHtml(a.size_bytes)}</td>
                  <td>${a.risky_extension ? '<span class="tag tag-high">Risky Extension</span>' : (a.archive_extension ? '<span class="tag tag-med">Archive</span>' : '<span class="tag tag-neutral">Standard</span>')}</td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `;
    }
  } else if (res.module_type === "phishing") {
    html += `
      <h4>Message Analysis Details</h4>
      <table class="kv-table"><tbody>
        ${buildKvRows({
          "Sender Provided": meta.sender || "Not provided",
          "Word Count": features.word_count,
          "Character Count": features.character_count,
          "Urgency Indicators Found": features.urgency_indicator_count,
          "Credential Indicators Found": features.credential_indicator_count,
          "Embedded URLs Found": features.embedded_url_count,
          "Bounded Heuristic Adjustment": features.heuristic_adjustment !== undefined ? `+${features.heuristic_adjustment}` : "Unavailable",
        })}
      </tbody></table>
    `;
  }

  if (report.scoring_policy) {
    html += `<p style="font-size:0.8rem; margin-top:0.9rem;"><strong>Scoring Policy:</strong> ${escapeHtml(report.scoring_policy)}</p>`;
  }

  if (!options.hideGraphAction && res.scan_id && res.analysis_status !== "failed") {
    html += `
      <div style="margin-top:1rem; display:flex; gap:0.65rem; flex-wrap:wrap;">
        <button type="button" class="btn-outline btn-sm" onclick="window.openScanInGraph(${Number(res.scan_id)})">Inspect in Knowledge Graph</button>
        <button type="button" class="btn-outline btn-sm" onclick="window.navigateToView('view-history')">View Scan History</button>
      </div>
    `;
  }

  return html;
}

function showScanError(containerId, message) {
  const box = document.getElementById(containerId);
  box.innerHTML = `<div class="error-banner" style="margin-top:0;">${escapeHtml(message)}</div>`;
  box.classList.add("show");
}

function showScanLoading(containerId, message) {
  const box = document.getElementById(containerId);
  box.innerHTML = `<p style="color:var(--earthy-brown); font-size:0.9rem;">${escapeHtml(message)}</p>`;
  box.classList.add("show");
}

function notifyScanCompleted() {
  if (typeof window.loadRecentActivity === "function") window.loadRecentActivity();
}

document.addEventListener("DOMContentLoaded", () => {
  const phishForm = document.getElementById("form-phishing");
  if (phishForm) {
    phishForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-phishing");
      const text = document.getElementById("phish-text").value.trim();
      const sender = document.getElementById("phish-sender").value.trim();

      if (!text) {
        return showScanError("res-phishing", "Please enter a suspicious message or text to analyze.");
      }

      btn.disabled = true;
      btn.textContent = "Analyzing...";
      showScanLoading("res-phishing", "Running TF-IDF extraction and phishing classification model...");
      try {
        const res = await CyberAPI.scanPhishing(text, sender);
        if (res.error) {
          showScanError("res-phishing", res.error);
        } else {
          const box = document.getElementById("res-phishing");
          box.innerHTML = buildDetailedReportHtml(res);
          box.classList.add("show");
          notifyScanCompleted();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Message";
      }
    });
  }

  const deepInput = document.getElementById("deepfake-file");
  const previewWrap = document.getElementById("deepfake-preview-wrap");
  const previewImg = document.getElementById("deepfake-preview-img");
  let previewObjectUrl = null;

  if (deepInput) {
    deepInput.addEventListener("change", () => {
      if (previewObjectUrl) {
        URL.revokeObjectURL(previewObjectUrl);
        previewObjectUrl = null;
      }
      const file = deepInput.files[0];
      if (!file) {
        previewWrap.style.display = "none";
        return;
      }
      if (!/\.(jpg|jpeg|png)$/i.test(file.name)) {
        previewWrap.style.display = "none";
        showScanError("res-deepfake", "Unsupported format. Please select a JPG, JPEG, or PNG image.");
        return;
      }
      if (file.size > 5 * 1024 * 1024) {
        previewWrap.style.display = "none";
        showScanError("res-deepfake", "Selected image exceeds the 5 MB upload limit.");
        return;
      }
      previewObjectUrl = URL.createObjectURL(file);
      previewImg.src = previewObjectUrl;
      previewWrap.style.display = "block";
    });
  }

  const deepForm = document.getElementById("form-deepfake");
  if (deepForm) {
    deepForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-deepfake");
      const file = deepInput.files[0];
      if (!file) {
        return showScanError("res-deepfake", "Please select a JPG, JPEG, or PNG image file.");
      }
      if (!/\.(jpg|jpeg|png)$/i.test(file.name)) {
        return showScanError("res-deepfake", "Only JPG, JPEG, and PNG image formats are supported.");
      }
      if (file.size > 5 * 1024 * 1024) {
        return showScanError("res-deepfake", "File size exceeds the 5 MB limit.");
      }

      btn.disabled = true;
      btn.textContent = "Analyzing Image...";
      showScanLoading("res-deepfake", "Running pre-trained deep-learning model, EXIF extraction, and forensic checks on CPU...");
      try {
        const res = await CyberAPI.scanDeepfake(file);
        if (res.error) {
          showScanError("res-deepfake", res.error);
        } else {
          const box = document.getElementById("res-deepfake");
          box.innerHTML = buildDetailedReportHtml(res);
          box.classList.add("show");
          notifyScanCompleted();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Image";
      }
    });
  }

  const urlForm = document.getElementById("form-url");
  if (urlForm) {
    urlForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-url");
      const urlVal = document.getElementById("url-target").value.trim();
      if (!urlVal) {
        return showScanError("res-url", "Please enter a URL to analyze.");
      }

      btn.disabled = true;
      btn.textContent = "Analyzing URL...";
      showScanLoading("res-url", "Extracting static lexical URL features and running ML classifier...");
      try {
        const res = await CyberAPI.scanUrl(urlVal);
        if (res.error) {
          showScanError("res-url", res.error);
        } else {
          const box = document.getElementById("res-url");
          box.innerHTML = buildDetailedReportHtml(res);
          box.classList.add("show");
          notifyScanCompleted();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Analyze URL";
      }
    });
  }

  let activeEmailMode = "paste";
  document.querySelectorAll("[data-email-tab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-email-tab]").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll("#form-email .sub-panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      const targetId = tab.dataset.emailTab;
      document.getElementById(targetId).classList.add("active");
      activeEmailMode = targetId === "email-file-panel" ? "file" : "paste";
    });
  });

  const emailForm = document.getElementById("form-email");
  if (emailForm) {
    emailForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-email");
      let payload = {};

      if (activeEmailMode === "file") {
        const file = document.getElementById("email-file").files[0];
        if (!file) {
          return showScanError("res-email", "Please select a .eml file to analyze.");
        }
        if (!file.name.toLowerCase().endsWith(".eml")) {
          return showScanError("res-email", "Only .eml files are accepted in file upload mode.");
        }
        if (file.size > 2 * 1024 * 1024) {
          return showScanError("res-email", "The .eml file exceeds the 2 MB limit.");
        }
        payload = { file };
      } else {
        const headers = document.getElementById("email-headers").value.trim();
        const body = document.getElementById("email-body").value.trim();
        if (!headers && !body) {
          return showScanError("res-email", "Please paste email headers, email content, or switch to Upload .eml File.");
        }
        payload = { headers, body };
      }

      btn.disabled = true;
      btn.textContent = "Analyzing Email...";
      showScanLoading("res-email", "Parsing email headers, checking links statically, and running phishing classifier...");
      try {
        const res = await CyberAPI.scanEmail(payload);
        if (res.error) {
          showScanError("res-email", res.error);
        } else {
          const box = document.getElementById("res-email");
          box.innerHTML = buildDetailedReportHtml(res);
          box.classList.add("show");
          notifyScanCompleted();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Email";
      }
    });
  }
});
