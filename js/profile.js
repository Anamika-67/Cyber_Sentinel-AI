// =========================================================================
// CyberSentinel AI — Profile, Student Trial, Plans (Demo) & Settings Logic
// All changes persist to SQLite via authenticated FastAPI endpoints.
// =========================================================================

let profileAvatarBlobUrl = null;
let cachedProfile = null;

function setFeedback(elId, msg, isError = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  if (!msg) {
    el.innerHTML = "";
    return;
  }
  el.innerHTML = `<div class="${isError ? "error-banner" : "success-banner"}" style="margin-top:0;">${escapeHtml(msg)}</div>`;
}

function toggleStudentPanelVisibility() {
  const sel = document.getElementById("prof-account-type");
  const panel = document.getElementById("student-fields-panel");
  if (!sel || !panel) return;
  panel.style.display = sel.value === "Student" ? "block" : "none";
}

function renderStudentStatusBox(profile) {
  const box = document.getElementById("student-status-box");
  const confirmBtn = document.getElementById("btn-student-confirm-demo");
  if (!box) return;

  const status = profile.student_verification_status || "not_submitted";
  if (status === "demo_verified") {
    box.innerHTML = `
      <strong>Status: Verified (Local Academic Demonstration)</strong><br/>
      University email <code>${escapeHtml(profile.university_email || "N/A")}</code> completed local demonstration verification.<br/>
      Trial period: ${escapeHtml(formatDateTime(profile.trial_start_date))} &rarr; ${escapeHtml(formatDateTime(profile.trial_expiration_date))}.
    `;
    if (confirmBtn) confirmBtn.style.display = "none";
  } else if (status === "submitted_pending_review") {
    box.innerHTML = `
      <strong>Status: Submitted (Not Yet Verified)</strong><br/>
      University email <code>${escapeHtml(profile.university_email || "N/A")}</code> has been saved, but is <em>not</em> automatically verified merely by its domain.
      Because CyberSentinel AI runs offline, use <strong>Complete Local Demo Verification</strong> below to simulate manual approval and preview the 1-month Student Pro trial.
    `;
    if (confirmBtn) confirmBtn.style.display = "inline-flex";
  } else {
    box.innerHTML = `
      <strong>Status: Not Submitted</strong><br/>
      Enter your university email address above and click <em>Apply for 1-Month Student Pro Trial</em> to submit your student details.
    `;
    if (confirmBtn) confirmBtn.style.display = "none";
  }
}

async function renderProfileAvatar(profile) {
  const slot = document.getElementById("profile-avatar-preview");
  if (!slot) return;
  if (profileAvatarBlobUrl) {
    URL.revokeObjectURL(profileAvatarBlobUrl);
    profileAvatarBlobUrl = null;
  }
  const initials = getUserInitials(profile?.name, profile?.email);
  slot.textContent = initials;

  if (profile && profile.has_profile_photo) {
    try {
      const blob = await CyberAPI.fetchProfilePhotoBlob();
      if (blob) {
        profileAvatarBlobUrl = URL.createObjectURL(blob);
        slot.textContent = "";
        const img = document.createElement("img");
        img.src = profileAvatarBlobUrl;
        img.alt = "User profile photograph";
        slot.appendChild(img);
      }
    } catch {
      slot.textContent = initials;
    }
  }
}

window.loadProfile = async function () {
  const res = await CyberAPI.getProfile();
  if (!res || res.error || !res.profile) return;

  const p = res.profile;
  cachedProfile = p;
  window.refreshSidebarUser(p);

  document.getElementById("profile-heading-name").textContent = p.name || "-";
  document.getElementById("profile-heading-email").textContent = p.email || "-";
  document.getElementById("profile-plan-badge").textContent = `${p.subscription_plan || "Free"} Plan`;
  document.getElementById("profile-type-badge").textContent = p.account_type || "Individual";

  document.getElementById("profile-email").textContent = p.email || "-";
  document.getElementById("profile-created").textContent = formatDateTime(p.created_at);
  document.getElementById("profile-plan-text").textContent =
    p.trial_expiration_date && p.student_verification_status === "demo_verified"
      ? `${p.subscription_plan} (Student Demo Trial until ${formatShortDate(p.trial_expiration_date)})`
      : `${p.subscription_plan || "Free"} (Local Demonstration)`;
  document.getElementById("profile-total-scans").textContent = res.summary?.total_completed_scans ?? 0;
  document.getElementById("profile-high-scans").textContent = res.summary?.high_risk_scans ?? 0;

  document.getElementById("prof-name").value = p.name || "";
  document.getElementById("prof-phone").value = p.phone || "";
  document.getElementById("prof-bio").value = p.bio || "";
  document.getElementById("prof-account-type").value = p.account_type || "Individual";
  document.getElementById("prof-university").value = p.university_name || "";
  document.getElementById("prof-course").value = p.course_degree || "";
  document.getElementById("prof-uni-email").value = p.university_email || "";
  document.getElementById("prof-grad-year").value = p.graduation_year || "";

  toggleStudentPanelVisibility();
  renderStudentStatusBox(p);
  await renderProfileAvatar(p);

  // Load evaluated model metrics table from SQLite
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
          ${mRes.metrics
            .map(
              (m) => `
            <tr>
              <td><span class="tag tag-module">${escapeHtml(formatModuleName(m.module_type))}</span></td>
              <td>${escapeHtml(m.model_name)} <span style="color:var(--text-secondary); font-size:0.78rem;">(${escapeHtml(m.model_version)})</span></td>
              <td style="font-size:0.82rem;">${escapeHtml(m.dataset_name)}</td>
              <td><strong>${(m.accuracy * 100).toFixed(2)}%</strong></td>
              <td>${(m.precision * 100).toFixed(2)}%</td>
              <td>${(m.recall * 100).toFixed(2)}%</td>
              <td>${(m.f1_score * 100).toFixed(2)}%</td>
              <td>${(m.false_positive_rate * 100).toFixed(2)}%</td>
              <td>${(m.false_negative_rate * 100).toFixed(2)}%</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>
  `;
};

window.loadPlans = async function () {
  const res = await CyberAPI.getProfile();
  if (!res || res.error || !res.profile) return;
  const p = res.profile;
  cachedProfile = p;
  window.refreshSidebarUser(p);

  const currentPlan = p.subscription_plan || "Free";
  ["Free", "Pro", "Business"].forEach((tier) => {
    const card = document.getElementById(`plan-card-${tier}`);
    const btn = card?.querySelector(".plan-select-btn");
    if (!card || !btn) return;
    const isCurrent = tier === currentPlan;
    card.classList.toggle("active-plan", isCurrent);
    btn.disabled = isCurrent;
    if (isCurrent) {
      btn.textContent = "Current Plan";
    } else if (tier === "Free") {
      btn.textContent = "Switch to Free (Demo)";
    } else if (tier === "Pro") {
      btn.textContent = "Upgrade to Pro (Demo)";
    } else {
      btn.textContent = "Choose Business (Demo)";
    }
  });

  const statusEl = document.getElementById("plans-trial-status");
  if (statusEl) {
    if (p.student_verification_status === "demo_verified" && p.trial_expiration_date) {
      statusEl.textContent = `Student Pro demo trial active until ${formatDateTime(p.trial_expiration_date)}.`;
    } else if (p.student_verification_status === "submitted_pending_review") {
      statusEl.textContent = `University email (${p.university_email}) submitted — open My Profile to complete demonstration verification.`;
    } else {
      statusEl.textContent = "";
    }
  }
};

window.loadSettings = function () {
  const toggle = document.getElementById("toggle-reduced-motion");
  if (toggle) {
    toggle.checked = localStorage.getItem("cs_reduced_motion") === "1";
  }
};

document.addEventListener("DOMContentLoaded", () => {
  const acctType = document.getElementById("prof-account-type");
  if (acctType) acctType.addEventListener("change", toggleStudentPanelVisibility);

  // Save profile fields
  const editForm = document.getElementById("form-profile-edit");
  if (editForm) {
    editForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("btn-save-profile");
      btn.disabled = true;
      btn.textContent = "Saving...";
      try {
        const res = await CyberAPI.updateProfile({
          name: document.getElementById("prof-name").value.trim(),
          phone: document.getElementById("prof-phone").value.trim(),
          bio: document.getElementById("prof-bio").value.trim(),
          account_type: document.getElementById("prof-account-type").value,
          university_name: document.getElementById("prof-university").value.trim(),
          course_degree: document.getElementById("prof-course").value.trim(),
          university_email: document.getElementById("prof-uni-email").value.trim(),
          graduation_year: document.getElementById("prof-grad-year").value.trim(),
        });
        if (res.error) {
          setFeedback("profile-feedback", res.error, true);
        } else {
          setFeedback("profile-feedback", "Profile information saved to SQLite.");
          await window.loadProfile();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Save Profile Changes";
      }
    });
  }

  // Upload profile photograph
  const photoForm = document.getElementById("form-profile-photo");
  if (photoForm) {
    photoForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("profile-photo-input");
      const file = input?.files?.[0];
      if (!file) {
        return setFeedback("profile-feedback", "Please choose a JPG or PNG photograph first.", true);
      }
      if (!/\.(jpg|jpeg|png)$/i.test(file.name)) {
        return setFeedback("profile-feedback", "Profile photograph must be JPG, JPEG, or PNG.", true);
      }
      if (file.size > 2 * 1024 * 1024) {
        return setFeedback("profile-feedback", "Profile photograph exceeds the 2 MB limit.", true);
      }

      const btn = document.getElementById("btn-upload-photo");
      btn.disabled = true;
      btn.textContent = "Uploading...";
      try {
        const res = await CyberAPI.uploadProfilePhoto(file);
        if (res.error) {
          setFeedback("profile-feedback", res.error, true);
        } else {
          input.value = "";
          setFeedback("profile-feedback", "Profile photograph updated.");
          await window.loadProfile();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Upload Photograph";
      }
    });
  }

  // Remove profile photo (revert to initials)
  const removePhotoBtn = document.getElementById("btn-remove-photo");
  if (removePhotoBtn) {
    removePhotoBtn.addEventListener("click", async () => {
      const res = await CyberAPI.deleteProfilePhoto();
      if (res.error) {
        setFeedback("profile-feedback", res.error, true);
      } else {
        setFeedback("profile-feedback", "Profile photograph removed. Displaying initials.");
        await window.loadProfile();
      }
    });
  }

  // Student Trial Step 1: Submit university email (pending, NOT auto-verified)
  const studentSubmitBtn = document.getElementById("btn-student-submit");
  if (studentSubmitBtn) {
    studentSubmitBtn.addEventListener("click", async () => {
      const uniEmail = document.getElementById("prof-uni-email").value.trim();
      if (!uniEmail || !uniEmail.includes("@")) {
        return setFeedback("profile-feedback", "Please enter a valid university email address.", true);
      }
      studentSubmitBtn.disabled = true;
      try {
        const res = await CyberAPI.studentTrial({
          action: "submit",
          university_name: document.getElementById("prof-university").value.trim(),
          course_degree: document.getElementById("prof-course").value.trim(),
          university_email: uniEmail,
          graduation_year: document.getElementById("prof-grad-year").value.trim(),
        });
        if (res.error) {
          setFeedback("profile-feedback", res.error, true);
        } else {
          setFeedback("profile-feedback", res.message || "University email submitted for review.");
          await window.loadProfile();
        }
      } finally {
        studentSubmitBtn.disabled = false;
      }
    });
  }

  // Student Trial Step 2: Explicit local demonstration verification
  const studentDemoBtn = document.getElementById("btn-student-confirm-demo");
  if (studentDemoBtn) {
    studentDemoBtn.addEventListener("click", async () => {
      studentDemoBtn.disabled = true;
      try {
        const res = await CyberAPI.studentTrial({
          action: "confirm_demo",
          university_name: document.getElementById("prof-university").value.trim(),
          course_degree: document.getElementById("prof-course").value.trim(),
          university_email: document.getElementById("prof-uni-email").value.trim(),
          graduation_year: document.getElementById("prof-grad-year").value.trim(),
        });
        if (res.error) {
          setFeedback("profile-feedback", res.error, true);
        } else {
          setFeedback("profile-feedback", res.message || "Demonstration Student Pro trial activated.");
          await window.loadProfile();
        }
      } finally {
        studentDemoBtn.disabled = false;
      }
    });
  }

  // Subscription Plans demo switches
  document.querySelectorAll(".plan-select-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const plan = btn.dataset.plan;
      btn.disabled = true;
      try {
        const res = await CyberAPI.switchPlan(plan);
        if (res.error) {
          setFeedback("plans-feedback", res.error, true);
        } else {
          setFeedback("plans-feedback", res.message || `Switched to ${plan} plan (demo).`);
          await window.loadPlans();
        }
      } finally {
        await window.loadPlans();
      }
    });
  });

  // Student Offer shortcut -> open Profile with Student selected
  const goStudentBtn = document.getElementById("btn-go-student-apply");
  if (goStudentBtn) {
    goStudentBtn.addEventListener("click", async () => {
      if (window.navigateToView) window.navigateToView("view-profile");
      const sel = document.getElementById("prof-account-type");
      if (sel) {
        sel.value = "Student";
        toggleStudentPanelVisibility();
      }
    });
  }

  // Settings: Secure Password Change
  const pwForm = document.getElementById("form-change-password");
  if (pwForm) {
    pwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const cur = document.getElementById("pw-current").value;
      const next = document.getElementById("pw-new").value;
      const conf = document.getElementById("pw-confirm").value;

      if (next !== conf) {
        return setFeedback("password-feedback", "New password and confirmation do not match.", true);
      }

      const btn = document.getElementById("btn-change-password");
      btn.disabled = true;
      btn.textContent = "Updating...";
      try {
        const res = await CyberAPI.changePassword(cur, next);
        if (res.error) {
          setFeedback("password-feedback", res.error, true);
        } else {
          pwForm.reset();
          setFeedback("password-feedback", "Password updated securely with Argon2 hashing.");
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Update Password";
      }
    });
  }

  // Settings: Reduced Motion Toggle
  const motionToggle = document.getElementById("toggle-reduced-motion");
  if (motionToggle) {
    motionToggle.addEventListener("change", () => {
      localStorage.setItem("cs_reduced_motion", motionToggle.checked ? "1" : "0");
      applySavedMotionPreference();
    });
  }

  // Settings: Clear All Scan History with Confirmation
  const clearHistBtn = document.getElementById("btn-clear-all-history");
  if (clearHistBtn) {
    clearHistBtn.addEventListener("click", async () => {
      if (!confirm("Permanently delete ALL of your saved scan history, reports, and uploaded files from SQLite?")) {
        return;
      }
      clearHistBtn.disabled = true;
      try {
        const res = await CyberAPI.clearAllHistory();
        if (res.error) {
          setFeedback("privacy-feedback", res.error, true);
        } else {
          setFeedback(
            "privacy-feedback",
            `Deleted ${res.deleted_count ?? 0} scan record(s) from your local SQLite history.`
          );
          if (window.loadRecentActivity) window.loadRecentActivity();
          if (window.loadDashboard) window.loadDashboard();
        }
      } finally {
        clearHistBtn.disabled = false;
      }
    });
  }
});
