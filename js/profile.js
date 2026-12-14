// =========================================================================
// CyberSentinel AI — Profile, Student Trial, Plans (Demo) & Settings Logic
// All changes persist to SQLite via authenticated FastAPI endpoints.
// =========================================================================

let profileAvatarBlobUrl = null;
let profileBannerBlobUrl = null;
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

function setProfileEditMode(isEditing) {
  const viewMode = document.getElementById("profile-view-mode");
  const editMode = document.getElementById("profile-edit-mode");
  if (viewMode) viewMode.style.display = isEditing ? "none" : "block";
  if (editMode) editMode.style.display = isEditing ? "block" : "none";
}

async function renderProfileAvatar(profile) {
  const slots = [
    document.getElementById("profile-view-avatar"),
    document.getElementById("profile-avatar-preview"),
  ].filter(Boolean);
  if (!slots.length) return;

  if (profileAvatarBlobUrl) {
    URL.revokeObjectURL(profileAvatarBlobUrl);
    profileAvatarBlobUrl = null;
  }
  const initials = getUserInitials(profile?.name, profile?.email);
  slots.forEach((s) => { s.textContent = initials; });

  if (profile && profile.has_profile_photo) {
    try {
      const blob = await CyberAPI.fetchProfilePhotoBlob();
      if (blob) {
        profileAvatarBlobUrl = URL.createObjectURL(blob);
        slots.forEach((s) => {
          s.textContent = "";
          const img = document.createElement("img");
          img.src = profileAvatarBlobUrl;
          img.alt = "User profile photograph";
          s.appendChild(img);
        });
      }
    } catch {
      slots.forEach((s) => { s.textContent = initials; });
    }
  }
}

window.loadProfile = async function (keepEditMode = false) {
  const res = await CyberAPI.getProfile();
  if (!res || res.error || !res.profile) return;

  const p = res.profile;
  cachedProfile = p;
  window.refreshSidebarUser(p);

  if (!keepEditMode) setProfileEditMode(false);

  // LinkedIn / Discord-style Profile View fields
  document.getElementById("profile-heading-name").textContent = p.name || "-";
  document.getElementById("profile-plan-badge").textContent = `${p.subscription_plan || "Free"} Plan`;
  document.getElementById("profile-type-badge").textContent = p.account_type || "Individual";

  // Build crisp LinkedIn-style headline
  const headlineParts = [];
  if (p.account_type === "Student") {
    if (p.course_degree) headlineParts.push(p.course_degree);
    if (p.university_name) headlineParts.push(p.university_name);
    if (p.graduation_year) headlineParts.push(`Class of ${p.graduation_year}`);
  }
  const headlineEl = document.getElementById("profile-headline-text");
  if (headlineEl) {
    headlineEl.textContent = headlineParts.length
      ? headlineParts.join(" • ")
      : `${p.account_type || "Individual"} Account • CyberSentinel AI`;
  }

  const metaEmail = document.getElementById("profile-meta-email");
  if (metaEmail) metaEmail.textContent = p.email || "-";

  const metaPhone = document.getElementById("profile-meta-phone");
  if (metaPhone) {
    if (p.phone) {
      metaPhone.textContent = `• ${p.phone}`;
      metaPhone.style.display = "inline";
    } else {
      metaPhone.style.display = "none";
    }
  }

  const metaJoined = document.getElementById("profile-meta-joined");
  if (metaJoined) metaJoined.textContent = `• Joined ${formatShortDate(p.created_at)}`;

  const viewBio = document.getElementById("profile-view-bio");
  if (viewBio) {
    viewBio.textContent = p.bio
      ? p.bio
      : "No biography added yet. Click Edit Profile to introduce yourself.";
  }

  // Details table
  document.getElementById("profile-email").textContent = p.email || "-";
  const phoneDisp = document.getElementById("profile-phone-display");
  if (phoneDisp) phoneDisp.textContent = p.phone || "Not provided";
  const typeDisp = document.getElementById("profile-account-type-display");
  if (typeDisp) typeDisp.textContent = p.account_type || "Individual";
  document.getElementById("profile-created").textContent = formatDateTime(p.created_at);
  document.getElementById("profile-plan-text").textContent = `${p.subscription_plan || "Free"} Plan`;
  document.getElementById("profile-total-scans").textContent = res.summary?.total_completed_scans ?? 0;
  document.getElementById("profile-high-scans").textContent = res.summary?.high_risk_scans ?? 0;

  // Education card (visible in View Mode when Student)
  const eduCard = document.getElementById("profile-education-card");
  if (eduCard) {
    const showEdu = p.account_type === "Student" && (p.university_name || p.course_degree || p.university_email || p.graduation_year);
    eduCard.style.display = showEdu ? "block" : "none";
    if (showEdu) {
      document.getElementById("profile-edu-uni").textContent = p.university_name || "Not provided";
      document.getElementById("profile-edu-course").textContent = p.course_degree || "Not provided";
      document.getElementById("profile-edu-email").textContent = p.university_email || "Not provided";
      document.getElementById("profile-edu-year").textContent = p.graduation_year || "Not provided";
    }
  }

  // Edit mode form bindings
  const editNamePrev = document.getElementById("profile-edit-name-preview");
  const editEmailPrev = document.getElementById("profile-edit-email-preview");
  if (editNamePrev) editNamePrev.textContent = p.name || "-";
  if (editEmailPrev) editEmailPrev.textContent = p.email || "-";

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
  await renderProfileBanner(p);
};

async function renderProfileBanner(profile) {
  const bannerImg = document.getElementById("profile-banner-img");
  const previewImg = document.getElementById("profile-banner-preview-img");
  const previewLbl = document.getElementById("profile-banner-preview-label");
  const quickRemoveBtn = document.getElementById("btn-remove-banner-quick");

  if (profileBannerBlobUrl) {
    URL.revokeObjectURL(profileBannerBlobUrl);
    profileBannerBlobUrl = null;
  }

  const resetBanner = () => {
    if (bannerImg) {
      bannerImg.removeAttribute("src");
      bannerImg.classList.remove("visible");
    }
    if (previewImg) {
      previewImg.removeAttribute("src");
      previewImg.classList.remove("visible");
    }
    if (previewLbl) previewLbl.style.display = "inline-block";
    if (quickRemoveBtn) quickRemoveBtn.style.display = "none";
  };

  resetBanner();

  if (profile && profile.has_profile_banner) {
    try {
      const blob = await CyberAPI.fetchProfileBannerBlob();
      if (blob) {
        profileBannerBlobUrl = URL.createObjectURL(blob);
        if (bannerImg) {
          bannerImg.src = profileBannerBlobUrl;
          bannerImg.classList.add("visible");
        }
        if (previewImg) {
          previewImg.src = profileBannerBlobUrl;
          previewImg.classList.add("visible");
        }
        if (previewLbl) previewLbl.style.display = "none";
        if (quickRemoveBtn) quickRemoveBtn.style.display = "inline-flex";
      }
    } catch {
      resetBanner();
    }
  }
}

let selectedBillingCycle = "monthly";
let pendingPlanToActivate = null;

const PLAN_DETAILS = {
  Free: {
    monthly: "$0 / month",
    annual: "$0 / year",
    features: [
      "Access to all four core detection modules",
      "Limited monthly scans",
      "Basic detection reports & Scan History",
      "Basic Knowledge Graph access",
    ],
  },
  Pro: {
    monthly: "$20 / month",
    annual: "$16 / month ($192 billed annually — demo)",
    features: [
      "Higher monthly scan allowance",
      "Complete detection reports",
      "Full image forensic information",
      "Detailed Knowledge Graph & full Scan History",
    ],
  },
  Business: {
    monthly: "$50 / month",
    annual: "$40 / month ($480 billed annually — demo)",
    features: [
      "Higher usage allowance",
      "All Pro detection capabilities",
      "Extended analysis history & Business account profile",
      "Full stored report and original file retrieval",
    ],
  },
};

function updateDisplayedPlanPrices() {
  const map = {
    Free: selectedBillingCycle === "annual" ? "$0 <span>/ year</span>" : "$0 <span>/ month</span>",
    Pro: selectedBillingCycle === "annual" ? "$16 <span>/ mo (annual demo)</span>" : "$20 <span>/ month</span>",
    Business: selectedBillingCycle === "annual" ? "$40 <span>/ mo (annual demo)</span>" : "$50 <span>/ month</span>",
  };
  Object.entries(map).forEach(([tier, html]) => {
    const el = document.querySelector(`[data-plan-price="${tier}"]`);
    if (el) el.innerHTML = html;
  });
}

function openPlanCheckoutModal(plan) {
  const modal = document.getElementById("plan-checkout-modal");
  const titleEl = document.getElementById("plan-checkout-title");
  const summaryEl = document.getElementById("plan-checkout-summary");
  const info = PLAN_DETAILS[plan];
  if (!modal || !info) return;

  pendingPlanToActivate = plan;
  const priceText = selectedBillingCycle === "annual" ? info.annual : info.monthly;
  titleEl.textContent = `Activate ${plan} Plan`;
  summaryEl.innerHTML = `
    <table class="kv-table" style="margin-bottom:0.9rem;">
      <tbody>
        <tr><td>Selected Plan</td><td><strong>${escapeHtml(plan)} Plan</strong></td></tr>
        <tr><td>Billing Preview</td><td>${escapeHtml(priceText)}</td></tr>
        <tr><td>Account</td><td>${escapeHtml(cachedProfile?.email || "Current Account")}</td></tr>
        <tr><td>Activation</td><td>Immediate (persisted in SQLite)</td></tr>
      </tbody>
    </table>
    <h4 style="margin-top:0.5rem;">Included in ${escapeHtml(plan)} Plan</h4>
    <ul style="margin:0.4rem 0 0 1.2rem; font-size:0.86rem; color:var(--text-secondary);">
      ${info.features.map((f) => `<li style="margin-bottom:0.25rem;">${escapeHtml(f)}</li>`).join("")}
    </ul>
  `;
  modal.classList.remove("hidden");
}

window.loadPlans = async function () {
  const res = await CyberAPI.getProfile();
  if (!res || res.error || !res.profile) return;
  const p = res.profile;
  cachedProfile = p;
  window.refreshSidebarUser(p);

  const currentPlan = p.subscription_plan || "Free";
  const bannerTag = document.getElementById("plans-active-banner-name");
  if (bannerTag) bannerTag.textContent = `${currentPlan} Plan`;

  updateDisplayedPlanPrices();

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
      btn.textContent = "Switch to Free";
    } else if (tier === "Pro") {
      btn.textContent = "Upgrade to Pro";
    } else {
      btn.textContent = "Choose Business";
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

  // Switch between LinkedIn/Discord Profile Card and Edit Mode
  document.getElementById("btn-enter-edit-profile")?.addEventListener("click", () => {
    setFeedback("profile-feedback", "");
    setProfileEditMode(true);
  });
  document.getElementById("btn-cancel-edit-profile")?.addEventListener("click", () => {
    setFeedback("profile-feedback", "");
    setProfileEditMode(false);
  });
  document.getElementById("btn-cancel-edit-profile-2")?.addEventListener("click", () => {
    setFeedback("profile-feedback", "");
    setProfileEditMode(false);
  });

  // Save profile fields -> returns cleanly to LinkedIn/Discord Profile View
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
          setFeedback("profile-feedback", "Profile updated!");
          await window.loadProfile(false);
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
          await window.loadProfile(true);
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
        await window.loadProfile(true);
      }
    });
  }

  // Helper to validate & upload profile cover/background image
  async function handleBannerUpload(file, keepEditMode) {
    const showBannerStatus = (msg, isErr = false) => {
      setFeedback("profile-feedback", msg, isErr);
      setFeedback("banner-feedback", msg, isErr);
    };

    if (!file) {
      showBannerStatus("Please choose a JPG, PNG, or WEBP background image first.", true);
      return;
    }
    if (!/\.(jpg|jpeg|png|webp)$/i.test(file.name)) {
      showBannerStatus("Background image must be JPG, JPEG, PNG, or WEBP.", true);
      return;
    }
    if (file.size > 8 * 1024 * 1024) {
      showBannerStatus("Background image exceeds the 8 MB limit.", true);
      return;
    }
    try {
      const res = await CyberAPI.uploadProfileBanner(file);
      if (res.error) {
        showBannerStatus(res.error, true);
      } else {
        showBannerStatus("Profile background image updated!", false);
        await window.loadProfile(keepEditMode);
      }
    } catch (err) {
      showBannerStatus("Upload failed: " + (err?.message || "Unexpected error"), true);
    }
  }

  // Live preview when choosing a file in Edit Profile
  const editBannerInput = document.getElementById("profile-banner-input");
  if (editBannerInput) {
    editBannerInput.addEventListener("change", () => {
      const file = editBannerInput.files?.[0];
      const previewImg = document.getElementById("profile-banner-preview-img");
      const previewLbl = document.getElementById("profile-banner-preview-label");
      if (file && previewImg) {
        previewImg.src = URL.createObjectURL(file);
        previewImg.classList.add("visible");
        if (previewLbl) previewLbl.style.display = "none";
      }
    });
  }

  // LinkedIn-style quick "Edit Background" button directly on the cover banner
  const quickBannerBtn = document.getElementById("btn-change-banner-quick");
  const quickBannerInput = document.getElementById("profile-banner-quick-input");
  if (quickBannerBtn && quickBannerInput) {
    quickBannerBtn.addEventListener("click", () => quickBannerInput.click());
    quickBannerInput.addEventListener("change", async () => {
      const file = quickBannerInput.files?.[0];
      if (!file) return;
      quickBannerBtn.disabled = true;
      try {
        await handleBannerUpload(file, false);
      } finally {
        quickBannerInput.value = "";
        quickBannerBtn.disabled = false;
      }
    });
  }

  // LinkedIn-style quick "Remove" cover button
  const quickRemoveBannerBtn = document.getElementById("btn-remove-banner-quick");
  if (quickRemoveBannerBtn) {
    quickRemoveBannerBtn.addEventListener("click", async () => {
      quickRemoveBannerBtn.disabled = true;
      try {
        const res = await CyberAPI.deleteProfileBanner();
        if (res.error) {
          setFeedback("profile-feedback", res.error, true);
        } else {
          setFeedback("profile-feedback", "Background image removed.");
          setFeedback("banner-feedback", "");
          await window.loadProfile(false);
        }
      } finally {
        quickRemoveBannerBtn.disabled = false;
      }
    });
  }

  // Edit Profile form: Upload background image
  const bannerForm = document.getElementById("form-profile-banner");
  if (bannerForm) {
    bannerForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("profile-banner-input");
      const file = input?.files?.[0];
      const btn = document.getElementById("btn-upload-banner");
      btn.disabled = true;
      btn.textContent = "Uploading...";
      try {
        await handleBannerUpload(file, true);
        if (input) input.value = "";
      } finally {
        btn.disabled = false;
        btn.textContent = "Upload Background";
      }
    });
  }

  // Edit Profile form: Reset background image to default
  const removeBannerBtn = document.getElementById("btn-remove-banner");
  if (removeBannerBtn) {
    removeBannerBtn.addEventListener("click", async () => {
      const res = await CyberAPI.deleteProfileBanner();
      if (res.error) {
        setFeedback("profile-feedback", res.error, true);
        setFeedback("banner-feedback", res.error, true);
      } else {
        setFeedback("profile-feedback", "Background image reset to default.");
        setFeedback("banner-feedback", "Background image reset to default.");
        await window.loadProfile(true);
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

  // Billing cycle toggle (Monthly vs Annual Demo Preview)
  const monthlyBtn = document.getElementById("billing-monthly-btn");
  const annualBtn = document.getElementById("billing-annual-btn");
  if (monthlyBtn && annualBtn) {
    monthlyBtn.addEventListener("click", () => {
      selectedBillingCycle = "monthly";
      monthlyBtn.classList.add("active");
      annualBtn.classList.remove("active");
      updateDisplayedPlanPrices();
    });
    annualBtn.addEventListener("click", () => {
      selectedBillingCycle = "annual";
      annualBtn.classList.add("active");
      monthlyBtn.classList.remove("active");
      updateDisplayedPlanPrices();
    });
  }

  // Subscription Plans -> open confirmation checkout modal
  document.querySelectorAll(".plan-select-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      openPlanCheckoutModal(btn.dataset.plan);
    });
  });

  const planModal = document.getElementById("plan-checkout-modal");
  const closePlanModal = () => {
    if (planModal) planModal.classList.add("hidden");
    pendingPlanToActivate = null;
  };
  document.getElementById("close-plan-modal")?.addEventListener("click", closePlanModal);
  document.getElementById("cancel-plan-modal-btn")?.addEventListener("click", closePlanModal);
  if (planModal) {
    planModal.addEventListener("click", (e) => {
      if (e.target === planModal) closePlanModal();
    });
  }

  const confirmPlanBtn = document.getElementById("confirm-plan-activate-btn");
  if (confirmPlanBtn) {
    confirmPlanBtn.addEventListener("click", async () => {
      if (!pendingPlanToActivate) return;
      const targetPlan = pendingPlanToActivate;
      confirmPlanBtn.disabled = true;
      confirmPlanBtn.textContent = "Activating...";
      try {
        const res = await CyberAPI.switchPlan(targetPlan);
        closePlanModal();
        if (res.error) {
          setFeedback("plans-feedback", res.error, true);
        } else {
          setFeedback(
            "plans-feedback",
            `${targetPlan} Plan activated (${selectedBillingCycle} preview) and saved to SQLite at ${formatDateTime(new Date().toISOString())}.`
          );
          await window.loadPlans();
          await window.loadProfile();
        }
      } finally {
        confirmPlanBtn.disabled = false;
        confirmPlanBtn.textContent = "Confirm & Activate Plan";
      }
    });
  }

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
