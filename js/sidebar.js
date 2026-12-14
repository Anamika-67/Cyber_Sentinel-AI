// =========================================================================
// CyberSentinel AI — Shared ChatGPT-Inspired Sidebar, Recent Activity,
// Bottom-Left Account Menu, and Scroll-Triggered Editorial Reveal Helpers
// =========================================================================

let sidebarAvatarBlobUrl = null;

function getModuleMiniIconSvg(moduleType) {
  if (moduleType === "phishing") {
    return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>';
  }
  if (moduleType === "deepfake") {
    return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="M21 15l-5-5L5 21"/></svg>';
  }
  if (moduleType === "url") {
    return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>';
  }
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>';
}

window.renderSidebarAvatar = async function (profile) {
  const slot = document.getElementById("sidebar-avatar");
  if (!slot) return;
  if (sidebarAvatarBlobUrl) {
    URL.revokeObjectURL(sidebarAvatarBlobUrl);
    sidebarAvatarBlobUrl = null;
  }
  const initials = getUserInitials(profile?.name, profile?.email);
  slot.textContent = initials;

  if (profile && profile.has_profile_photo) {
    try {
      const blob = await CyberAPI.fetchProfilePhotoBlob();
      if (blob) {
        sidebarAvatarBlobUrl = URL.createObjectURL(blob);
        slot.textContent = "";
        const img = document.createElement("img");
        img.src = sidebarAvatarBlobUrl;
        img.alt = "User profile photograph";
        slot.appendChild(img);
      }
    } catch {
      slot.textContent = initials;
    }
  }
};

window.refreshSidebarUser = async function (profileObj) {
  const nameEl = document.getElementById("sidebar-user-name");
  const planEl = document.getElementById("sidebar-user-plan");
  if (!profileObj) return;
  if (nameEl) nameEl.textContent = profileObj.name || profileObj.email || "Account";
  if (planEl) {
    const plan = profileObj.subscription_plan || "Free";
    planEl.textContent = `${plan} Plan`;
  }
  await window.renderSidebarAvatar(profileObj);
};

window.loadRecentActivity = async function () {
  const listEl = document.getElementById("sidebar-activity-list");
  if (!listEl) return;

  if (!CyberAPI.getToken()) {
    listEl.innerHTML = `<div class="sidebar-activity-empty">Sign in to view your recent scan activity.</div>`;
    return;
  }

  const res = await CyberAPI.getRecentActivity(40);
  if (!res || res.error) {
    listEl.innerHTML = `<div class="sidebar-activity-empty">Unable to load recent activity.</div>`;
    return;
  }

  const groups = res.groups || [];
  if (!groups.length) {
    listEl.innerHTML = `<div class="sidebar-activity-empty">No scans yet. Your completed analyses will appear here.</div>`;
    return;
  }

  listEl.innerHTML = groups
    .map(
      (g) => `
      <div class="activity-group-label">${escapeHtml(g.label)}</div>
      ${g.items
        .map(
          (item) => `
        <div class="activity-item" data-scan-open="${Number(item.scan_id)}" title="${escapeHtml(item.title)} (${escapeHtml(item.risk_level)})">
          <div class="activity-item-main">
            ${getModuleMiniIconSvg(item.module_type)}
            <div class="activity-item-text">
              <span class="activity-item-title">${escapeHtml(item.title)}</span>
              <span class="activity-item-meta">${escapeHtml(formatShortDate(item.scan_date))} &bull; ${escapeHtml(item.risk_level)}</span>
            </div>
          </div>
          <button type="button" class="activity-del-btn" data-scan-delete="${Number(item.scan_id)}" aria-label="Delete scan ${Number(item.scan_id)}" title="Delete scan">&times;</button>
        </div>`
        )
        .join("")}
    `
    )
    .join("");

  // Bind click to open stored report (no model rerun)
  listEl.querySelectorAll("[data-scan-open]").forEach((row) => {
    row.addEventListener("click", (e) => {
      if (e.target.closest("[data-scan-delete]")) return;
      const scanId = Number(row.dataset.scanOpen);
      if (typeof window.openStoredReportModal === "function") {
        window.openStoredReportModal(scanId);
      } else {
        window.location.href = `app.html?scan=${scanId}`;
      }
    });
  });

  // Bind inline delete with confirmation
  listEl.querySelectorAll("[data-scan-delete]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const scanId = Number(btn.dataset.scanDelete);
      if (!confirm(`Delete scan #${scanId} permanently from SQLite?`)) return;
      const delRes = await CyberAPI.deleteScan(scanId);
      if (delRes && delRes.error) {
        alert(delRes.error);
        return;
      }
      window.loadRecentActivity();
      if (typeof window.loadHistory === "function") window.loadHistory();
      if (typeof window.loadDashboard === "function") window.loadDashboard();
      if (typeof window.loadHomeOverview === "function") window.loadHomeOverview();
    });
  });
};

window.initEditorialReveals = function () {
  const els = document.querySelectorAll(".reveal");
  if (!els.length) return;

  const prefersReduced =
    window.matchMedia("(prefers-reduced-motion: reduce)").matches ||
    document.body.classList.contains("reduced-motion");

  if (prefersReduced || typeof IntersectionObserver === "undefined") {
    els.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  const obs = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          obs.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: "0px 0px -30px 0px" }
  );

  els.forEach((el) => obs.observe(el));
};

window.initSidebarShell = function () {
  applySavedMotionPreference();

  const collapseBtn = document.getElementById("sidebar-collapse-btn");
  const openBtn = document.getElementById("sidebar-open-btn");
  const backdrop = document.getElementById("sidebar-backdrop");

  function toggleSidebar() {
    if (window.innerWidth <= 1024) {
      document.body.classList.toggle("sidebar-mobile-open");
    } else {
      document.body.classList.toggle("sidebar-collapsed");
    }
  }

  if (collapseBtn) collapseBtn.addEventListener("click", toggleSidebar);
  if (openBtn) openBtn.addEventListener("click", toggleSidebar);
  if (backdrop) {
    backdrop.addEventListener("click", () => {
      document.body.classList.remove("sidebar-mobile-open");
    });
  }

  // Collapsible Dashboard Submenu
  const dashToggle = document.getElementById("nav-dashboard-toggle");
  const dashSubmenu = document.getElementById("nav-dashboard-submenu");
  if (dashToggle && dashSubmenu) {
    dashToggle.addEventListener("click", () => {
      const willOpen = !dashSubmenu.classList.contains("open");
      dashSubmenu.classList.toggle("open", willOpen);
      dashToggle.classList.toggle("submenu-open", willOpen);
      dashToggle.setAttribute("aria-expanded", String(willOpen));
    });
  }

  // Bottom-Left Account Popover Menu
  const profileBtn = document.getElementById("profile-menu-trigger");
  const accountMenu = document.getElementById("account-menu");
  if (profileBtn && accountMenu) {
    profileBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = !accountMenu.classList.contains("open");
      accountMenu.classList.toggle("open", open);
      profileBtn.setAttribute("aria-expanded", String(open));
    });

    document.addEventListener("click", (e) => {
      if (!accountMenu.contains(e.target) && !profileBtn.contains(e.target)) {
        accountMenu.classList.remove("open");
        profileBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Sticky editorial topbar scroll border
  const edTopbar = document.getElementById("editorial-topbar");
  if (edTopbar) {
    const onScroll = () => {
      edTopbar.classList.toggle("scrolled", window.scrollY > 12);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }
};
