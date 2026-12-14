// =========================================================================
// CyberSentinel AI — Application Router, Deep-Linking & Auth Session Guard
// =========================================================================

const VIEW_MAP = {
  dashboard: "view-dashboard",
  phishing: "view-phishing",
  deepfake: "view-deepfake",
  url: "view-url",
  email: "view-email",
  graph: "view-graph",
  history: "view-history",
  profile: "view-profile",
  plans: "view-plans",
  settings: "view-settings",
};

const VIEW_TITLES = {
  "view-dashboard": "Security Dashboard",
  "view-phishing": "Phishing Detection",
  "view-deepfake": "Deepfake Detection",
  "view-url": "URL Scanner",
  "view-email": "Email Analyzer",
  "view-graph": "Knowledge Graph",
  "view-history": "Scan History",
  "view-profile": "My Profile",
  "view-plans": "Subscription Plans",
  "view-settings": "Settings",
};

const DASHBOARD_SUB_VIEWS = new Set([
  "view-dashboard",
  "view-phishing",
  "view-deepfake",
  "view-url",
  "view-email",
  "view-graph",
]);

document.addEventListener("DOMContentLoaded", async () => {
  window.initSidebarShell();

  const params = new URLSearchParams(window.location.search);
  const requestedKey = (params.get("view") || "").toLowerCase();
  const requestedScan = params.get("scan");

  if (!CyberAPI.getToken()) {
    const nextQ = requestedKey ? `?next=${encodeURIComponent(requestedKey)}` : "";
    window.location.href = `auth.html${nextQ}`;
    return;
  }

  const me = await CyberAPI.getMe();
  if (!me || me.error || !me.user) {
    CyberAPI.clearSession();
    window.location.href = "auth.html";
    return;
  }

  await window.refreshSidebarUser(me.user);
  window.loadRecentActivity();

  // Check backend health pill
  const statusPill = document.getElementById("api-status-pill");
  const health = await CyberAPI.health();
  if (health && health.status === "ok") {
    statusPill.textContent = "Local Server Online";
    statusPill.classList.remove("offline");
  } else {
    statusPill.textContent = "Server Issue";
    statusPill.classList.add("offline");
  }

  // Sign out
  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", () => {
      CyberAPI.clearSession();
      window.location.href = "auth.html";
    });
  }

  const views = document.querySelectorAll(".view");
  const topTitle = document.getElementById("topbar-title");
  const dashToggle = document.getElementById("nav-dashboard-toggle");
  const dashSubmenu = document.getElementById("nav-dashboard-submenu");
  const accountMenu = document.getElementById("account-menu");

  window.navigateToView = function (targetViewId, options = {}) {
    if (!document.getElementById(targetViewId)) {
      targetViewId = "view-dashboard";
    }

    views.forEach((v) => v.classList.toggle("active", v.id === targetViewId));

    const isDetectorView =
      targetViewId === "view-phishing" ||
      targetViewId === "view-deepfake" ||
      targetViewId === "view-url" ||
      targetViewId === "view-email" ||
      targetViewId === "view-history";
    document.body.classList.toggle("detector-active", isDetectorView);

    // Highlight active sidebar main & sub buttons
    document.querySelectorAll(".nav-btn[data-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === targetViewId);
    });
    document.querySelectorAll(".nav-sub-btn[data-view]").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === targetViewId);
    });

    const inDashGroup = DASHBOARD_SUB_VIEWS.has(targetViewId);
    if (dashToggle) dashToggle.classList.toggle("active", inDashGroup);
    if (inDashGroup && dashSubmenu && !dashSubmenu.classList.contains("open")) {
      dashSubmenu.classList.add("open");
      dashToggle?.classList.add("submenu-open");
      dashToggle?.setAttribute("aria-expanded", "true");
    }

    if (topTitle) topTitle.textContent = VIEW_TITLES[targetViewId] || "CyberSentinel AI";

    // Close mobile sidebar drawer & account popover after navigation
    document.body.classList.remove("sidebar-mobile-open");
    if (accountMenu) accountMenu.classList.remove("open");

    if (options.skipAutoLoad) return;

    if (targetViewId === "view-dashboard" && window.loadDashboard) window.loadDashboard();
    if (targetViewId === "view-history" && window.loadHistory) window.loadHistory();
    if (targetViewId === "view-graph" && window.loadKnowledgeGraph) window.loadKnowledgeGraph();
    if (targetViewId === "view-profile" && window.loadProfile) window.loadProfile();
    if (targetViewId === "view-plans" && window.loadPlans) window.loadPlans();
    if (targetViewId === "view-settings" && window.loadSettings) window.loadSettings();
  };

  document.querySelectorAll("[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      window.navigateToView(btn.dataset.view);
    });
  });

  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => {
      window.navigateToView(btn.dataset.jump);
    });
  });

  // Resolve initial view from URL query string
  const initialView = VIEW_MAP[requestedKey] || "view-dashboard";
  window.navigateToView(initialView);

  if (requestedScan && !Number.isNaN(Number(requestedScan)) && window.openStoredReportModal) {
    window.openStoredReportModal(Number(requestedScan));
  }
});
