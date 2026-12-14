// =========================================================================
// CyberSentinel AI — Application Router & Authenticated Session Guard
// =========================================================================

document.addEventListener("DOMContentLoaded", async () => {
  // Enforce authenticated session before displaying console
  if (!CyberAPI.getToken()) {
    window.location.href = "auth.html";
    return;
  }

  const me = await CyberAPI.getMe();
  if (!me || me.error || !me.user) {
    CyberAPI.clearSession();
    window.location.href = "auth.html";
    return;
  }

  document.getElementById("user-display").textContent = me.user.name || me.user.email;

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

  // Logout handlers (topbar & sidebar)
  function performLogout() {
    CyberAPI.clearSession();
    window.location.href = "auth.html";
  }
  const topLogout = document.getElementById("logout-btn");
  const sideLogout = document.getElementById("sidebar-logout-btn");
  if (topLogout) topLogout.addEventListener("click", performLogout);
  if (sideLogout) sideLogout.addEventListener("click", performLogout);

  // View navigation
  const navBtns = document.querySelectorAll(".nav-btn[data-view]");
  const views = document.querySelectorAll(".view");
  const topTitle = document.getElementById("topbar-title");

  window.navigateToView = function (targetViewId, options = {}) {
    navBtns.forEach(b => b.classList.toggle("active", b.dataset.view === targetViewId));
    views.forEach(v => v.classList.toggle("active", v.id === targetViewId));

    const activeBtn = document.querySelector(`.nav-btn[data-view="${targetViewId}"]`);
    if (activeBtn) topTitle.textContent = activeBtn.textContent.trim();

    if (options.skipAutoLoad) return;

    if (targetViewId === "view-dashboard" && window.loadDashboard) window.loadDashboard();
    if (targetViewId === "view-history" && window.loadHistory) window.loadHistory();
    if (targetViewId === "view-graph" && window.loadKnowledgeGraph) window.loadKnowledgeGraph();
    if (targetViewId === "view-profile" && window.loadProfile) window.loadProfile();
  };

  navBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      window.navigateToView(btn.dataset.view);
    });
  });

  // Dashboard shortcut buttons
  document.querySelectorAll("[data-jump]").forEach(btn => {
    btn.addEventListener("click", () => {
      window.navigateToView(btn.dataset.jump);
    });
  });

  // Load initial Dashboard view
  if (window.loadDashboard) window.loadDashboard();
});
