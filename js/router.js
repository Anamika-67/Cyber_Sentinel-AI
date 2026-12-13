document.addEventListener("DOMContentLoaded", () => {
  const user = JSON.parse(localStorage.getItem("cs_user") || '{"name":"Security Analyst"}');
  document.getElementById("user-display").textContent = user.name;

  document.getElementById("logout-btn").addEventListener("click", () => {
    localStorage.removeItem("cs_token");
    window.location.href = "auth.html";
  });

  const navBtns = document.querySelectorAll(".nav-btn[data-view]");
  const views = document.querySelectorAll(".view");
  const topTitle = document.getElementById("topbar-title");

  navBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      navBtns.forEach(b => b.classList.remove("active"));
      views.forEach(v => v.classList.remove("active"));
      btn.classList.add("active");

      const target = btn.dataset.view;
      document.getElementById(target).classList.add("active");
      topTitle.textContent = btn.textContent.replace("Soon", "").trim();

      if (target === "view-dashboard" && window.loadDashboard) window.loadDashboard();
      if (target === "view-forensics" && window.loadForensics) window.loadForensics();
      if (target === "view-intel" && window.loadThreatIntel) window.loadThreatIntel();
      if (target === "view-graph" && window.loadKnowledgeGraph) window.loadKnowledgeGraph();
      if (target === "view-reports" && window.loadReports) window.loadReports();
      if (target === "view-notifications" && window.loadNotifications) window.loadNotifications();
      if ((target === "view-users" || target === "view-admin") && window.loadUsersAndAdmin) window.loadUsersAndAdmin();
    });
  });

  // Coming Soon Modal
  const soonModal = document.getElementById("soon-modal");
  document.querySelectorAll(".nav-btn.locked").forEach(btn => {
    btn.addEventListener("click", () => {
      document.getElementById("soon-title").textContent = `${btn.dataset.future} — Coming Soon`;
      soonModal.classList.remove("hidden");
    });
  });
  document.getElementById("close-soon-modal").addEventListener("click", () => soonModal.classList.add("hidden"));

  // Sub-tabs (Forensics & Threat Intel)
  document.querySelectorAll(".sub-tabs").forEach(group => {
    group.querySelectorAll(".sub-tab").forEach(tab => {
      tab.addEventListener("click", () => {
        const parent = group.parentElement;
        group.querySelectorAll(".sub-tab").forEach(t => t.classList.remove("active"));
        parent.querySelectorAll(".sub-panel").forEach(p => p.classList.remove("active"));
        tab.classList.add("active");
        document.getElementById(tab.dataset.sub).classList.add("active");
      });
    });
  });

  // Load default view on startup
  if (window.loadDashboard) window.loadDashboard();
});