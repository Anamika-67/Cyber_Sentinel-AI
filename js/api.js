// =========================================================================
// CyberSentinel AI — REST API Client & Safe Formatting Helpers
// Strictly communicates with the local FastAPI backend. No mock fallbacks.
// =========================================================================
const API_BASE = "/api";

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDateTime(isoStr) {
  if (!isoStr) return "Unavailable";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString();
}

function formatShortDate(isoStr) {
  if (!isoStr) return "";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr).slice(0, 10);
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function formatModuleName(moduleKey) {
  const map = {
    phishing: "Phishing Detection",
    deepfake: "Deepfake Detection",
    url: "URL Scanner",
    email: "Email Analyzer",
  };
  return map[moduleKey] || moduleKey || "Unknown";
}

function riskBadgeClass(riskLevel) {
  const low = (riskLevel || "").toLowerCase();
  if (low === "high risk") return "tag-high";
  if (low === "suspicious") return "tag-med";
  if (low === "low detected risk") return "tag-low";
  return "tag-neutral";
}

function getUserInitials(name, email) {
  const src = (name || email || "CS").trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

function applySavedMotionPreference() {
  const reduced = localStorage.getItem("cs_reduced_motion") === "1";
  document.body.classList.toggle("reduced-motion", reduced);
}

async function apiRequest(endpoint, options = {}) {
  const token = localStorage.getItem("cs_token");
  const headers = { ...(options.headers || {}) };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  try {
    const res = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
    });

    if (res.status === 401) {
      const errData = await res.json().catch(() => ({}));
      const msg = errData.detail || "Session expired. Please sign in again.";
      if (!endpoint.startsWith("/auth/login") && !endpoint.startsWith("/auth/register") && !endpoint.startsWith("/profile/password")) {
        localStorage.removeItem("cs_token");
        localStorage.removeItem("cs_user");
        if (window.location.pathname.endsWith("app.html")) {
          window.location.href = "auth.html";
        }
      }
      return { error: msg, status: 401 };
    }

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      let detail = errData.detail || `Request failed (HTTP ${res.status})`;
      if (Array.isArray(detail)) {
        detail = detail.map(d => d.msg || JSON.stringify(d)).join("; ");
      }
      return { error: detail, status: res.status };
    }

    return await res.json();
  } catch (err) {
    return {
      error: "Unable to connect to the local CyberSentinel AI server. Please ensure the server is running.",
      status: 0,
    };
  }
}

const CyberAPI = {
  getToken() {
    return localStorage.getItem("cs_token");
  },

  clearSession() {
    localStorage.removeItem("cs_token");
    localStorage.removeItem("cs_user");
  },

  async health() {
    return apiRequest("/health");
  },

  async getModelStatus() {
    return apiRequest("/models/status");
  },

  async getModelMetrics() {
    return apiRequest("/models/metrics");
  },

  // Authentication
  async register(name, email, password) {
    const res = await apiRequest("/auth/register", {
      method: "POST",
      body: JSON.stringify({ name, email, password }),
    });
    if (res && res.token) {
      localStorage.setItem("cs_token", res.token);
      localStorage.setItem("cs_user", JSON.stringify(res.user));
    }
    return res;
  },

  async login(email, password) {
    const res = await apiRequest("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    if (res && res.token) {
      localStorage.setItem("cs_token", res.token);
      localStorage.setItem("cs_user", JSON.stringify(res.user));
    }
    return res;
  },

  async getMe() {
    return apiRequest("/auth/me");
  },

  // Profile, Student Trial & Subscription Demo
  async getProfile() {
    return apiRequest("/profile");
  },

  async updateProfile(data) {
    const res = await apiRequest("/profile", {
      method: "PUT",
      body: JSON.stringify(data),
    });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async uploadProfilePhoto(file) {
    const fd = new FormData();
    fd.append("file", file);
    const res = await apiRequest("/profile/photo", {
      method: "POST",
      body: fd,
    });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async fetchProfilePhotoBlob() {
    const token = localStorage.getItem("cs_token");
    if (!token) return null;
    const res = await fetch(`${API_BASE}/profile/photo`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return null;
    return await res.blob();
  },

  async deleteProfilePhoto() {
    const res = await apiRequest("/profile/photo", { method: "DELETE" });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async uploadProfileBanner(file) {
    const fd = new FormData();
    fd.append("file", file);
    const res = await apiRequest("/profile/banner", {
      method: "POST",
      body: fd,
    });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async fetchProfileBannerBlob() {
    const token = localStorage.getItem("cs_token");
    if (!token) return null;
    const res = await fetch(`${API_BASE}/profile/banner`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) return null;
    return await res.blob();
  },

  async deleteProfileBanner() {
    const res = await apiRequest("/profile/banner", { method: "DELETE" });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async changePassword(current_password, new_password) {
    return apiRequest("/profile/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    });
  },

  async studentTrial(payload) {
    const res = await apiRequest("/profile/student-trial", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  async switchPlan(plan) {
    const res = await apiRequest("/subscription/plan", {
      method: "POST",
      body: JSON.stringify({ plan }),
    });
    if (res && res.profile) {
      localStorage.setItem("cs_user", JSON.stringify(res.profile));
    }
    return res;
  },

  // Recent Activity for Sidebar
  async getRecentActivity(limit = 40) {
    return apiRequest(`/activity/recent?limit=${encodeURIComponent(limit)}`);
  },

  // Four Detection Modules
  async scanPhishing(text, sender = "") {
    return apiRequest("/scan/phishing", {
      method: "POST",
      body: JSON.stringify({ text, sender }),
    });
  },

  async scanDeepfake(file) {
    const fd = new FormData();
    fd.append("file", file);
    return apiRequest("/scan/deepfake", {
      method: "POST",
      body: fd,
    });
  },

  async scanUrl(url) {
    return apiRequest("/scan/url", {
      method: "POST",
      body: JSON.stringify({ url }),
    });
  },

  async scanEmail({ raw_email = "", headers = "", body = "", file = null }) {
    if (file) {
      const fd = new FormData();
      fd.append("file", file);
      return apiRequest("/scan/email", {
        method: "POST",
        body: fd,
      });
    }
    return apiRequest("/scan/email", {
      method: "POST",
      body: JSON.stringify({ raw_email, headers, body }),
    });
  },

  // Scan History & File Retrieval
  async getHistory({ module = "", risk_level = "", search = "", date_from = "", date_to = "" } = {}) {
    const params = new URLSearchParams();
    if (module) params.set("module", module);
    if (risk_level) params.set("risk_level", risk_level);
    if (search) params.set("search", search);
    if (date_from) params.set("date_from", date_from);
    if (date_to) params.set("date_to", date_to);
    const qs = params.toString();
    return apiRequest(`/history${qs ? "?" + qs : ""}`);
  },

  async getScanDetail(scanId) {
    return apiRequest(`/history/${encodeURIComponent(scanId)}`);
  },

  async deleteScan(scanId) {
    return apiRequest(`/history/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    });
  },

  async clearAllHistory() {
    return apiRequest("/history", { method: "DELETE" });
  },

  async fetchScanFileBlob(scanId, download = false) {
    const token = localStorage.getItem("cs_token");
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const url = `${API_BASE}/history/${encodeURIComponent(scanId)}/file${download ? "?download=1" : ""}`;
    const res = await fetch(url, { headers });
    if (!res.ok) {
      throw new Error(`Could not retrieve stored file (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    return { blob, contentType: res.headers.get("content-type") || "application/octet-stream" };
  },

  // Dashboard & Knowledge Graph
  async getDashboard() {
    return apiRequest("/dashboard");
  },

  async getGraph({ module = "", risk_level = "", scan_id = "" } = {}) {
    const params = new URLSearchParams();
    if (module) params.set("module", module);
    if (risk_level) params.set("risk_level", risk_level);
    if (scan_id) params.set("scan_id", scan_id);
    const qs = params.toString();
    return apiRequest(`/graph${qs ? "?" + qs : ""}`);
  },
};
