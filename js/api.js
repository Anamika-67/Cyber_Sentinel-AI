// =========================================================================
// CyberSentinel AI — REST API Client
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
      // Redirect only if we are inside app.html and not actively trying to log in
      if (!endpoint.startsWith("/auth/login") && !endpoint.startsWith("/auth/register")) {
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
  async getHistory({ module = "", risk_level = "", search = "" } = {}) {
    const params = new URLSearchParams();
    if (module) params.set("module", module);
    if (risk_level) params.set("risk_level", risk_level);
    if (search) params.set("search", search);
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
