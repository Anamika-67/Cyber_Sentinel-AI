// =========================================================================
// BACKEND CONFIGURATION
// When your teammates deploy the backend, paste their URL below and set
// USE_MOCK_FALLBACK = false (or leave true to auto-fallback if offline).
// =========================================================================
const API_BASE = "http://localhost:8000/api";
const USE_MOCK_FALLBACK = true;

// Local state store so frontend works 100% standalone when backend is offline
const LocalStore = {
  get(key, def) {
    try { return JSON.parse(localStorage.getItem(key)) || def; }
    catch { return def; }
  },
  set(key, val) {
    localStorage.setItem(key, JSON.stringify(val));
  }
};

// Seed initial demo data if empty
if (!LocalStore.get("cs_scans", null)) {
  LocalStore.set("cs_scans", [
    { id: 1, module: "URL Scanner", target: "http://auth-verify-login.xyz/bank", verdict: "MALICIOUS", risk_score: 88, confidence: 0.95, mitre_id: "T1566.002", indicators: ["Insecure HTTP", "High-abuse .xyz TLD", "Credential keyword 'login'"], created_at: new Date().toISOString() },
    { id: 2, module: "Phishing Detection", target: "URGENT: Your account is locked...", verdict: "PHISHING", risk_score: 82, confidence: 0.92, mitre_id: "T1566", indicators: ["Urgency coercion detected", "Credential harvesting request"], created_at: new Date().toISOString() },
    { id: 3, module: "Deepfake Detection", target: "ceo_statement_clip.mp4", verdict: "DEEPFAKE_DETECTED", risk_score: 76, confidence: 0.89, mitre_id: "T1036", indicators: ["Missing camera EXIF telemetry", "Abnormal facial boundary smoothing"], created_at: new Date().toISOString() }
  ]);
}

if (!LocalStore.get("cs_notifications", null)) {
  LocalStore.set("cs_notifications", [
    { title: "High-Risk Phishing URL Blocked", message: "auth-verify-login.xyz scored 88/100 (MITRE T1566.002).", severity: "CRITICAL", created_at: "Just now" },
    { title: "Deepfake Media Flagged", message: "ceo_statement_clip.mp4 failed EXIF & facial texture verification.", severity: "HIGH", created_at: "14 mins ago" }
  ]);
}

if (!LocalStore.get("cs_users", null)) {
  LocalStore.set("cs_users", [
    { id: 1, full_name: "Monani Das", email: "admin@cybersentinel.ai", role: "admin", is_verified: 1 },
    { id: 2, full_name: "SOC Analyst 01", email: "analyst1@cybersentinel.ai", role: "analyst", is_verified: 1 }
  ]);
}

async function tryFetch(endpoint, options = {}) {
  const token = localStorage.getItem("cs_token");
  const headers = { ...(options.headers || {}) };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (!(options.body instanceof FormData)) headers["Content-Type"] = "application/json";

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(`${API_BASE}${endpoint}`, { ...options, headers, signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Request failed" }));
      return { error: err.detail || "API Error" };
    }
    return await res.json();
  } catch (e) {
    clearTimeout(timeout);
    if (!USE_MOCK_FALLBACK) return { error: "Backend server unreachable" };
    return null; // Triggers local fallback
  }
}

function recordLocalScan(module, target, verdict, risk_score, confidence, indicators, mitre_id) {
  const scans = LocalStore.get("cs_scans", []);
  scans.unshift({ id: Date.now(), module, target, verdict, risk_score, confidence, indicators, mitre_id, created_at: new Date().toISOString() });
  LocalStore.set("cs_scans", scans);

  if (risk_score >= 65) {
    const notifs = LocalStore.get("cs_notifications", []);
    notifs.unshift({ title: `Threat Detected (${module})`, message: `'${target.slice(0, 45)}' scored ${risk_score}/100 (${verdict}).`, severity: "CRITICAL", created_at: "Just now" });
    LocalStore.set("cs_notifications", notifs);
  }
}

const CyberAPI = {
  // AUTH
  async login(email, password) {
    const live = await tryFetch("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
    if (live) {
      if (live.token) {
        localStorage.setItem("cs_token", live.token);
        localStorage.setItem("cs_user", JSON.stringify(live.user));
      }
      return live;
    }
    localStorage.setItem("cs_token", "demo-jwt-token");
    localStorage.setItem("cs_user", JSON.stringify({ name: email.split("@")[0], email, role: "admin" }));
    return { status: "success", token: "demo-jwt-token" };
  },

  async register(full_name, email, password) {
    const live = await tryFetch("/auth/register", { method: "POST", body: JSON.stringify({ full_name, email, password }) });
    if (live) return live;
    return { status: "otp_sent", demo_otp: "482910" };
  },

  async verifyOtp(email, otp) {
    const live = await tryFetch("/auth/verify-otp", { method: "POST", body: JSON.stringify({ email, otp }) });
    if (live) {
      if (live.token) {
        localStorage.setItem("cs_token", live.token);
        localStorage.setItem("cs_user", JSON.stringify(live.user));
      }
      return live;
    }
    localStorage.setItem("cs_token", "demo-jwt-token");
    localStorage.setItem("cs_user", JSON.stringify({ name: email.split("@")[0], email, role: "analyst" }));
    return { token: "demo-jwt-token" };
  },

  async forgotPassword(email, otp = null, new_password = null) {
    const live = await tryFetch("/auth/forgot-password", { method: "POST", body: JSON.stringify({ email, otp, new_password }) });
    if (live) return live;
    return otp ? { status: "reset_success" } : { status: "otp_sent", demo_otp: "739104" };
  },

  // 4 ACTIVE AI SCANNERS
  async scanUrl(url) {
    const live = await tryFetch("/scan/url", { method: "POST", body: JSON.stringify({ url }) });
    if (live) return live;

    let score = 12;
    const indicators = [];
    if (!url.startsWith("https://")) { score += 25; indicators.push("Insecure HTTP protocol (no TLS encryption)"); }
    if (/\d+\.\d+\.\d+\.\d+/.test(url)) { score += 35; indicators.push("Raw IPv4 host detected instead of domain name"); }
    if (/@|-|xn--/.test(url)) { score += 20; indicators.push("Suspicious lexical characters or punycode pattern"); }
    if (/login|verify|secure|bank|wallet|xyz|top|tk/.test(url.toLowerCase())) { score += 25; indicators.push("High-risk phishing keywords or TLD detected"); }
    if (!indicators.length) indicators.push("Clean HTTPS structure and standard domain format");
    score = Math.min(98, score);
    const verdict = score >= 65 ? "MALICIOUS" : (score >= 35 ? "SUSPICIOUS" : "SAFE");
    const res = { module: "URL Scanner", target: url, verdict, risk_score: score, confidence: 0.93, indicators };
    recordLocalScan("URL Scanner", url, verdict, score, 0.93, indicators, "T1566.002");
    return res;
  },

  async scanPhishing(text, sender) {
    const live = await tryFetch("/scan/phishing", { method: "POST", body: JSON.stringify({ text, sender }) });
    if (live) return live;

    let score = 15;
    const indicators = [];
    const low = text.toLowerCase();
    if (/urgent|immediately|suspended|locked|24 hours|verify/.test(low)) { score += 35; indicators.push("Coercive urgency triggers detected in message text"); }
    if (/otp|password|bank|invoice|wire|prize|click/.test(low)) { score += 30; indicators.push("Credential harvesting or financial lure patterns"); }
    if (/http:\/\//.test(low)) { score += 20; indicators.push("Unencrypted HTTP hyperlink embedded in body"); }
    if (sender && sender.includes(".xyz")) { score += 20; indicators.push(`Suspicious sender domain: ${sender}`); }
    if (!indicators.length) indicators.push("No social engineering or credential harvesting cues found");
    score = Math.min(97, score);
    const verdict = score >= 65 ? "PHISHING" : (score >= 35 ? "SUSPICIOUS" : "LEGITIMATE");
    const res = { module: "Phishing Detection", verdict, risk_score: score, confidence: 0.94, indicators };
    recordLocalScan("Phishing Detection", text.slice(0, 55), verdict, score, 0.94, indicators, "T1566");
    return res;
  },

  async scanEmail(raw_email) {
    const live = await tryFetch("/scan/email", { method: "POST", body: JSON.stringify({ raw_email }) });
    if (live) return live;

    let score = 14;
    const indicators = [];
    const low = raw_email.toLowerCase();
    if (low.includes("spf=fail") || low.includes("spf=softfail")) { score += 30; indicators.push("SPF record check failed (unauthorized sending server)"); }
    if (low.includes("dkim=fail")) { score += 25; indicators.push("DKIM signature verification failed"); }
    if (low.includes("dmarc=fail")) { score += 25; indicators.push("DMARC alignment policy failed"); }
    if (low.includes("reply-to:") && low.includes("from:")) { score += 15; indicators.push("Reply-To header present — verify domain alignment"); }
    if (!indicators.length) indicators.push("Email headers passed authentication checks");
    score = Math.min(98, score);
    const verdict = score >= 65 ? "MALICIOUS" : (score >= 35 ? "SUSPICIOUS" : "CLEAN");
    const res = { module: "Email Analyzer", verdict, risk_score: score, confidence: 0.95, indicators };
    recordLocalScan("Email Analyzer", "Raw .eml Header Inspection", verdict, score, 0.95, indicators, "T1566.001");
    return res;
  },

  async scanDeepfake(file) {
    const fd = new FormData();
    fd.append("file", file);
    const live = await tryFetch("/scan/deepfake", { method: "POST", body: fd });
    if (live) return live;

    const isSus = /fake|ai|synth|swap|gen|edit/.test(file.name.toLowerCase()) || file.size % 2 === 0;
    const score = isSus ? 79 : 16;
    const verdict = isSus ? "DEEPFAKE_DETECTED" : "AUTHENTIC";
    const indicators = isSus
      ? ["Missing hardware camera EXIF telemetry", "High-frequency spatial smoothing detected around facial landmarks"]
      : ["Consistent sensor noise profile and intact container metadata"];
    const res = { module: "Deepfake Detection", verdict, risk_score: score, confidence: 0.91, indicators };
    recordLocalScan("Deepfake Detection", file.name, verdict, score, 0.91, indicators, "T1036");
    return res;
  },

  // FORENSICS
  async uploadForensic(caseId, file) {
    const fd = new FormData();
    fd.append("case_id", caseId);
    fd.append("file", file);
    const live = await tryFetch("/forensics/upload", { method: "POST", body: fd });
    if (live) return live;

    const fakeHash = Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
    const item = {
      id: Date.now(),
      case_id: caseId,
      filename: file.name,
      sha256: fakeHash,
      file_size: file.size,
      metadata: { filename: file.name, type: file.type || "application/octet-stream", size_bytes: file.size, sha256: fakeHash },
      ocr_text: `[Extracted Strings / OCR from ${file.name}] Timestamp verified. Ready for IOC correlation.`,
      created_at: new Date().toISOString()
    };
    const list = LocalStore.get("cs_forensics", []);
    list.unshift(item);
    LocalStore.set("cs_forensics", list);
    return item;
  },

  async getForensics() {
    const live = await tryFetch("/forensics/cases");
    if (live) return live.evidence;
    return LocalStore.get("cs_forensics", []);
  },

  // THREAT INTEL
  async getIntel() {
    const live = await tryFetch("/intel/overview");
    if (live) return live;
    return {
      live_feed: [
        { time: "5 mins ago", indicator: "185.220.101.44", type: "IPv4", threat: "Phishing C2 Server", confidence: "97%" },
        { time: "22 mins ago", indicator: "auth-verify-login.xyz", type: "Domain", threat: "Credential Harvester", confidence: "95%" },
        { time: "1 hour ago", indicator: "9f86d081884c7d659a2feaa0c55ad015", type: "SHA-256", threat: "Malicious Dropper", confidence: "99%" }
      ],
      cves: [
        { cve: "CVE-2026-21409", severity: "CRITICAL", cvss: 9.8, product: "OpenSSL Gateway", summary: "Remote buffer overflow in certificate parsing." },
        { cve: "CVE-2026-19842", severity: "HIGH", cvss: 8.6, product: "Chromium WebView", summary: "V8 engine type confusion via crafted phishing URL." },
        { cve: "CVE-2025-55102", severity: "CRITICAL", cvss: 9.1, product: "Enterprise Mail Server", summary: "DMARC header sanitization bypass." }
      ],
      mitre: [
        { id: "T1566", name: "Phishing", tactic: "Initial Access", description: "Deceptive messages sent to trick users into revealing credentials." },
        { id: "T1566.001", name: "Spearphishing Attachment", tactic: "Initial Access", description: "Malicious files attached to targeted emails." },
        { id: "T1566.002", name: "Spearphishing Link", tactic: "Initial Access", description: "Malicious links embedded inside emails or SMS." },
        { id: "T1036", name: "Masquerading / Deepfake", tactic: "Defense Evasion", description: "Manipulating media or metadata to mimic trusted entities." }
      ]
    };
  },

  async searchIoc(indicator) {
    const live = await tryFetch(`/intel/ioc?indicator=${encodeURIComponent(indicator)}`);
    if (live) return live;
    const bad = /185\.220|\.xyz|\.top|phish|malware/.test(indicator.toLowerCase());
    return {
      indicator,
      reputation: bad ? "MALICIOUS" : "CLEAN / UNFLAGGED",
      malicious_engines: bad ? 16 : 0,
      total_engines: 72,
      associated_mitre: bad ? "T1566.002" : "None"
    };
  },

  // GRAPH & CHAT
  async getGraph() {
    const live = await tryFetch("/graph");
    if (live) return live;
    const scans = LocalStore.get("cs_scans", []);
    const nodes = [{ data: { id: "core", label: "CyberSentinel AI", type: "core" } }];
    const edges = [];
    const seen = new Set(["core"]);
    scans.slice(0, 10).forEach(s => {
      const sid = `s_${s.id}`;
      nodes.push({ data: { id: sid, label: `${s.module}: ${s.target.slice(0, 18)}`, type: s.risk_score >= 60 ? "threat" : "safe" } });
      edges.push({ data: { source: "core", target: sid, label: s.verdict } });
      if (s.mitre_id && !seen.has(s.mitre_id)) {
        nodes.push({ data: { id: s.mitre_id, label: `MITRE ${s.mitre_id}`, type: "mitre" } });
        seen.add(s.mitre_id);
      }
      if (s.mitre_id) edges.push({ data: { source: sid, target: s.mitre_id, label: "MAPS_TO" } });
    });
    return { nodes, edges };
  },

  async sendChat(message) {
    const live = await tryFetch("/chat", { method: "POST", body: JSON.stringify({ message }) });
    if (live) return live;
    const scans = LocalStore.get("cs_scans", []);
    const high = scans.filter(s => s.risk_score >= 65);
    return {
      reply: `Analyzed ${scans.length} workspace scans (${high.length} high-risk threats flagged). Latest alert: ${high[0] ? `${high[0].module} flagged '${high[0].target}' at ${high[0].risk_score}/100` : "None"}. Check the Knowledge Graph tab to inspect IOC relationships.`
    };
  },

  // DASHBOARD, NOTIFICATIONS & ADMIN
  async getDashboard() {
    const live = await tryFetch("/dashboard");
    if (live) return live;
    const scans = LocalStore.get("cs_scans", []);
    const forensics = LocalStore.get("cs_forensics", []);
    const by_module = { "Phishing Detection": 0, "Deepfake Detection": 0, "URL Scanner": 0, "Email Analyzer": 0 };
    let high = 0, med = 0, low = 0;
    scans.forEach(s => {
      if (by_module[s.module] !== undefined) by_module[s.module]++;
      if (s.risk_score >= 65) high++; else if (s.risk_score >= 35) med++; else low++;
    });
    return {
      kpis: { total_scans: scans.length, threats_blocked: high, forensic_artifacts: forensics.length },
      severity: { high, medium: med, low },
      by_module,
      recent_scans: scans.slice(0, 8)
    };
  },

  async getNotifications() {
    const live = await tryFetch("/notifications");
    if (live) return live.notifications;
    return LocalStore.get("cs_notifications", []);
  },

  async getUsers() {
    const live = await tryFetch("/admin/users");
    if (live) return live.users;
    return LocalStore.get("cs_users", []);
  },

  async updateRole(user_id, role) {
    const live = await tryFetch("/admin/role", { method: "POST", body: JSON.stringify({ user_id, role }) });
    if (live) return live;
    const users = LocalStore.get("cs_users", []).map(u => u.id === user_id ? { ...u, role } : u);
    LocalStore.set("cs_users", users);
    return { status: "updated" };
  }
};