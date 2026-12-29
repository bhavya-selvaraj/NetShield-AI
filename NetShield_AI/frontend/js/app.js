// app.js - Enterprise Client Logic for NetShield AI Cyber Defense Platform

let authToken = localStorage.getItem("netshield_token") || null;
let currentUser = JSON.parse(localStorage.getItem("netshield_user") || "null");

// Initialize on page load
document.addEventListener("DOMContentLoaded", async () => {
  // Check if opened as local file:/// instead of http://127.0.0.1:8000
  if (window.location.protocol === "file:") {
    showAuthPortal();
    showAlertMsg("⚠️ Warning: You opened this file directly via file://. Browser blocks API requests on file URLs. Please run 'start_netshield.bat' and open http://127.0.0.1:8000 in your browser!", "error");
    return;
  }

  if (authToken && currentUser) {
    try {
      // Validate session against backend
      const profile = await apiFetch("/api/auth/me");
      currentUser = profile.user;
      localStorage.setItem("netshield_user", JSON.stringify(currentUser));
      showDashboardView();
    } catch (err) {
      // Session expired or revoked
      handleSessionExpired();
    }
  } else {
    showAuthPortal();
  }
});

// View Toggle Helpers
function showAuthPortal() {
  document.getElementById("auth-portal-container").style.display = "flex";
  document.getElementById("app-dashboard-container").style.display = "none";
}

function showDashboardView() {
  document.getElementById("auth-portal-container").style.display = "none";
  document.getElementById("app-dashboard-container").style.display = "flex";
  updateUserUI();
  updateHeaderDateRange();
  loadDashboardData();
}

function updateHeaderDateRange() {
  const el = document.getElementById("header-date-range");
  if (!el) return;
  const end = new Date();
  const start = new Date();
  start.setDate(end.getDate() - 6);
  const fmt = d => d.toLocaleDateString("en-US", { month: "short", day: "2-digit" });
  el.innerText = `${fmt(start)} - ${fmt(end)}, ${end.getFullYear()}`;
}

function handleSessionExpired() {
  authToken = null;
  currentUser = null;
  localStorage.removeItem("netshield_token");
  localStorage.removeItem("netshield_user");
  showAuthPortal();
  showAlertMsg("Session expired or invalid. Please sign in again.", "error");
}

// Auth Tab Switcher (Sign In <-> Register)
function showAuthTab(tab) {
  const loginTabBtn = document.getElementById("tab-btn-login");
  const regTabBtn = document.getElementById("tab-btn-register");
  const loginView = document.getElementById("auth-login-view");
  const regView = document.getElementById("auth-register-view");
  const alertBox = document.getElementById("auth-alert-box");

  alertBox.style.display = "none";

  if (tab === "login") {
    loginTabBtn.classList.add("active");
    regTabBtn.classList.remove("active");
    loginView.classList.add("active");
    regView.classList.remove("active");
  } else {
    regTabBtn.classList.add("active");
    loginTabBtn.classList.remove("active");
    regView.classList.add("active");
    loginView.classList.remove("active");
  }
}

function showAlertMsg(msg, type = "error") {
  const box = document.getElementById("auth-alert-box");
  box.innerText = msg;
  box.className = `auth-alert-msg ${type}`;
  box.style.display = "block";
}

// Quick Demo Credentials Fill
function fillLoginForm(ident, pwd) {
  document.getElementById("portal-login-ident").value = ident;
  document.getElementById("portal-login-pwd").value = pwd;
}

// Handle Sign In Submission
async function handlePortalLogin(e) {
  e.preventDefault();
  const ident = document.getElementById("portal-login-ident").value.trim();
  const pwd = document.getElementById("portal-login-pwd").value;
  const btn = document.getElementById("btn-login-submit");

  btn.disabled = true;
  btn.innerText = "Authenticating...";

  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username_or_email: ident, password: pwd })
    });
    const data = await res.json().catch(() => ({ detail: "Invalid server response" }));
    if (!res.ok) {
      let errMsg = "Authentication failed";
      if (typeof data.detail === "string") errMsg = data.detail;
      else if (Array.isArray(data.detail)) errMsg = data.detail.map(d => d.msg || d.message).join(", ");
      throw new Error(errMsg);
    }

    authToken = data.access_token;
    currentUser = data.user;
    localStorage.setItem("netshield_token", authToken);
    localStorage.setItem("netshield_user", JSON.stringify(currentUser));

    showAlertMsg("Authentication successful. Redirecting to SOC...", "success");
    setTimeout(() => {
      showDashboardView();
    }, 400);
  } catch (err) {
    let msg = err.message;
    if (msg.includes("Failed to fetch") || msg.includes("NetworkError")) {
      msg = "Cannot connect to server. Please make sure 'start_netshield.bat' is running on http://127.0.0.1:8000!";
    }
    showAlertMsg(msg, "error");
  } finally {
    btn.disabled = false;
    btn.innerText = "Authenticate & Access Dashboard →";
  }
}

// Handle Registration Submission
async function handlePortalRegister(e) {
  e.preventDefault();
  const name = document.getElementById("reg-fullname").value.trim();
  const username = document.getElementById("reg-username").value.trim();
  const email = document.getElementById("reg-email").value.trim();
  const role = document.getElementById("reg-role").value;
  const password = document.getElementById("reg-password").value;
  const confirmPwd = document.getElementById("reg-confirm-password").value;
  const btn = document.getElementById("btn-reg-submit");

  if (!name || !username || !email || !password) {
    showAlertMsg("Please fill in all required registration fields.", "error");
    return;
  }

  if (password !== confirmPwd) {
    showAlertMsg("Passwords do not match. Please verify.", "error");
    return;
  }
  if (password.length < 6) {
    showAlertMsg("Password must be at least 6 characters long.", "error");
    return;
  }

  btn.disabled = true;
  btn.innerText = "Creating Account...";

  try {
    const res = await fetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, username, email, password, role })
    });

    let data = {};
    try { data = await res.json(); } catch (e) { data = { detail: "Server returned invalid response" }; }

    if (!res.ok) {
      let errMsg = "Registration failed";
      if (typeof data.detail === "string") {
        errMsg = data.detail;
      } else if (Array.isArray(data.detail)) {
        errMsg = data.detail.map(d => d.msg || d.message || JSON.stringify(d)).join(", ");
      } else if (data.detail) {
        errMsg = JSON.stringify(data.detail);
      }
      throw new Error(errMsg);
    }

    authToken = data.access_token;
    currentUser = data.user;
    localStorage.setItem("netshield_token", authToken);
    localStorage.setItem("netshield_user", JSON.stringify(currentUser));

    showAlertMsg("✅ Registration successful! Signing you into NetShield AI...", "success");
    setTimeout(() => { showDashboardView(); }, 600);

  } catch (err) {
    let msg = err.message || "Registration failed";
    if (msg.includes("Failed to fetch") || msg.includes("NetworkError")) {
      msg = "Cannot connect to server. Please make sure 'start_netshield.bat' is running on http://127.0.0.1:8000!";
    }
    showAlertMsg(msg, "error");
  } finally {
    btn.disabled = false;
    btn.innerText = "Complete Registration & Sign In →";
  }
}

// Handle Logout
async function handlePlatformLogout() {
  try {
    await apiFetch("/api/auth/logout", { method: "POST" });
  } catch (e) {
    console.warn("Logout error:", e);
  }
  authToken = null;
  currentUser = null;
  localStorage.removeItem("netshield_token");
  localStorage.removeItem("netshield_user");
  showAuthPortal();
  showAuthTab("login");
  showAlertMsg("You have logged out successfully. Please sign in or register.", "success");
}

// User UI updates
function updateUserUI() {
  if (!currentUser) return;
  const username = currentUser.name || currentUser.username;
  const topUser = document.getElementById("topbar-username");
  if (topUser) topUser.innerText = username;

  const topRole = document.getElementById("topbar-role");
  if (topRole) topRole.innerText = currentUser.role;

  const initials = username.split(" ").map(n => n[0]).join("").substring(0, 1).toUpperCase();
  const topAvatar = document.getElementById("topbar-avatar");
  if (topAvatar) topAvatar.innerText = initials;

  // RBAC UI gating
  const isAdmin = currentUser.role === "Administrator";
  const isLead = currentUser.role === "Team Lead / Supervisor";

  const userNav = document.getElementById("nav-users");
  const auditNav = document.getElementById("nav-audit");

  if (userNav) userNav.style.display = (isAdmin || isLead) ? "flex" : "none";
  if (auditNav) auditNav.style.display = (isAdmin || isLead) ? "flex" : "none";
}

// Navigation Tab Switcher
function switchTab(tabId) {
  document.querySelectorAll(".view-section").forEach(sec => sec.classList.remove("active"));
  document.querySelectorAll(".nav-link").forEach(link => link.classList.remove("active"));

  const targetSec = document.getElementById(`view-${tabId}`);
  if (targetSec) targetSec.classList.add("active");

  const links = document.querySelectorAll(".nav-link");
  links.forEach(l => {
    if (l.getAttribute("onclick") && l.getAttribute("onclick").includes(tabId)) {
      l.classList.add("active");
    }
  });

  const titles = {
    dashboard: "Network Intrusion Detection System",
    alerts: "Alert Management Module",
    protocols: "Protocol Analysis (TCP, UDP, HTTP, HTTPS, DNS, ICMP, ARP)",
    traffic: "Network Traffic Monitor & Packet Telemetry",
    "ai-detection": "AI Detection Module (CICIDS2017 & UNSW-NB15)",
    anomaly: "Anomaly Detection Module",
    prediction: "Intrusion Prediction Module",
    analytics: "Analytics Dashboard Module",
    datasets: "Benchmark Datasets (CICIDS2017 & UNSW-NB15)",
    users: "User Management & Role-Based Access Control",
    teams: "Security Teams Management",
    audit: "Platform Audit Logging & Activity Trails",
    settings: "Platform Settings & System Architecture"
  };
  const titleEl = document.getElementById("page-title-heading");
  if (titleEl) titleEl.innerText = titles[tabId] || "NetShield AI Security Platform";

  if (tabId === "dashboard") loadDashboardData();
  else if (tabId === "alerts") loadAlertManagement();
  else if (tabId === "protocols") loadProtocolAnalysis();
  else if (tabId === "traffic") loadTrafficMonitor();
  else if (tabId === "ai-detection") loadAIDetectionModule();
  else if (tabId === "anomaly") loadAnomalyAnalysis();
  else if (tabId === "prediction") loadIntrusionPrediction();
  else if (tabId === "analytics") loadAnalyticsDashboard();
  else if (tabId === "datasets") loadDatasetsData();
  else if (tabId === "users") loadUsersList();
  else if (tabId === "teams") loadTeamsList();
  else if (tabId === "audit") loadAuditLogs();
}

// Authenticated API Fetch Helper
async function apiFetch(url, options = {}) {
  options.headers = options.headers || {};
  if (authToken) {
    options.headers["Authorization"] = `Bearer ${authToken}`;
  }
  if (!options.headers["Content-Type"] && !(options.body instanceof FormData)) {
    options.headers["Content-Type"] = "application/json";
  }

  const res = await fetch(url, options);
  if (res.status === 401) {
    handleSessionExpired();
    throw new Error("Authentication required");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "API error" }));
    throw new Error(err.detail || "API error");
  }
  return res.json();
}

// ================= Dashboard Data =================
async function loadDashboardData() {
  try {
    const [summary, alertsData, timeseries, alertMgmt] = await Promise.all([
      apiFetch("/api/traffic/summary"),
      apiFetch("/api/traffic/alerts"),
      apiFetch("/api/traffic/timeseries"),
      apiFetch("/api/alerts/?limit=50").catch(() => null)
    ]);

    const setTxt = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.innerText = val;
    };
    setTxt("card-total-alerts", summary.total_alerts.toLocaleString());
    setTxt("card-critical-alerts", summary.critical_alerts.toLocaleString());
    setTxt("card-blocked-attacks", summary.blocked_attacks.toLocaleString());
    setTxt("card-traffic-analyzed", summary.total_traffic_formatted);
    setTxt("card-active-conns", summary.active_connections.toLocaleString());

    const recentBody = document.getElementById("abcd-alerts-body");
    if (recentBody && alertsData.alerts?.length) {
      recentBody.innerHTML = "";
      alertsData.alerts.slice(0, 6).forEach(a => {
        recentBody.innerHTML += `
          <tr>
            <td style="color: var(--text-dim); font-size: 11.5px;">${a.timestamp}</td>
            <td><strong>${a.alert_type}</strong></td>
            <td><code>${a.source_ip}</code></td>
            <td><code>${a.destination_ip}</code></td>
            <td><span class="severity-pill severity-${a.severity.toLowerCase()}">${a.severity}</span></td>
            <td><span class="action-pill action-${a.action.toLowerCase()}">${a.action}</span></td>
          </tr>
        `;
      });
    }

    if (alertMgmt && alertMgmt.summary) {
      updateAlertBadges(alertMgmt.summary);
    }

    // Render Charts
    const timeSlots = timeseries.timeline.map(t => t.time_slot);
    const normal = timeseries.timeline.map(t => t.normal_traffic);
    const suspicious = timeseries.timeline.map(t => t.suspicious_traffic);
    const malicious = timeseries.timeline.map(t => t.malicious_traffic);

    initTrafficOverviewChart(timeSlots, normal, suspicious, malicious);
    initAttackTypesChart(alertsData.distribution);
  } catch (err) {
    console.error("Dashboard load failed:", err);
  }
}

// ================= Alert Management Module =================
let cachedAlertsMap = {};
let cachedAnalystsList = [];
let alertLivePollingEnabled = true;
let alertLivePollTimer = null;
let lastKnownAlertCount = null;

function updateAlertBadges(summary) {
  if (!summary) return;
  const navBadge = document.getElementById("nav-alerts-badge");
  if (navBadge) {
    const activeCount = Number(summary.open_count || 0) + Number(summary.investigating_count || 0);
    navBadge.innerText = activeCount.toLocaleString();
  }
  const topBadge = document.getElementById("topbar-notif-badge");
  if (topBadge) {
    const unread = Number(summary.unread_notifications || 0);
    topBadge.innerText = unread > 99 ? "99+" : String(unread);
    topBadge.style.display = unread > 0 ? "inline-block" : "none";
  }
}

function showSecurityToast(title, message, severity = "Info") {
  const container = document.getElementById("security-toast-container");
  if (!container) return;
  const borderCol = severity === "Critical" ? "#ef4444" : severity === "High" ? "#f59e0b" : severity === "Medium" ? "#3b82f6" : "#10b981";
  const toast = document.createElement("div");
  toast.style.cssText = `background:#13192b;border:1px solid ${borderCol};border-left:4px solid ${borderCol};color:#f8fafc;padding:12px 14px;border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,0.45);font-size:12.5px;`;
  toast.innerHTML = `<div style="font-weight:700;margin-bottom:3px;">${title}</div><div style="color:#94a3b8;">${message}</div>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4500);
}

function startAlertPollingLoop() {
  if (alertLivePollTimer) clearInterval(alertLivePollTimer);
  if (!alertLivePollingEnabled) return;
  alertLivePollTimer = setInterval(() => {
    const alertsView = document.getElementById("view-alerts");
    if (authToken && alertsView && alertsView.classList.contains("active")) {
      loadAlertManagement(true);
    }
  }, 15000);
}

function toggleRealtimeAlertPolling() {
  alertLivePollingEnabled = !alertLivePollingEnabled;
  const btn = document.getElementById("btn-live-alerts");
  if (btn) {
    btn.innerText = alertLivePollingEnabled ? "🟢 Live Feed: ON" : "⚪ Live Feed: OFF";
  }
  startAlertPollingLoop();
}

function openNotificationsFromTopbar() {
  switchTab("alerts");
  setTimeout(() => {
    const card = document.getElementById("security-notifications-card");
    if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
  }, 150);
}

async function loadAlertManagement(isAutoPoll = false) {
  const tbody = document.getElementById("full-alerts-body");
  if (tbody && !isAutoPoll) {
    tbody.innerHTML = '<tr><td colspan="10">Loading prioritized threat alerts...</td></tr>';
  }

  const search = document.getElementById("alert-filter-search")?.value?.trim() || "";
  const severity = document.getElementById("alert-filter-severity")?.value || "";
  const status = document.getElementById("alert-filter-status")?.value || "";
  const sortBy = document.getElementById("alert-sort-by")?.value || "priority";

  const params = new URLSearchParams({ sort_by: sortBy, limit: "100" });
  if (search) params.set("search", search);
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);

  try {
    const data = await apiFetch(`/api/alerts/?${params.toString()}`);
    const s = data.summary || {};

    if (isAutoPoll && lastKnownAlertCount !== null && s.total_alerts > lastKnownAlertCount) {
      showSecurityToast("Real-Time Threat Alert", "New prioritized threat alert(s) arrived in the SOC queue.", "High");
    }
    lastKnownAlertCount = s.total_alerts;

    const setTxt = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.innerText = val;
    };
    setTxt("alert-kpi-open", Number(s.open_count || 0).toLocaleString());
    setTxt("alert-kpi-p1", Number(s.p1_count || 0).toLocaleString());
    setTxt("alert-kpi-investigating", Number(s.investigating_count || 0).toLocaleString());
    setTxt("alert-kpi-unread", Number(s.unread_notifications || 0).toLocaleString());

    updateAlertBadges(s);
    const emailBadge = document.getElementById("alert-email-status-badge");
    if (emailBadge) {
      if (s.smtp_configured && s.email_enabled) {
        emailBadge.innerText = "📧 Email: Live SMTP Active";
        emailBadge.style.color = "#34d399";
        emailBadge.style.borderColor = "rgba(16,185,129,0.35)";
      } else if (s.email_enabled) {
        emailBadge.innerText = "📧 Email: Outbox Log (Set SMTP)";
        emailBadge.style.color = "#fbbf24";
        emailBadge.style.borderColor = "rgba(245,158,11,0.35)";
      } else {
        emailBadge.innerText = "📧 Email: Disabled";
        emailBadge.style.color = "#94a3b8";
      }
    }
    const stripEl = document.getElementById("alert-priority-strip");
    if (stripEl && s.priority_breakdown) {
      const pb = s.priority_breakdown;
      stripEl.innerHTML = `
        <span class="severity-pill severity-critical">P1 Critical: ${pb.P1 || 0}</span>
        <span class="severity-pill severity-high">P2 High: ${pb.P2 || 0}</span>
        <span class="severity-pill severity-medium">P3 Medium: ${pb.P3 || 0}</span>
        <span class="severity-pill severity-low">P4 Low: ${pb.P4 || 0}</span>
      `;
    }
    cachedAnalystsList = data.analysts || [];
    cachedAlertsMap = {};

    if (tbody) {
      tbody.innerHTML = "";
      if (!data.alerts?.length) {
        tbody.innerHTML = '<tr><td colspan="10" style="text-align:center;color:var(--text-muted);padding:18px;">No alerts match active prioritization filters.</td></tr>';
      } else {
        data.alerts.forEach(a => {
          cachedAlertsMap[a.id] = a;
          const prioCls = a.priority_score >= 80 ? "severity-critical" : a.priority_score >= 60 ? "severity-high" : a.priority_score >= 35 ? "severity-medium" : "severity-low";
          const statusCls = a.status === "Resolved" ? "severity-low" : a.status === "Investigating" ? "severity-medium" : a.status === "Dismissed" ? "severity-low" : "severity-critical";
          const quickResolveBtn = a.status !== "Resolved"
            ? `<button class="btn btn-secondary" style="font-size:11px;padding:4px 8px;color:#34d399;" onclick="quickResolveIncident(${a.id})">Resolve</button>`
            : "";
          tbody.innerHTML += `
            <tr>
              <td><span class="severity-pill ${prioCls}">${a.priority_tier} (${a.priority_score})</span></td>
              <td style="color: var(--text-dim); font-size: 11.5px;">${a.timestamp}</td>
              <td><strong>${a.alert_type}</strong></td>
              <td><code>${a.source_ip}</code></td>
              <td><code>${a.destination_ip}</code></td>
              <td><span class="severity-pill severity-${a.severity.toLowerCase()}">${a.severity}</span></td>
              <td><span class="action-pill action-${a.action.toLowerCase()}">${a.action}</span></td>
              <td><span class="severity-pill ${statusCls}">${a.status}</span></td>
              <td style="font-size:12px;">${a.assigned_to || "Unassigned"}</td>
              <td style="display:flex;gap:5px;flex-wrap:wrap;">
                <button class="btn btn-secondary" style="font-size:11px;padding:4px 9px;" onclick="openManageIncidentModal(${a.id})">Manage</button>
                <button class="btn btn-secondary" style="font-size:11px;padding:4px 8px;" onclick="sendAlertEmailPrompt(${a.id})">📧 Email</button>
                ${quickResolveBtn}
              </td>
            </tr>
          `;
        });
      }
    }

    const notifEl = document.getElementById("security-notifications-list");
    if (notifEl) {
      const items = data.notifications || [];
      if (!items.length) {
        notifEl.innerHTML = "No security notifications available.";
      } else {
        notifEl.innerHTML = items.map(n => {
          const sevCls = n.severity === "Critical" ? "severity-critical" : n.severity === "High" ? "severity-high" : n.severity === "Medium" ? "severity-medium" : "severity-low";
          const unreadBg = n.is_read ? "rgba(11,16,29,0.35)" : "rgba(59,130,246,0.08)";
          const unreadDot = n.is_read ? "" : '<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:#ef4444;margin-right:6px;"></span>';
          return `<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;padding:10px 12px;border:1px solid var(--border-color);border-radius:8px;margin-bottom:8px;background:${unreadBg};">
            <div>
              <div style="font-size:13px;">${unreadDot}<strong>${n.title}</strong> <span class="severity-pill ${sevCls}" style="margin-left:6px;">${n.severity}</span></div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:4px;">${n.message}</div>
              <div style="font-size:11px;color:var(--text-dim);margin-top:3px;">${n.channel} · ${n.created_at || "Just now"}</div>
            </div>
            <div style="display:flex;gap:6px;align-items:center;">
              <button class="btn btn-secondary" style="font-size:11px;padding:4px 8px;" onclick="sendNotificationEmailPrompt(${n.id})">📧 Email</button>
              ${n.is_read ? '<span style="font-size:11px;color:var(--text-dim);">Read</span>' : `<button class="btn btn-secondary" style="font-size:11px;padding:4px 9px;" onclick="markNotificationRead(${n.id})">Mark Read</button>`}
            </div>
          </div>`;
        }).join("");
      }
    }

    const emailBody = document.getElementById("email-dispatch-logs-body");
    if (emailBody) {
      const logs = data.email_logs || [];
      if (!logs.length) {
        emailBody.innerHTML = '<tr><td colspan="5">No email alert dispatches logged yet.</td></tr>';
      } else {
        emailBody.innerHTML = logs.map(l => {
          const stCls = l.delivery_status === "SENT" ? "severity-low" : l.delivery_status === "FAILED" ? "severity-critical" : "severity-medium";
          return `<tr>
            <td style="font-size:11.5px;color:var(--text-dim);">${l.sent_at || "—"}</td>
            <td>${l.alert_id ? `#${l.alert_id}` : "Test"}</td>
            <td><code>${l.recipient_email}</code></td>
            <td style="font-size:12px;">${l.subject}</td>
            <td><span class="severity-pill ${stCls}" title="${l.error_message || ""}">${l.delivery_status}</span></td>
          </tr>`;
        }).join("");
      }
    }

    startAlertPollingLoop();
  } catch (err) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="10">Failed to load alerts: ${err.message}</td></tr>`;
  }
}

async function syncRealtimeAlerts() {
  try {
    const res = await apiFetch("/api/alerts/sync-realtime", { method: "POST" });
    showSecurityToast("Real-Time Threat Sync", res.message, res.generated_count > 0 ? "Critical" : "Info");
    await loadAlertManagement();
  } catch (err) {
    alert("Real-time sync failed: " + err.message);
  }
}

async function simulateRealtimeAlert() {
  try {
    const res = await apiFetch("/api/alerts/simulate-realtime", { method: "POST" });
    showSecurityToast("Real-Time Threat Detected", res.message, res.alert?.severity || "High");
    await loadAlertManagement();
  } catch (err) {
    alert("Real-time threat simulation failed: " + err.message);
  }
}

async function quickResolveIncident(alertId) {
  try {
    const res = await apiFetch(`/api/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ status: "Resolved", action: "Blocked" })
    });
    showSecurityToast("Incident Resolved", res.message, "Info");
    await loadAlertManagement();
  } catch (err) {
    alert("Quick resolve failed: " + err.message);
  }
}

function openManageIncidentModal(alertId) {
  const alertObj = cachedAlertsMap[alertId];
  if (!alertObj) return;
  document.getElementById("incident-alert-id").value = alertId;
  document.getElementById("incident-alert-summary").innerText =
    `Incident #${alertId}: ${alertObj.alert_type} (${alertObj.source_ip} -> ${alertObj.destination_ip}) · ${alertObj.priority_tier} (${alertObj.priority_score}/100)`;
  document.getElementById("incident-status").value = alertObj.status || "Open";
  document.getElementById("incident-severity").value = alertObj.severity || "Medium";
  document.getElementById("incident-action").value = alertObj.action || "Flagged";
  document.getElementById("incident-notes").value = alertObj.incident_notes || "";

  const assigneeSelect = document.getElementById("incident-assignee");
  if (assigneeSelect) {
    assigneeSelect.innerHTML = '<option value="Unassigned">Unassigned</option>';
    cachedAnalystsList.forEach(u => {
      assigneeSelect.innerHTML += `<option value="${u.username}">${u.name} (${u.role})</option>`;
    });
    assigneeSelect.value = alertObj.assigned_to && alertObj.assigned_to !== "Unassigned" ? alertObj.assigned_to : "Unassigned";
  }
  document.getElementById("manageIncidentModal").classList.add("active");
}

function closeManageIncidentModal() {
  document.getElementById("manageIncidentModal").classList.remove("active");
}

async function submitManageIncident(e) {
  e.preventDefault();
  const alertId = document.getElementById("incident-alert-id").value;
  const payload = {
    status: document.getElementById("incident-status").value,
    severity: document.getElementById("incident-severity").value,
    action: document.getElementById("incident-action").value,
    assigned_to: document.getElementById("incident-assignee").value,
    incident_notes: document.getElementById("incident-notes").value
  };
  try {
    const res = await apiFetch(`/api/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify(payload)
    });
    closeManageIncidentModal();
    showSecurityToast("Incident Updated", res.message, payload.severity);
    await loadAlertManagement();
  } catch (err) {
    alert("Failed to update incident: " + err.message);
  }
}

function openCreateAlertModal() {
  document.getElementById("createAlertModal").classList.add("active");
}

function closeCreateAlertModal() {
  document.getElementById("createAlertModal").classList.remove("active");
}

async function submitCreateAlert(e) {
  e.preventDefault();
  const payload = {
    alert_type: document.getElementById("new-alert-type").value,
    source_ip: document.getElementById("new-alert-src").value,
    destination_ip: document.getElementById("new-alert-dst").value,
    severity: document.getElementById("new-alert-severity").value,
    action: document.getElementById("new-alert-action").value,
    description: document.getElementById("new-alert-desc").value
  };
  try {
    const res = await apiFetch("/api/alerts/", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    closeCreateAlertModal();
    showSecurityToast("New Threat Alert", `${payload.alert_type} (${res.priority_tier}) raised`, payload.severity);
    await loadAlertManagement();
  } catch (err) {
    alert("Failed to create alert: " + err.message);
  }
}

async function markNotificationRead(notificationId) {
  try {
    await apiFetch(`/api/alerts/notifications/${notificationId}/read`, { method: "PATCH" });
    await loadAlertManagement();
  } catch (err) {
    console.error("Mark read failed:", err);
  }
}

async function markAllNotificationsRead() {
  try {
    await apiFetch("/api/alerts/notifications/read-all", { method: "POST" });
    await loadAlertManagement();
  } catch (err) {
    console.error("Mark all read failed:", err);
  }
}

async function openEmailSettingsModal() {
  try {
    const cfg = await apiFetch("/api/alerts/email-settings");
    document.getElementById("email-cfg-enabled").checked = Boolean(cfg.enabled);
    document.getElementById("email-cfg-recipients").value = cfg.recipient_emails || "";
    document.getElementById("email-cfg-assigned").checked = Boolean(cfg.notify_assigned_analyst);
    document.getElementById("email-cfg-admins").checked = Boolean(cfg.notify_admins_on_high);
    document.getElementById("email-cfg-host").value = cfg.smtp_host || "";
    document.getElementById("email-cfg-port").value = cfg.smtp_port || 587;
    document.getElementById("email-cfg-user").value = cfg.smtp_user || "";
    document.getElementById("email-cfg-password").value = "";
    document.getElementById("email-cfg-from").value = cfg.from_email || "";
    document.getElementById("email-cfg-tls").checked = Boolean(cfg.use_tls);
    document.getElementById("emailSettingsModal").classList.add("active");
  } catch (err) {
    alert("Could not load email settings: " + err.message);
  }
}

function closeEmailSettingsModal() {
  document.getElementById("emailSettingsModal").classList.remove("active");
}

async function submitEmailSettings(e) {
  e.preventDefault();
  const payload = {
    enabled: document.getElementById("email-cfg-enabled").checked,
    recipient_emails: document.getElementById("email-cfg-recipients").value.trim(),
    notify_assigned_analyst: document.getElementById("email-cfg-assigned").checked,
    notify_admins_on_high: document.getElementById("email-cfg-admins").checked,
    smtp_host: document.getElementById("email-cfg-host").value.trim(),
    smtp_port: parseInt(document.getElementById("email-cfg-port").value || "587", 10),
    smtp_user: document.getElementById("email-cfg-user").value.trim(),
    smtp_password: document.getElementById("email-cfg-password").value || null,
    from_email: document.getElementById("email-cfg-from").value.trim(),
    use_tls: document.getElementById("email-cfg-tls").checked
  };
  try {
    const res = await apiFetch("/api/alerts/email-settings", {
      method: "PUT",
      body: JSON.stringify(payload)
    });
    closeEmailSettingsModal();
    showSecurityToast("Email Settings Saved", res.message, "Info");
    await loadAlertManagement();
  } catch (err) {
    alert("Failed to save email settings: " + err.message);
  }
}

async function sendTestAlertEmail() {
  const recipients = document.getElementById("email-cfg-recipients")?.value?.trim() || null;
  try {
    const res = await apiFetch("/api/alerts/email-settings/test", {
      method: "POST",
      body: JSON.stringify({ recipient_emails: recipients })
    });
    showSecurityToast(
      `Test Email: ${res.status}`,
      `Recipients: ${(res.recipients || []).join(", ")}${res.error ? ` (${res.error})` : ""}`,
      res.status === "SENT" ? "Info" : "Medium"
    );
    await loadAlertManagement();
  } catch (err) {
    alert("Test email failed: " + err.message);
  }
}

async function sendAlertEmailPrompt(alertId) {
  const defaultAddr = currentUser?.email || "";
  const input = prompt("Send alert email to (leave blank to use configured SOC recipients):", defaultAddr);
  if (input === null) return;
  try {
    const res = await apiFetch(`/api/alerts/${alertId}/send-email`, {
      method: "POST",
      body: JSON.stringify({ recipient_emails: input.trim() || null })
    });
    showSecurityToast(
      `Email Dispatch: ${res.status}`,
      `Alert #${alertId} -> ${(res.recipients || []).join(", ")}`,
      res.status === "SENT" ? "Info" : (res.status === "FAILED" ? "Critical" : "Medium")
    );
    await loadAlertManagement();
  } catch (err) {
    alert("Failed to send alert email: " + err.message);
  }
}

async function sendNotificationEmailPrompt(notificationId) {
  const defaultAddr = currentUser?.email || "";
  const input = prompt("Send security notification to email (leave blank for configured SOC recipients):", defaultAddr);
  if (input === null) return;
  try {
    const res = await apiFetch(`/api/alerts/notifications/${notificationId}/send-email`, {
      method: "POST",
      body: JSON.stringify({ recipient_emails: input.trim() || null })
    });
    showSecurityToast(
      `Notification Email: ${res.status}`,
      `Notification #${notificationId} -> ${(res.recipients || []).join(", ")}`,
      res.status === "SENT" ? "Info" : (res.status === "FAILED" ? "Critical" : "Medium")
    );
    await loadAlertManagement();
  } catch (err) {
    alert("Failed to send notification email: " + err.message);
  }
}


// ================= Intrusion Prediction Module =================
async function loadIntrusionPrediction() {
  const body = document.getElementById("prediction-table-body");
  if (body) body.innerHTML = '<tr><td colspan="10">Assessing threat indicators & running prediction model...</td></tr>';
  try {
    const data = await apiFetch("/api/prediction/forecast?limit=2000");
    const setText = (id, value) => {
      const el = document.getElementById(id);
      if (el) el.innerText = value;
    };
    setText("prediction-threat", data.threat_level || "—");
    setText("prediction-probability", `${Number(data.attack_probability || 0).toFixed(1)}%`);
    setText("prediction-high-risk", Number(data.high_risk_count || 0).toLocaleString());
    setText("prediction-forecast", Number(data.forecast?.next_window_estimated_events || 0).toLocaleString());
    const winStart = data.telemetry_window?.start || "";
    const winEnd = data.telemetry_window?.end || "";
    const genAt = data.generated_at || new Date().toISOString().slice(0, 19).replace("T", " ");
    setText("prediction-date-badge", `Updated: ${genAt}`);
    setText(
      "prediction-method",
      `${data.message || "Risk analysis completed."}${winStart && winEnd ? ` (Telemetry window: ${winStart} → ${winEnd})` : ""}`
    );

    const trend = document.getElementById("prediction-trend");
    if (trend) {
      const f = data.forecast || {};
      trend.innerHTML = `<strong>${f.trend || "Unknown"}</strong> trend (Confidence: <strong>${f.confidence || "Low"}</strong>) · Next window estimate: <strong>${Number(f.next_window_estimated_events || 0).toLocaleString()}</strong> events<br><span style="font-size:11.5px;color:var(--text-dim);">${f.method || ""}</span>`;
    }

    initPredictionCharts(data.forecast?.timeline || [], data.attack_probability_breakdown || []);

    const threatsEl = document.getElementById("prediction-threats-list");
    if (threatsEl) {
      if (data.predicted_threats?.length) {
        threatsEl.innerHTML = data.predicted_threats.map(t => {
          const sevCls = t.severity === "High" ? "severity-critical" : (t.severity === "Medium" ? "severity-medium" : "severity-low");
          return `<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;padding:10px 12px;border:1px solid var(--border-color);border-radius:8px;margin-bottom:8px;background:rgba(11,16,29,0.5);">
            <div>
              <strong>${t.threat_type}</strong>
              <span class="severity-pill ${sevCls}" style="margin-left:8px;">${t.severity}</span>
              <div style="font-size:12px;color:var(--text-muted);margin-top:4px;">${t.recommended_action}</div>
            </div>
            <div style="text-align:right;font-size:12px;">
              <div><strong>${t.count}</strong> flows · Avg Prob: <strong>${t.avg_attack_probability}%</strong></div>
              <div style="color:var(--text-dim);">Avg Risk Score: ${t.avg_risk_score}/100</div>
            </div>
          </div>`;
        }).join("");
      } else {
        threatsEl.innerHTML = "No elevated threat categories predicted in current telemetry.";
      }
    }

    const sources = document.getElementById("prediction-sources");
    if (sources) {
      sources.innerHTML = data.top_sources?.length
        ? data.top_sources.map(x => `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid rgba(30,41,59,0.5);font-size:12.5px;">
            <div><code>${x.source_ip || "Unknown"}</code> <span style="color:var(--text-dim);">(${x.primary_threat || "Risk"})</span></div>
            <div><span class="severity-pill severity-medium">Risk ${x.cumulative_risk} · ${x.event_count} events</span></div>
          </div>`).join("")
        : "No elevated-risk source IPs identified.";
    }

    const targets = document.getElementById("prediction-targets");
    if (targets) {
      targets.innerHTML = data.top_targets?.length
        ? data.top_targets.map(t => `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid rgba(30,41,59,0.5);font-size:12.5px;">
            <div><code>${t.destination_ip || "Unknown"}</code> : <strong>${t.destination_port || 0}</strong></div>
            <div><span class="severity-pill severity-high">${t.event_count} hits · Max Risk ${t.max_risk}/100</span></div>
          </div>`).join("")
        : "No targeted assets identified.";
    }

    if (body) {
      body.innerHTML = "";
      if (!data.predictions?.length) {
        body.innerHTML = '<tr><td colspan="10">No elevated-risk records identified in the available telemetry.</td></tr>';
      } else {
        data.predictions.forEach(item => {
          const cls = item.risk_level === "High" ? "severity-critical" : (item.risk_level === "Medium" ? "severity-medium" : "severity-low");
          body.innerHTML += `<tr>
            <td style="font-size:11px;color:var(--text-dim);">${item.timestamp || "—"}</td>
            <td><code>${item.source_ip || "—"}</code></td>
            <td><code>${item.destination_ip || "—"}</code></td>
            <td><span class="proto-tag">${item.protocol || "—"}</span></td>
            <td>${item.destination_port || "—"}</td>
            <td><strong>${item.predicted_threat || "—"}</strong></td>
            <td><strong>${Number(item.attack_probability || 0).toFixed(1)}%</strong></td>
            <td><strong>${item.risk_score}/100</strong></td>
            <td><span class="severity-pill ${cls}">${item.risk_level}</span></td>
            <td style="min-width:220px;font-size:12px;">${(item.reasons || []).join("; ")}</td>
          </tr>`;
        });
      }
    }
  } catch (err) {
    if (body) body.innerHTML = `<tr><td colspan="10">Prediction failed: ${err.message}</td></tr>`;
  }
}

// ================= Analytics Dashboard Module =================
async function loadAnalyticsDashboard() {
  const iocBody = document.getElementById("analytics-ioc-body");
  if (iocBody) iocBody.innerHTML = '<tr><td colspan="7">Compiling analytics and threat intelligence report...</td></tr>';

  try {
    const data = await apiFetch("/api/analytics/dashboard?limit=2000");
    const sm = data.security_metrics || {};
    const ta = data.traffic_analytics || {};
    const at = data.attack_trends || {};
    const ti = data.threat_intelligence_report || {};

    const setTxt = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.innerText = val;
    };

    setTxt("analytics-updated-badge", `Updated: ${data.generated_at || "—"}`);
    setTxt("analytics-posture", `${Number(sm.security_posture_score || 0).toFixed(1)}/100`);
    setTxt("analytics-malicious-rate", `${Number(sm.malicious_traffic_rate || 0).toFixed(2)}%`);
    setTxt("analytics-block-rate", `${Number(sm.alert_block_rate || 0).toFixed(1)}%`);
    setTxt("analytics-resolution-rate", `${Number(sm.incident_resolution_rate || 0).toFixed(1)}%`);
    setTxt("analytics-traffic-volume", ta.total_bytes_formatted || "0 B");

    const trendBadge = document.getElementById("analytics-trend-badge");
    if (trendBadge) {
      const dir = at.trend_direction || "Stable";
      trendBadge.innerText = `Trend: ${dir}`;
      trendBadge.className = `severity-pill ${dir === "Increasing" ? "severity-critical" : dir === "Decreasing" ? "severity-low" : "severity-medium"}`;
    }

    const peak = at.peak_attack_window || {};
    setTxt(
      "analytics-peak-summary",
      `Peak Threat Window: ${peak.time_slot || "N/A"} (${peak.threat_total || 0} threat events, ${peak.attack_rate_pct || 0}% attack rate) · Mean Alert Priority: ${sm.mean_priority_score || 0}/100`
    );

    setTxt(
      "analytics-traffic-meta",
      `${Number(ta.total_packets || 0).toLocaleString()} packets · Avg Size: ${ta.avg_packet_size || 0} B · Unique Sources: ${ta.unique_sources || 0} · Active Flows: ${ta.active_flows || 0}`
    );

    initAnalyticsCharts(at, ta);

    const tpEl = document.getElementById("analytics-talkers-ports");
    if (tpEl) {
      const talkersHtml = (ta.top_talkers || []).slice(0, 4).map(t =>
        `<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid rgba(30,41,59,0.5);">
          <span><code>${t.ip}</code> · ${t.packet_count} pkts (${t.bytes_formatted})</span>
          <span class="severity-pill ${t.threat_hits > 0 ? "severity-high" : "severity-low"}">${t.threat_hits} threats</span>
        </div>`
      ).join("");
      const portsHtml = (ti.targeted_ports || []).slice(0, 4).map(p =>
        `<span class="severity-pill severity-medium" style="display:inline-block;margin:4px 4px 0 0;">Port ${p.port} (${p.service}): ${p.threat_hits}</span>`
      ).join("");
      tpEl.innerHTML = `<div style="margin-bottom:10px;">${talkersHtml || "No talkers available."}</div><div><strong>Targeted Ports:</strong><br>${portsHtml || "None detected."}</div>`;
    }

    setTxt("analytics-report-meta", `Report ID: ${ti.report_id || "—"} · Generated: ${ti.generated_at || "—"}`);
    const posturePill = document.getElementById("analytics-posture-pill");
    if (posturePill) {
      posturePill.innerText = `Posture: ${ti.risk_posture || "—"}`;
      posturePill.className = `severity-pill ${ti.risk_posture === "Elevated" ? "severity-critical" : ti.risk_posture === "Guarded" ? "severity-medium" : "severity-low"}`;
    }
    setTxt("analytics-exec-summary", ti.executive_summary || "");

    const recEl = document.getElementById("analytics-recommendations");
    if (recEl) {
      recEl.innerHTML = (ti.recommendations || []).map(r =>
        `<div style="padding:7px 10px;border-left:3px solid #6366f1;background:rgba(99,102,241,0.08);border-radius:4px;margin-bottom:6px;font-size:12.5px;">${r}</div>`
      ).join("");
    }

    if (iocBody) {
      const iocs = ti.indicators_of_compromise || [];
      if (!iocs.length) {
        iocBody.innerHTML = '<tr><td colspan="7">No elevated IOCs identified in current telemetry.</td></tr>';
      } else {
        iocBody.innerHTML = iocs.map(ioc => {
          const rCls = ioc.risk_rating === "Critical" ? "severity-critical" : ioc.risk_rating === "High" ? "severity-high" : "severity-medium";
          return `<tr>
            <td><code>${ioc.indicator}</code></td>
            <td>${ioc.type}</td>
            <td><strong>${ioc.threat_packets}</strong></td>
            <td>${ioc.total_packets}</td>
            <td>${(ioc.targeted_ports || []).join(", ") || "—"}</td>
            <td><span class="severity-pill ${rCls}">${ioc.risk_rating}</span></td>
            <td style="font-size:12px;">${ioc.recommended_action}</td>
          </tr>`;
        }).join("");
      }
    }
  } catch (err) {
    if (iocBody) iocBody.innerHTML = `<tr><td colspan="7">Failed to load analytics dashboard: ${err.message}</td></tr>`;
  }
}

async function downloadThreatReport(fmt) {
  try {
    const res = await fetch(`/api/analytics/threat-report/export?format=${encodeURIComponent(fmt)}`, {
      headers: authToken ? { "Authorization": `Bearer ${authToken}` } : {}
    });
    if (!res.ok) throw new Error("Export failed");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `threat_intelligence_report_${Date.now()}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showSecurityToast("Threat Intel Exported", `Downloaded Threat Intelligence Report (${fmt.toUpperCase()}).`, "Info");
  } catch (err) {
    alert("Failed to export report: " + err.message);
  }
}

async function emailAnalyticsThreatReport() {
  const defaultAddr = currentUser?.email || "";
  const input = prompt("Send Threat Intelligence Report to email (leave blank for configured SOC recipients):", defaultAddr);
  if (input === null) return;
  try {
    const res = await apiFetch("/api/analytics/threat-report/email", {
      method: "POST",
      body: JSON.stringify({ recipient_emails: input.trim() || null })
    });
    showSecurityToast(
      `Report Email: ${res.status}`,
      `Recipients: ${(res.recipients || []).join(", ")}`,
      res.status === "SENT" ? "Info" : (res.status === "FAILED" ? "Critical" : "Medium")
    );
  } catch (err) {
    alert("Failed to email threat report: " + err.message);
  }
}

// ================= Protocol Analysis (Task 1) =================
async function loadProtocolAnalysis() {
  try {
    const data = await apiFetch("/api/traffic/protocols");
    const tbody = document.getElementById("protocol-stats-body");
    tbody.innerHTML = "";

    data.protocols.forEach(p => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><span class="proto-tag">${p.protocol}</span></td>
        <td><strong>${p.packet_count.toLocaleString()}</strong></td>
        <td>${p.packet_percentage}%</td>
        <td>${p.total_bytes_formatted}</td>
        <td>${p.traffic_percentage}%</td>
        <td style="font-size: 12px; color: var(--text-muted);">${p.characteristics}</td>
      `;
      tbody.appendChild(tr);
    });

    initProtocolCharts(data.protocols);
  } catch (err) {
    console.error("Protocol analysis error:", err);
  }
}

// ================= Traffic Monitor (Task 2) =================
async function loadTrafficMonitor() {
  applyTrafficFilters();
}

async function applyTrafficFilters() {
  const ip = document.getElementById("filter-ip") ? document.getElementById("filter-ip").value : "";
  const proto = document.getElementById("filter-proto") ? document.getElementById("filter-proto").value : "";
  const port = document.getElementById("filter-port") ? document.getElementById("filter-port").value : "";

  let url = `/api/traffic/packets?limit=40`;
  if (ip) url += `&ip=${encodeURIComponent(ip)}`;
  if (proto) url += `&protocol=${encodeURIComponent(proto)}`;
  if (port) url += `&port=${encodeURIComponent(port)}`;

  try {
    const data = await apiFetch(url);
    const tbody = document.getElementById("packets-table-body");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (data.packets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 18px;">No packets matching active filter.</td></tr>`;
      return;
    }

    data.packets.forEach(p => {
      const clsBadge = p.classification === "Malicious" ? "severity-critical" : p.classification === "Suspicious" ? "severity-high" : "severity-low";
      tbody.innerHTML += `
        <tr>
          <td style="font-size: 11px; color: var(--text-dim);">${p.timestamp}</td>
          <td><code>${p.source_ip}</code></td>
          <td>${p.source_port || '-'}</td>
          <td><code>${p.destination_ip}</code></td>
          <td>${p.destination_port || '-'}</td>
          <td><span class="proto-tag">${p.protocol}</span></td>
          <td>${p.packet_size} B</td>
          <td>${p.direction}</td>
          <td><span class="severity-pill ${clsBadge}">${p.classification}</span></td>
        </tr>
      `;
    });
  } catch (err) {
    console.error("Filter packets error:", err);
  }
}

function resetTrafficFilters() {
  if (document.getElementById("filter-ip")) document.getElementById("filter-ip").value = "";
  if (document.getElementById("filter-proto")) document.getElementById("filter-proto").value = "";
  if (document.getElementById("filter-port")) document.getElementById("filter-port").value = "";
  applyTrafficFilters();
}

async function simulateTrafficBatch() {
  try {
    const res = await apiFetch("/api/traffic/simulate?count=30", { method: "POST" });
    alert(`Success: ${res.message}`);
    loadDashboardData();
  } catch (e) {
    alert("Simulation failed: " + e.message);
  }
}

// ================= Datasets =================
async function loadDatasetsData() {
  try {
    const [cicids, unsw] = await Promise.all([
      apiFetch("/api/datasets/cicids2017"),
      apiFetch("/api/datasets/unsw-nb15")
    ]);

    // Preview CICIDS2017
    const cTable = document.getElementById("cicids-preview-table");
    let cHead = `<thead><tr>`;
    cicids.columns.slice(0, 5).forEach(c => cHead += `<th>${c}</th>`);
    cHead += `<th>Label</th></tr></thead><tbody>`;
    cicids.data.forEach(r => {
      cHead += `<tr>`;
      cicids.columns.slice(0, 5).forEach(c => cHead += `<td>${r[c]}</td>`);
      const labelBadge = r.Label === "BENIGN" ? "severity-low" : "severity-critical";
      cHead += `<td><span class="severity-pill ${labelBadge}">${r.Label}</span></td></tr>`;
    });
    cHead += `</tbody>`;
    cTable.innerHTML = cHead;

    // Preview UNSW-NB15
    const uTable = document.getElementById("unsw-preview-table");
    let uHead = `<thead><tr>`;
    ["srcip", "dstip", "proto", "service", "attack_cat"].forEach(c => uHead += `<th>${c}</th>`);
    uHead += `</tr></thead><tbody>`;
    unsw.data.forEach(r => {
      const attackBadge = r.label === 0 ? "severity-low" : "severity-critical";
      uHead += `
        <tr>
          <td><code>${r.srcip}</code></td>
          <td><code>${r.dstip}</code></td>
          <td><span class="proto-tag">${r.proto}</span></td>
          <td>${r.service}</td>
          <td><span class="severity-pill ${attackBadge}">${r.attack_cat}</span></td>
        </tr>
      `;
    });
    uHead += `</tbody>`;
    uTable.innerHTML = uHead;
  } catch (err) {
    console.error("Dataset loader error:", err);
  }
}

async function loadBenchmarkToTelemetry(datasetName) {
  try {
    const res = await apiFetch(`/api/datasets/load-into-telemetry?dataset_name=${datasetName}`, { method: "POST" });
    alert(res.message);
    loadDashboardData();
  } catch (e) {
    alert("Dataset load error: " + e.message);
  }
}

// ================= User Management (Module 1) =================
async function loadUsersList() {
  try {
    const data = await apiFetch("/api/users/");
    const tbody = document.getElementById("users-table-body");
    tbody.innerHTML = "";

    data.users.forEach(u => {
      const statusBadge = u.status === "active" ? "severity-low" : "severity-critical";
      const isAdmin = currentUser.role === "Administrator";
      const toggleText = u.status === "active" ? "Deactivate" : "Activate";

      tbody.innerHTML += `
        <tr>
          <td>#${u.id}</td>
          <td><strong>${u.name}</strong></td>
          <td><code>${u.username}</code></td>
          <td>${u.email}</td>
          <td><span class="proto-tag">${u.role}</span></td>
          <td>${u.team_count} team(s)</td>
          <td><span class="severity-pill ${statusBadge}">${u.status}</span></td>
          <td>
            ${isAdmin ? `<button class="btn btn-secondary" style="font-size: 11px; padding: 4px 8px;" onclick="toggleUserStatus(${u.id})">${toggleText}</button>` : '-'}
          </td>
        </tr>
      `;
    });
  } catch (err) {
    console.error("Users list error:", err);
  }
}

async function toggleUserStatus(userId) {
  try {
    await apiFetch(`/api/users/${userId}/toggle-status`, { method: "PATCH" });
    loadUsersList();
  } catch (e) {
    alert("Status toggle failed: " + e.message);
  }
}

function openAddUserModal() {
  document.getElementById("addUserModal").classList.add("active");
}
function closeAddUserModal() {
  document.getElementById("addUserModal").classList.remove("active");
}

async function submitCreateUser(e) {
  e.preventDefault();
  const payload = {
    name: document.getElementById("new-user-name").value,
    username: document.getElementById("new-user-username").value,
    email: document.getElementById("new-user-email").value,
    password: document.getElementById("new-user-password").value,
    role: document.getElementById("new-user-role").value
  };

  try {
    await apiFetch("/api/users/", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    closeAddUserModal();
    loadUsersList();
    alert("User account created successfully");
  } catch (e) {
    alert("Create user failed: " + e.message);
  }
}

// ================= Team Management (Module 1) =================
async function loadTeamsList() {
  try {
    const data = await apiFetch("/api/teams/");
    const container = document.getElementById("teams-grid");
    container.innerHTML = "";

    const canManage = currentUser.role === "Administrator" || currentUser.role === "Team Lead / Supervisor";

    data.teams.forEach(t => {
      let membersHtml = "";
      if (t.members.length === 0) {
        membersHtml = `<div style="font-size: 12px; color: var(--text-dim); padding: 8px 0;">No personnel currently assigned.</div>`;
      } else {
        t.members.forEach(m => {
          membersHtml += `
            <div style="display: flex; justify-content: space-between; align-items: center; padding: 6px 0; border-bottom: 1px solid rgba(30,41,59,0.5);">
              <div>
                <strong style="font-size: 13px;">${m.name}</strong> 
                <span style="font-size: 11px; color: var(--text-muted);">(${m.role})</span>
              </div>
              ${canManage ? `<button class="btn btn-secondary" style="font-size: 10px; padding: 2px 6px; color: #f87171;" onclick="removeTeamMember(${t.id}, ${m.id})">&times; Remove</button>` : ''}
            </div>
          `;
        });
      }

      container.innerHTML += `
        <div class="card">
          <div class="card-header">
            <div>
              <div class="card-title">🛡️ ${t.team_name}</div>
              <div style="font-size: 11.5px; color: var(--text-muted);">${t.description || "Operational unit"}</div>
            </div>
            ${canManage ? `<button class="btn btn-secondary" style="font-size: 11px; padding: 4px 8px;" onclick="openAddMemberModal(${t.id})">+ Member</button>` : ''}
          </div>
          <div style="margin-top: 10px;">
            <div style="font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: 600; margin-bottom: 6px;">Team Personnel (${t.members.length})</div>
            ${membersHtml}
          </div>
        </div>
      `;
    });
  } catch (err) {
    console.error("Teams list error:", err);
  }
}

function openCreateTeamModal() {
  document.getElementById("addTeamModal").classList.add("active");
}
function closeCreateTeamModal() {
  document.getElementById("addTeamModal").classList.remove("active");
}

async function submitCreateTeam(e) {
  e.preventDefault();
  const payload = {
    team_name: document.getElementById("new-team-name").value,
    description: document.getElementById("new-team-desc").value
  };

  try {
    await apiFetch("/api/teams/", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    closeCreateTeamModal();
    loadTeamsList();
    alert("Security team initialized successfully");
  } catch (e) {
    alert("Create team failed: " + e.message);
  }
}

async function openAddMemberModal(teamId) {
  document.getElementById("target-team-id").value = teamId;
  const select = document.getElementById("select-team-user");
  select.innerHTML = "";

  try {
    const usersData = await apiFetch("/api/users/");
    usersData.users.filter(u => u.status === "active").forEach(u => {
      select.innerHTML += `<option value="${u.id}">${u.name} (${u.role})</option>`;
    });
    document.getElementById("addMemberModal").classList.add("active");
  } catch (e) {
    alert("Could not load users list: " + e.message);
  }
}
function closeAddMemberModal() {
  document.getElementById("addMemberModal").classList.remove("active");
}

async function submitAddMember(e) {
  e.preventDefault();
  const teamId = document.getElementById("target-team-id").value;
  const userId = document.getElementById("select-team-user").value;

  try {
    await apiFetch(`/api/teams/${teamId}/members`, {
      method: "POST",
      body: JSON.stringify({ user_id: parseInt(userId) })
    });
    closeAddMemberModal();
    loadTeamsList();
  } catch (e) {
    alert("Add member failed: " + e.message);
  }
}

async function removeTeamMember(teamId, userId) {
  if (!confirm("Are you sure you want to remove this user from the team?")) return;
  try {
    await apiFetch(`/api/teams/${teamId}/members/${userId}`, { method: "DELETE" });
    loadTeamsList();
  } catch (e) {
    alert("Remove member failed: " + e.message);
  }
}

// ================= Audit Logging (Module 1) =================
async function loadAuditLogs() {
  try {
    const data = await apiFetch(`/api/audit-logs/?limit=50`);
    const tbody = document.getElementById("audit-table-body");
    if (!tbody) return;
    tbody.innerHTML = "";

    data.logs.forEach(l => {
      const stBadge = l.status === "SUCCESS" ? "severity-low" : "severity-critical";
      tbody.innerHTML += `
        <tr>
          <td style="font-size: 11px; color: var(--text-dim);">${l.timestamp}</td>
          <td><strong>${l.actor_name}</strong></td>
          <td><code>${l.action}</code></td>
          <td>${l.target_type || '-'}</td>
          <td>${l.target_id || '-'}</td>
          <td><span class="severity-pill ${stBadge}">${l.status}</span></td>
          <td><code>${l.ip_address}</code></td>
          <td style="font-size: 11.5px; color: var(--text-muted);">${l.details || '-'}</td>
        </tr>
      `;
    });
  } catch (err) {
    console.error("Audit logs error:", err);
  }
}

// ================= Export Report =================
async function exportReport() {
  try {
    const summary = await apiFetch("/api/traffic/summary");
    const protocols = await apiFetch("/api/traffic/protocols");
    const reportData = {
      generated_at: new Date().toISOString(),
      platform: "NetShield AI - Network Intrusion Detection & Threat Intelligence",
      operator: currentUser ? currentUser.username : "anonymous",
      summary: summary,
      protocol_analysis: protocols
    };
    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `netshield_security_report_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  } catch (err) {
    alert("Export failed: " + err.message);
  }
}

// ================= Anomaly Detection Module =================
async function loadAnomalyAnalysis() {
  const body = document.getElementById("anomaly-table-body");
  if (body) body.innerHTML = '<tr><td colspan="8">Analyzing network behavior...</td></tr>';
  try {
    const data = await apiFetch("/api/anomaly/analysis?limit=1000");
    const setText = (id, value) => {
      const el = document.getElementById(id);
      if (el) el.innerText = value;
    };
    setText("anomaly-total", Number(data.total_analyzed || 0).toLocaleString());
    setText("anomaly-count", Number(data.anomaly_count || 0).toLocaleString());
    setText("anomaly-suspicious", Number(data.suspicious_count || 0).toLocaleString());
    setText("anomaly-malicious", Number(data.malicious_count || 0).toLocaleString());
    setText("anomaly-model", `${data.model || "Analysis"} · ${data.message || "Analysis completed on stored telemetry."}`);

    const patterns = document.getElementById("anomaly-patterns");
    if (patterns) {
      patterns.innerHTML = data.patterns && data.patterns.length
        ? data.patterns.map(p => `<span class="severity-pill severity-medium" style="display:inline-block;margin:4px;">${p.pattern}: ${p.count}</span>`).join("")
        : "No notable patterns detected.";
    }
    if (body) {
      body.innerHTML = "";
      if (!data.anomalies || !data.anomalies.length) {
        body.innerHTML = '<tr><td colspan="8">No anomalies detected in the available records.</td></tr>';
      } else {
        data.anomalies.forEach(a => {
          const cls = a.classification === "Malicious" ? "severity-critical" : "severity-medium";
          body.innerHTML += `<tr>
            <td>${a.timestamp}</td><td><code>${a.source_ip}</code></td>
            <td><code>${a.destination_ip}</code></td><td>${a.protocol}</td>
            <td>${a.destination_port || "—"}</td><td>${Number(a.packet_size || 0).toLocaleString()}</td>
            <td><span class="severity-pill ${cls}">${a.classification}</span></td>
            <td style="min-width:240px;">${(a.reasons || []).join("; ")}</td>
          </tr>`;
        });
      }
    }
  } catch (err) {
    if (body) body.innerHTML = `<tr><td colspan="8">Analysis failed: ${err.message}</td></tr>`;
  }
}

// ================= AI Detection Module (CICIDS2017 & UNSW-NB15) =================
let cachedAIPresets = [];

function renderAIDetectionData(data) {
  const m = data.active_model || {};
  const met = m.metrics || {};
  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.innerText = val;
  };

  setTxt("ai-active-model", m.algorithm || "—");
  setTxt("ai-metric-accuracy", `${Number(met.accuracy || 0).toFixed(1)}%`);
  setTxt("ai-metric-precision", `${Number(met.precision || 0).toFixed(1)}%`);
  setTxt("ai-metric-recall", `${Number(met.recall || 0).toFixed(1)}%`);
  setTxt("ai-metric-f1", `${Number(met.f1_score || 0).toFixed(1)}%`);
  setTxt(
    "ai-model-status",
    `Trained on ${String(m.dataset_name || "combined").toUpperCase()} (${m.samples_count || 0} benchmark flows) by ${m.trained_by || "System"}.`
  );

  const clsData = data.classification || {};
  initAIDetectionCharts(clsData.family_distribution || {}, m.feature_importance || []);
  setTxt("ai-class-match-rate", `Match: ${Number(clsData.binary_match_rate || 0).toFixed(1)}% (${clsData.total_records || 0} flows)`);

  const sigEl = document.getElementById("ai-behavior-signals");
  if (sigEl) {
    const sigs = data.behavioral_analysis?.top_signals || [];
    sigEl.innerHTML = sigs.length
      ? sigs.map(s => `<span class="severity-pill severity-medium" style="display:inline-block;margin:4px;">${s.signal}: ${s.count}</span>`).join("")
      : "No behavioral anomalies flagged.";
  }

  const clsBody = document.getElementById("ai-classification-body");
  if (clsBody) {
    const rows = clsData.records || [];
    if (!rows.length) {
      clsBody.innerHTML = '<tr><td colspan="9">No benchmark flows available.</td></tr>';
    } else {
      clsBody.innerHTML = rows.map(r => {
        const vCls = r.verdict === "Attack" ? "severity-critical" : "severity-low";
        const bCls = r.behavior_score >= 55 ? "severity-critical" : r.behavior_score >= 25 ? "severity-medium" : "severity-low";
        return `<tr>
          <td><code>${r.record_ref}</code></td>
          <td><span class="proto-tag">${r.source_dataset}</span></td>
          <td style="font-size:11.5px;"><code>${r.source_ip}</code> → <code>${r.destination_ip}</code></td>
          <td>${r.destination_port} / ${r.protocol}</td>
          <td><strong>${r.true_label}</strong></td>
          <td><strong>${r.predicted_family}</strong> <span style="font-size:11px;color:var(--text-dim);">(${r.family_confidence}%)</span></td>
          <td><span class="severity-pill ${vCls}">${r.verdict}</span></td>
          <td><strong>${r.attack_probability}%</strong></td>
          <td><span class="severity-pill ${bCls}" title="${(r.behavior_signals || []).join("; ")}">${r.behavior_status} (${r.behavior_score})</span></td>
        </tr>`;
      }).join("");
    }
  }

  const histBody = document.getElementById("ai-training-history-body");
  if (histBody) {
    const hist = data.training_history || [];
    histBody.innerHTML = hist.length
      ? hist.map(h => `<tr>
          <td>#${h.id}</td>
          <td><span class="proto-tag">${String(h.dataset_name).toUpperCase()}</span></td>
          <td><strong>${h.algorithm}</strong></td>
          <td>${h.samples_count}</td>
          <td><strong>${h.accuracy}%</strong></td>
          <td>${h.precision_score}%</td>
          <td>${h.recall_score}%</td>
          <td>${h.f1_score}%</td>
          <td>${h.trained_by}</td>
          <td style="font-size:11.5px;color:var(--text-dim);">${h.created_at}</td>
        </tr>`).join("")
      : '<tr><td colspan="10">No model training runs recorded yet.</td></tr>';
  }

  if (Array.isArray(data.workflow_presets) && data.workflow_presets.length) {
    cachedAIPresets = data.workflow_presets;
    const sel = document.getElementById("ai-workflow-preset");
    if (sel) {
      const prev = sel.value;
      sel.innerHTML = '<option value="">-- Select Dataset Preset Flow --</option>';
      cachedAIPresets.forEach((p, idx) => {
        sel.innerHTML += `<option value="${idx}">${p.record_ref} (${p.source_dataset}): ${p.raw_label} [Port ${p.destination_port}]</option>`;
      });
      if (prev !== "") sel.value = prev;
    }
  }
}

async function loadAIDetectionModule() {
  const dataset = document.getElementById("ai-train-dataset")?.value || "combined";
  try {
    const data = await apiFetch(`/api/ai-detection/overview?dataset=${encodeURIComponent(dataset)}`);
    renderAIDetectionData(data);
  } catch (err) {
    const body = document.getElementById("ai-classification-body");
    if (body) body.innerHTML = `<tr><td colspan="9">Failed to load AI Detection module: ${err.message}</td></tr>`;
  }
}

async function trainAIDetectionModel() {
  const btn = document.getElementById("btn-ai-train");
  const dataset_name = document.getElementById("ai-train-dataset")?.value || "combined";
  const algorithm = document.getElementById("ai-train-algorithm")?.value || "random_forest";
  const cv_folds = parseInt(document.getElementById("ai-train-folds")?.value || "4", 10);

  if (btn) {
    btn.disabled = true;
    btn.innerText = "Training...";
  }
  try {
    const res = await apiFetch("/api/ai-detection/train", {
      method: "POST",
      body: JSON.stringify({ dataset_name, algorithm, cv_folds })
    });
    renderAIDetectionData(res);
    showSecurityToast("ML Model Trained", res.message, "Info");
  } catch (err) {
    alert("Model training failed: " + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerText = "⚡ Train Model";
    }
  }
}

function applyAIWorkflowPreset() {
  const val = document.getElementById("ai-workflow-preset")?.value;
  if (val === "" || val === undefined) return;
  const preset = cachedAIPresets[parseInt(val, 10)];
  if (!preset) return;
  document.getElementById("wf-src-ip").value = preset.source_ip;
  document.getElementById("wf-dst-ip").value = preset.destination_ip;
  document.getElementById("wf-dport").value = preset.destination_port;
  document.getElementById("wf-proto").value = preset.protocol === "UDP" ? "UDP" : "TCP";
  document.getElementById("wf-dur").value = preset.duration_ms;
  document.getElementById("wf-fwd-pkts").value = preset.fwd_packets;
  document.getElementById("wf-bwd-pkts").value = preset.bwd_packets;
  document.getElementById("wf-fwd-bytes").value = preset.fwd_bytes;
  document.getElementById("wf-bwd-bytes").value = preset.bwd_bytes;
}

async function submitAIWorkflow(e) {
  e.preventDefault();
  const out = document.getElementById("ai-workflow-result");
  if (out) out.innerHTML = '<div style="color:var(--text-muted);font-size:12.5px;">Executing 4-stage AI detection workflow...</div>';

  const payload = {
    source_ip: document.getElementById("wf-src-ip").value.trim(),
    destination_ip: document.getElementById("wf-dst-ip").value.trim(),
    destination_port: parseInt(document.getElementById("wf-dport").value || "80", 10),
    protocol: document.getElementById("wf-proto").value,
    duration_ms: parseFloat(document.getElementById("wf-dur").value || "1"),
    fwd_packets: parseFloat(document.getElementById("wf-fwd-pkts").value || "1"),
    bwd_packets: parseFloat(document.getElementById("wf-bwd-pkts").value || "0"),
    fwd_bytes: parseFloat(document.getElementById("wf-fwd-bytes").value || "128"),
    bwd_bytes: parseFloat(document.getElementById("wf-bwd-bytes").value || "0"),
    escalate_alert: document.getElementById("wf-escalate").checked
  };

  try {
    const res = await apiFetch("/api/ai-detection/workflow", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    const vCls = res.verdict === "Attack Detected" ? "severity-critical" : "severity-low";
    const stagesHtml = (res.stages || []).map(st => `
      <div style="padding:10px 12px;border:1px solid var(--border-color);border-radius:8px;background:rgba(11,16,29,0.5);">
        <div style="font-size:12px;font-weight:700;color:#a5b4fc;">${st.stage} <span style="color:#f8fafc;">· ${st.status}</span></div>
        <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">${st.detail}</div>
      </div>
    `).join("");
    const alertNote = res.escalated_alert
      ? `<div style="margin-top:8px;font-size:12px;color:#34d399;">✅ Escalated to Alert #${res.escalated_alert.alert_id} (${res.escalated_alert.priority_tier}) · Email: ${res.escalated_alert.email_status}</div>`
      : "";
    if (out) {
      out.innerHTML = `
        <div style="padding:12px;border:1px solid var(--border-light);border-radius:8px;background:rgba(19,25,43,0.7);">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
            <div><strong>Verdict:</strong> <span class="severity-pill ${vCls}">${res.verdict}</span> · Class: <strong>${res.predicted_class}</strong></div>
            <div style="font-size:12.5px;">ML Prob: <strong>${res.attack_probability}%</strong> · AI Risk: <strong>${res.combined_risk_score}/100</strong></div>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;">${stagesHtml}</div>
          ${alertNote}
        </div>
      `;
    }
    if (res.escalated_alert) loadDashboardData();
  } catch (err) {
    if (out) out.innerHTML = `<div style="color:#f87171;">Workflow failed: ${err.message}</div>`;
  }
}

async function runAIBatchTelemetryWorkflow() {
  const out = document.getElementById("ai-workflow-result");
  if (out) out.innerHTML = '<div style="color:var(--text-muted);font-size:12.5px;">Running AI Detection workflow on stored telemetry...</div>';
  try {
    const res = await apiFetch("/api/ai-detection/workflow/batch-telemetry?limit=40", { method: "POST" });
    const rowsHtml = (res.results || []).slice(0, 10).map(r => {
      const vCls = r.verdict === "Attack Detected" ? "severity-critical" : "severity-low";
      return `<tr>
        <td><code>${r.source_ip}</code> → <code>${r.destination_ip}</code></td>
        <td>${r.destination_port} / ${r.protocol}</td>
        <td>${r.stored_label}</td>
        <td><strong>${r.predicted_class}</strong></td>
        <td><span class="severity-pill ${vCls}">${r.verdict}</span></td>
        <td>${r.attack_probability}%</td>
        <td>${r.behavior_status}</td>
      </tr>`;
    }).join("");
    if (out) {
      out.innerHTML = `
        <div style="padding:12px;border:1px solid var(--border-light);border-radius:8px;background:rgba(19,25,43,0.7);">
          <div style="margin-bottom:8px;font-size:12.5px;"><strong>Batch Telemetry Workflow (${res.model}):</strong> Processed <strong>${res.total_processed}</strong> packets · Attacks Detected: <strong>${res.attacks_detected}</strong> · Benign: <strong>${res.benign_detected}</strong></div>
          <div class="data-table-wrapper"><table class="data-table"><thead><tr><th>Flow</th><th>Port/Proto</th><th>Stored Label</th><th>Predicted Class</th><th>Verdict</th><th>Attack Prob.</th><th>Behavior</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>
        </div>
      `;
    }
  } catch (err) {
    if (out) out.innerHTML = `<div style="color:#f87171;">Batch telemetry workflow failed: ${err.message}</div>`;
  }
}
