const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const ENTERPRISE_ROLES = new Set(["SUPER_ADMIN", "ORGANIZATION_ADMIN", "SECURITY_ANALYST"]);

const SUSPICIOUS_TLDS = new Set([
  "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "zip", "buzz", "icu", "cam"
]);
const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "verify", "secure", "account", "update", "confirm", "banking",
  "wallet", "password", "credential", "sso", "auth", "suspended", "unlock", "paypa1",
  "micros0ft", "g00gle", "malware", "phish", "exploit", "ransomware", "trojan", "virus",
  "keylogger", "spyware", "botnet", "dropper"
];
const KNOWN_MALICIOUS_DOMAINS = new Set([
  "malware.wicar.org", "wicar.org", "eicar.org", "testsafebrowsing.appspot.com",
  "secure-login-example.xyz", "paypa1-verify-account.top"
]);
const HIGH_RISK_EXT_RE = /\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|msi|iso|img|lnk|apk|docm|xlsm|pptm)(\?|$)/i;

const tabLastUrl = new Map();
const bypassUrls = new Map();

function isBypassed(url) {
  const exp = bypassUrls.get(url);
  if (!exp) return false;
  if (Date.now() > exp) {
    bypassUrls.delete(url);
    return false;
  }
  return true;
}

async function getAuthState() {
  const data = await chrome.storage.local.get(["aisoc_token", "aisoc_user", "aisoc_api_base"]);
  return {
    token: data.aisoc_token || null,
    user: data.aisoc_user || null,
    apiBase: data.aisoc_api_base || DEFAULT_API_BASE,
  };
}

function isEnterpriseRole(user) {
  return Boolean(user && ENTERPRISE_ROLES.has(user.role));
}

function isDangerousResult(result) {
  if (!result) return false;
  const cls = (result.classification || "").toUpperCase();
  const score = Number(result.risk_score_100 ?? 0);
  return !["SAFE", "CLEAN", "LEGITIMATE", "NORMAL"].includes(cls) || score >= 35;
}

function localInspectUrl(rawUrl, detailMode = "normal") {
  let score = 0;
  const reasons = [];
  let hostname = "";
  let scheme = "";
  try {
    const parsed = new URL(rawUrl);
    hostname = (parsed.hostname || "").toLowerCase();
    scheme = parsed.protocol;
    if (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1") {
      return detailMode === "enterprise"
        ? {
            detail_mode: "enterprise",
            target_type: "website",
            target: rawUrl,
            classification: "SAFE",
            risk_score_100: 0,
            confidence_pct: 99,
            advisory: "Local loopback development address.",
            reasons: ["Localhost loopback address"],
            mitre_attck: {},
            threat_intel: { highest_reputation: "benign", domain_info: null },
          }
        : {
            detail_mode: "normal",
            target_type: "website",
            target: rawUrl,
            classification: "SAFE",
            risk_score_100: 0,
            summary: "Website classified as SAFE (0/100).",
            advisory: "Local development URL — safe.",
          };
    }
    const full = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
    const tld = hostname.includes(".") ? hostname.split(".").pop() : "";

    if (KNOWN_MALICIOUS_DOMAINS.has(hostname)) {
      score = Math.max(score, 92);
      reasons.unshift(`Matched malicious threat-intelligence domain (${hostname})`);
    }
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 28;
      reasons.push(`High-risk top-level domain (.${tld})`);
    }
    const kwHits = SUSPICIOUS_KEYWORDS.filter((k) => full.includes(k));
    if (kwHits.length >= 2) {
      score += 32;
      reasons.push(`Multiple credential/phishing keywords (${kwHits.slice(0, 4).join(", ")})`);
    } else if (kwHits.length === 1) {
      score += 14;
      reasons.push(`Sensitive keyword in URL (${kwHits[0]})`);
    }
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
      score += 30;
      reasons.push("Raw IP address used instead of domain name");
    }
    if (rawUrl.includes("@") || hostname.includes("xn--")) {
      score += 26;
      reasons.push("Deceptive URL obfuscation (@ or Punycode)");
    }
    if (/(paypa1|micros0ft|g00gle|secure-login-example|verify-account)/i.test(hostname)) {
      score += 36;
      reasons.push("Possible brand impersonation / phishing domain");
    }
    if (scheme === "http:" && hostname !== "localhost" && hostname !== "127.0.0.1") {
      score += 14;
      reasons.push("Unencrypted HTTP connection");
    }
    if (/(?:github\.com|google\.com|microsoft\.com|apple\.com|wikipedia\.org)$/i.test(hostname)) {
      score = Math.max(0, score - 25);
    }
  } catch {
    score = 20;
    reasons.push("Malformed URL");
  }

  score = Math.min(100, Math.max(0, score));
  const classification = score >= 65 ? "MALICIOUS" : score >= 35 ? "SUSPICIOUS" : "SAFE";
  const advisory =
    classification === "MALICIOUS"
      ? "Dangerous website detected. Do not enter passwords, OTPs, or financial details."
      : classification === "SUSPICIOUS"
        ? "This link looks suspicious. Verify the website before continuing."
        : "Website passed AI-SOC URL safety checks.";

  if (detailMode !== "enterprise") {
    return {
      detail_mode: "normal",
      target_type: "website",
      target: rawUrl,
      classification,
      risk_score_100: score,
      summary: `Website classified as ${classification} (${score}/100).`,
      advisory,
    };
  }

  return {
    detail_mode: "enterprise",
    target_type: "website",
    target: rawUrl,
    classification,
    risk_score_100: score,
    confidence_pct: Math.min(98, 68 + Math.round(score * 0.28)),
    advisory,
    reasons: reasons.length ? reasons : ["No malicious URL heuristics matched"],
    mitre_attck:
      score >= 35
        ? {
            tactic_id: "TA0006",
            tactic: "Credential Access",
            technique_id: "T1056",
            technique: "Input Capture",
            sub_technique_id: "T1056.003",
          }
        : {},
    threat_intel: {
      highest_reputation: score >= 65 ? "malicious" : score >= 35 ? "suspicious" : "benign",
      domain_info: hostname ? { indicator: hostname, reputation: score >= 65 ? "malicious" : "neutral", threat_type: score >= 65 ? "phishing" : "none" } : null,
    },
  };
}

function localInspectDownload(payload, detailMode = "normal") {
  const urlEval = payload.url ? localInspectUrl(payload.url, detailMode) : { risk_score_100: 0, reasons: [] };
  let score = Number(urlEval.risk_score_100 || 0);
  const reasons = [...(urlEval.reasons || [])];
  const filename = payload.filename || "download";

  if (/\.(pdf|doc|docx|jpg|png|txt)\.(exe|scr|bat|ps1|js|vbs)$/i.test(filename)) {
    score = Math.min(100, score + 50);
    reasons.push(`Deceptive double extension detected (${filename})`);
  } else if (HIGH_RISK_EXT_RE.test(filename)) {
    score = Math.min(100, Math.max(score + 35, 65));
    reasons.push("High-risk executable or script file type");
  }

  const classification = score >= 65 ? "MALICIOUS" : score >= 35 ? "SUSPICIOUS" : "CLEAN";
  const advisory =
    classification === "CLEAN"
      ? "File download appears safe."
      : "Dangerous file download blocked/flagged. Do not open or run this file.";

  if (detailMode !== "enterprise") {
    return {
      detail_mode: "normal",
      target_type: "file",
      target: filename,
      classification,
      risk_score_100: score,
      summary: `File '${filename}' classified as ${classification} (${score}/100).`,
      advisory,
    };
  }

  return {
    detail_mode: "enterprise",
    target_type: "file",
    target: filename,
    classification,
    risk_score_100: score,
    reasons: reasons.length ? reasons : ["Static filename/origin checks passed"],
    advisory,
    mitre_attck:
      score >= 35
        ? { tactic_id: "TA0002", tactic: "Execution", technique_id: "T1204", technique: "User Execution", sub_technique_id: "T1204.002" }
        : {},
    threat_intel: { highest_reputation: score >= 65 ? "malicious" : "neutral" },
  };
}

function localInspectGmail(payload, detailMode = "normal") {
  const combined = `${payload.sender || ""}\n${payload.subject || ""}\n${payload.body || ""}`.toLowerCase();
  let score = 0;
  const reasons = [];
  if (/\b(urgent|immediately|suspended|24 hours|action required)\b/i.test(combined)) {
    score += 32;
    reasons.push("Urgent scare/deadline phishing language");
  }
  if (/\b(verify your account|confirm your details|unauthorized login|reset password)\b/i.test(combined)) {
    score += 28;
    reasons.push("Credential verification lure in message");
  }
  const urls = `${payload.subject || ""} ${payload.body || ""}`.match(/https?:\/\/[^\s"'<>()]+/gi) || [];
  if (urls.some((u) => localInspectUrl(u, "normal").risk_score_100 >= 40)) {
    score += 32;
    reasons.push("Contains suspicious/malicious embedded link");
  }
  score = Math.min(100, score);
  const classification = score >= 60 ? "PHISHING" : score >= 30 ? "SUSPICIOUS" : "LEGITIMATE";
  const advisory =
    classification === "LEGITIMATE"
      ? "No obvious phishing indicators detected in this email."
      : "Phishing email warning! Do not click links or share credentials.";

  if (detailMode !== "enterprise") {
    return {
      detail_mode: "normal",
      target_type: "gmail",
      target: payload.subject || payload.sender || "Gmail Message",
      classification,
      risk_score_100: score,
      summary: `Email classified as ${classification} (${score}/100).`,
      advisory,
    };
  }

  return {
    detail_mode: "enterprise",
    target_type: "gmail",
    target: payload.subject || payload.sender || "Gmail Message",
    classification,
    risk_score_100: score,
    reasons: reasons.length ? reasons : ["No phishing patterns detected"],
    extracted_urls: urls,
    advisory,
    mitre_attck:
      score >= 30
        ? { tactic_id: "TA0001", tactic: "Initial Access", technique_id: "T1566", technique: "Phishing", sub_technique_id: "T1566.002" }
        : {},
    threat_intel: { highest_reputation: score >= 60 ? "malicious" : "neutral" },
  };
}

async function apiCall(path, options = {}) {
  const { token, apiBase } = await getAuthState();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1800);
  try {
    const resp = await fetch(`${apiBase}${path}`, { ...options, headers, signal: controller.signal });
    if (!resp.ok) {
      let msg = `API error (${resp.status})`;
      try {
        const body = await resp.json();
        if (body?.detail) msg = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      } catch {
        // ignore
      }
      throw new Error(msg);
    }
    return resp.json();
  } finally {
    clearTimeout(timer);
  }
}

function updateActionBadge(result) {
  if (!result) return;
  const cls = (result.classification || "").toUpperCase();
  const score = String(result.risk_score_100 ?? "");
  let color = "#059669";
  if (["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(cls)) {
    color = "#e11d48";
  } else if (["SUSPICIOUS", "MEDIUM"].includes(cls)) {
    color = "#d97706";
  }
  try {
    chrome.action.setBadgeText({ text: score }, () => { void chrome.runtime.lastError; });
    chrome.action.setBadgeBackgroundColor({ color }, () => { void chrome.runtime.lastError; });
  } catch {
    // ignore
  }
}

function showBrowserNotification(result) {
  if (!result) return;
  const isEnterprise = result.detail_mode === "enterprise";
  const cls = result.classification || "INFO";
  const score = result.risk_score_100 ?? 0;

  let message = result.advisory || result.summary || `Risk Score: ${score}/100`;
  if (isEnterprise) {
    const mitre = result.mitre_attck?.technique_id ? ` | MITRE ${result.mitre_attck.technique_id}` : "";
    const rep = result.threat_intel?.highest_reputation ? ` | TI: ${result.threat_intel.highest_reputation}` : "";
    const topReason = (result.reasons || [])[0] || "";
    message = `Score ${score}/100${mitre}${rep}. ${topReason}`;
  }

  try {
    chrome.notifications.create(
      `aisoc-${Date.now()}`,
      {
        type: "basic",
        iconUrl: chrome.runtime.getURL("icons/icon128.png"),
        title: `AI-SOC [${cls}] — ${result.target || "Security Scan"}`,
        message: message.slice(0, 220),
        priority: score >= 65 ? 2 : 1,
      },
      () => {
        void chrome.runtime.lastError;
      }
    );
  } catch {
    // ignore
  }
}

async function setLastScan(result) {
  await chrome.storage.local.set({ aisoc_last_scan: result });
  updateActionBadge(result);
}

async function pushOverlayToTab(tabId, result) {
  try {
    if (!tabId) {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      tabId = tab?.id;
    }
    if (!tabId) return false;
    return await new Promise((resolve) => {
      try {
        chrome.tabs.sendMessage(tabId, { type: "AISOC_SHOW_RESULT", payload: result }, () => {
          if (chrome.runtime.lastError) {
            resolve(false);
          } else {
            resolve(true);
          }
        });
      } catch {
        resolve(false);
      }
    });
  } catch {
    return false;
  }
}

function safeRedirectToWarning(tabId, result) {
  if (!tabId) return;
  tabLastUrl.delete(tabId);
  chrome.storage.local.set({ aisoc_warning_scan: result }, () => {
    void chrome.runtime.lastError;
    try {
      chrome.tabs.update(tabId, { url: chrome.runtime.getURL("warning.html") }, () => {
        void chrome.runtime.lastError;
      });
    } catch {
      // ignore
    }
  });
}

async function evaluateUrlSmart(url) {
  const { token, user } = await getAuthState();
  const detailMode = isEnterpriseRole(user) ? "enterprise" : "normal";
  if (token) {
    try {
      return await apiCall("/api/extension/inspect-url", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
    } catch {
      // Fallback to local engine if backend unreachable or token expired
    }
  }
  return localInspectUrl(url, detailMode);
}

async function evaluateDownloadSmart(payload) {
  const { token, user } = await getAuthState();
  const detailMode = isEnterpriseRole(user) ? "enterprise" : "normal";
  if (token) {
    try {
      return await apiCall("/api/extension/inspect-download", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    } catch {
      // Fallback
    }
  }
  return localInspectDownload(payload, detailMode);
}

async function evaluateGmailSmart(payload) {
  const { token, user } = await getAuthState();
  const detailMode = isEnterpriseRole(user) ? "enterprise" : "normal";
  if (token) {
    try {
      return await apiCall("/api/extension/inspect-gmail", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    } catch {
      // Fallback
    }
  }
  return localInspectGmail(payload, detailMode);
}

async function inspectUrl(url, notifyTabId = null) {
  const result = await evaluateUrlSmart(url);
  await setLastScan(result);
  if (notifyTabId !== null) {
    const delivered = await pushOverlayToTab(notifyTabId, result);
    if (!delivered && isDangerousResult(result)) {
      if (!isBypassed(url)) {
        safeRedirectToWarning(notifyTabId, result);
      }
      showBrowserNotification(result);
    }
  } else if (isDangerousResult(result)) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectGmail(payload, notifyTabId = null) {
  const result = await evaluateGmailSmart(payload);
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered && isDangerousResult(result)) {
    showBrowserNotification(result);
  }
  return result;
}

async function inspectDownload(downloadItem, notifyTabId = null) {
  const filename = (downloadItem.filename || downloadItem.url || "download.bin").split(/[\\/]/).pop();
  const result = await evaluateDownloadSmart({
    filename,
    url: downloadItem.finalUrl || downloadItem.url || "",
    mime_type: downloadItem.mime || "",
    file_size: downloadItem.fileSize || 0,
  });
  await setLastScan(result);
  const delivered = await pushOverlayToTab(notifyTabId, result);
  if (!delivered && isDangerousResult(result)) {
    showBrowserNotification(result);
  }
  return result;
}

function registerContextMenus() {
  try {
    chrome.contextMenus.removeAll(() => {
      void chrome.runtime.lastError;
      chrome.contextMenus.create(
        {
          id: "aisoc-scan-link",
          title: "Scan Link with AI-SOC",
          contexts: ["link"],
        },
        () => { void chrome.runtime.lastError; }
      );
      chrome.contextMenus.create(
        {
          id: "aisoc-scan-page",
          title: "Scan Current Website with AI-SOC",
          contexts: ["page"],
        },
        () => { void chrome.runtime.lastError; }
      );
    });
  } catch {
    // ignore
  }
}

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenus();
});

chrome.runtime.onStartup.addListener(() => {
  registerContextMenus();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabLastUrl.delete(tabId);
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const targetUrl = info.linkUrl || info.pageUrl || tab?.url;
  if (targetUrl && /^https?:/i.test(targetUrl)) {
    inspectUrl(targetUrl, tab?.id).catch(() => {});
  }
});

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  inspectDownload(downloadItem).catch(() => {});
});

// Auto-inspect every website visited in browser (shows Center Glass if dangerous, Bottom Toast if safe; redirects chrome-error:// to warning.html)
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const rawUrl = changeInfo.url || tab.url || "";
  if (rawUrl.startsWith("chrome-extension://") || rawUrl.startsWith("chrome://")) return;
  const isErrorPage = rawUrl.startsWith("chrome-error://");
  const candidateUrl = isErrorPage ? tabLastUrl.get(tabId) || "" : rawUrl;
  if (!candidateUrl || !/^https?:/i.test(candidateUrl)) return;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(candidateUrl)) return;

  const isNewUrl = Boolean(changeInfo.url && tabLastUrl.get(tabId) !== changeInfo.url);
  const isLoaded = changeInfo.status === "complete";
  if (!isNewUrl && !isLoaded) return;

  tabLastUrl.set(tabId, candidateUrl);
  try {
    const res = await inspectUrl(candidateUrl, isLoaded || isErrorPage ? tabId : null);
    if (isNewUrl && Number(res?.risk_score_100 ?? 0) >= 60 && !isBypassed(candidateUrl)) {
      safeRedirectToWarning(tabId, res);
    }
  } catch {
    // ignore
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "AISOC_LOGIN") {
        const res = await apiCall("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ email: msg.email, password: msg.password }),
        });
        await chrome.storage.local.set({
          aisoc_token: res.access_token,
          aisoc_user: res.user,
        });
        sendResponse({ ok: true, user: res.user, isEnterprise: isEnterpriseRole(res.user) });
      } else if (msg.type === "AISOC_LOGOUT") {
        await chrome.storage.local.remove(["aisoc_token", "aisoc_user", "aisoc_last_scan"]);
        chrome.action.setBadgeText({ text: "" });
        sendResponse({ ok: true });
      } else if (msg.type === "AISOC_STATE") {
        const state = await getAuthState();
        const extra = await chrome.storage.local.get(["aisoc_last_scan"]);
        sendResponse({
          ok: true,
          token: Boolean(state.token),
          user: state.user,
          isEnterprise: isEnterpriseRole(state.user),
          apiBase: state.apiBase,
          lastScan: extra.aisoc_last_scan || null,
          tabLastUrl: msg.tabId ? tabLastUrl.get(msg.tabId) || null : null,
        });
      } else if (msg.type === "AISOC_CHECK_LINK_BEFORE_NAV") {
        const result = msg.isFile
          ? await evaluateDownloadSmart({
              filename: msg.filename || "download",
              url: msg.url,
              mime_type: "",
              file_size: 0,
            })
          : await evaluateUrlSmart(msg.url);
        await setLastScan(result);
        sendResponse({
          ok: true,
          result,
          dangerous: isDangerousResult(result),
        });
      } else if (msg.type === "AISOC_INSPECT_URL") {
        const res = await inspectUrl(msg.url, sender?.tab?.id || msg.tabId || null);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_INSPECT_GMAIL") {
        const res = await inspectGmail(msg.payload, sender?.tab?.id || msg.tabId || null);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_INSPECT_DOWNLOAD") {
        const res = await inspectDownload(msg.payload, sender?.tab?.id || msg.tabId || null);
        sendResponse({ ok: true, result: res });
      } else if (msg.type === "AISOC_ALLOW_BYPASS") {
        if (msg.url) {
          bypassUrls.set(msg.url, Date.now() + 20000);
        }
        sendResponse({ ok: true });
      } else if (msg.type === "AISOC_ESCALATE") {
        const res = await apiCall("/api/extension/escalate", {
          method: "POST",
          body: JSON.stringify(msg.payload),
        });
        sendResponse({ ok: true, result: res });
      } else {
        sendResponse({ ok: false, error: "Unknown message type" });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || "Extension error" });
    }
  })();
  return true;
});
