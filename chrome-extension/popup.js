const API_BASE = "http://127.0.0.1:8000";

const authView = document.getElementById("auth-view");
const mainView = document.getElementById("main-view");
const rolePill = document.getElementById("role-pill");
const authError = document.getElementById("auth-error");
const userNameEl = document.getElementById("user-name");
const modeCaptionEl = document.getElementById("mode-caption");
const scanStatus = document.getElementById("scan-status");
const resultBox = document.getElementById("result-box");

function sendRuntime(msg, cb) {
  chrome.runtime.sendMessage(msg, (resp) => {
    if (chrome.runtime.lastError) {
      if (cb) cb({ ok: false, error: chrome.runtime.lastError.message });
      return;
    }
    if (cb) cb(resp);
  });
}

function sendTab(tabId, msg, cb) {
  chrome.tabs.sendMessage(tabId, msg, (resp) => {
    if (chrome.runtime.lastError) {
      if (cb) cb(null);
      return;
    }
    if (cb) cb(resp);
  });
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function badgeCls(classification) {
  const c = (classification || "").toUpperCase();
  if (["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(c)) return "badge-danger";
  if (["SUSPICIOUS", "MEDIUM"].includes(c)) return "badge-warn";
  return "badge-safe";
}

function renderResult(data) {
  if (!data) {
    resultBox.classList.add("hidden");
    return;
  }
  resultBox.classList.remove("hidden");

  if (data.detail_mode !== "enterprise") {
    resultBox.classList.remove("enterprise");
    resultBox.innerHTML = `
      <div class="res-header">
        <span class="badge ${badgeCls(data.classification)}">${esc(data.classification)}</span>
        <span class="mono">Risk ${esc(data.risk_score_100)} / 100</span>
      </div>
      <div class="mono" style="margin-bottom:6px;">${esc(data.target)}</div>
      <div>${esc(data.advisory || data.summary)}</div>
    `;
    return;
  }

  resultBox.classList.add("enterprise");
  const reasonsHtml = (data.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
  const mitre = data.mitre_attck || {};
  const ti = data.threat_intel || {};
  const dom = ti.domain_info || (ti.domains && ti.domains[0]) || null;

  resultBox.innerHTML = `
    <div class="res-header">
      <span class="badge ${badgeCls(data.classification)}">${esc(data.classification)} • ENTERPRISE</span>
      <span class="mono">Risk ${esc(data.risk_score_100)}/100 ${data.confidence_pct ? `(${esc(data.confidence_pct)}%)` : ""}</span>
    </div>
    <div class="mono" style="margin-bottom:6px;">Target: ${esc(data.target)}</div>
    ${data.advisory ? `<div style="margin-bottom:6px;">${esc(data.advisory)}</div>` : ""}
    ${reasonsHtml ? `<div class="detail-block"><div class="detail-title">AI Detection Signals</div><ul class="reasons">${reasonsHtml}</ul></div>` : ""}
    ${mitre.technique_id ? `<div class="detail-block"><div class="detail-title">MITRE ATT&amp;CK</div><div>${esc(mitre.tactic_id)} ${esc(mitre.tactic)} &rarr; ${esc(mitre.technique_id)} ${esc(mitre.technique)}</div></div>` : ""}
    ${ti.highest_reputation || dom ? `<div class="detail-block"><div class="detail-title">Threat Intelligence</div><div>Reputation: <strong>${esc(ti.highest_reputation || dom?.reputation || "neutral")}</strong></div>${dom?.whois ? `<div class="mono">Domain: ${esc(dom.indicator)} • Age ~${esc(dom.whois.estimated_age_days)}d</div>` : ""}</div>` : ""}
    ${data.hashes?.sha256 ? `<div class="detail-block"><div class="detail-title">Static Malware Telemetry</div><div>Type: ${esc(data.detected_type || data.extension)} • Entropy: ${esc(data.entropy)} • YARA: ${(data.yara_matches || []).length}</div><div class="mono">SHA256: ${esc(data.hashes.sha256)}</div></div>` : ""}
    <div class="row-gap" style="margin-top:8px;">
      <button id="popup-escalate-btn" class="btn btn-primary" style="flex:1;">Escalate to SOC</button>
      <a class="btn btn-secondary" style="flex:1;text-align:center;text-decoration:none;" href="http://localhost:5173/enterprise/incidents" target="_blank">SOC Console</a>
    </div>
  `;

  document.getElementById("popup-escalate-btn")?.addEventListener("click", () => {
    scanStatus.textContent = "Escalating to Enterprise SOC...";
    sendRuntime(
      {
        type: "AISOC_ESCALATE",
        payload: {
          target_type: data.target_type || "website",
          target: data.target || "",
          severity: data.risk_score_100 >= 80 ? "CRITICAL" : "HIGH",
          summary: (data.reasons || []).slice(0, 2).join("; "),
        },
      },
      (resp) => {
        if (resp?.ok) {
          scanStatus.textContent = `Escalated Alert #${resp.result.alert_id} -> Incidents: ${(resp.result.correlated_incidents || []).join(", ") || "Queued"}`;
        } else {
          scanStatus.textContent = `Error: ${resp?.error || "Failed"}`;
        }
      }
    );
  });
}

async function syncState() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  sendRuntime({ type: "AISOC_STATE", tabId: tab?.id }, (state) => {
    if (!state?.token || !state.user) {
      authView.classList.remove("hidden");
      mainView.classList.add("hidden");
      rolePill.textContent = "Signed Out";
      rolePill.className = "pill pill-muted";
      return;
    }

    authView.classList.add("hidden");
    mainView.classList.remove("hidden");
    userNameEl.textContent = state.user.full_name;
    if (state.isEnterprise) {
      rolePill.textContent = state.user.role;
      rolePill.className = "pill pill-enterprise";
      modeCaptionEl.textContent = "Enterprise Detail Mode (Threat Intel, MITRE, IOCs, Escalation)";
    } else {
      rolePill.textContent = state.user.role;
      rolePill.className = "pill pill-personal";
      modeCaptionEl.textContent = "Personal Mode (Clean Safety Summary)";
    }
    const activeHttpUrl = tab?.url && /^https?:/i.test(tab.url) ? tab.url : state.tabLastUrl;
    if (activeHttpUrl) {
      document.getElementById("url-input").value = activeHttpUrl;
    }
    if (state.lastScan) {
      renderResult(state.lastScan);
    }
  });
}

document.getElementById("login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  authError.classList.add("hidden");
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value;
  sendRuntime({ type: "AISOC_LOGIN", email, password }, (resp) => {
    if (!resp?.ok) {
      authError.textContent = resp?.error || "Login failed";
      authError.classList.remove("hidden");
      return;
    }
    syncState();
  });
});

document.querySelectorAll(".demo-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("login-email").value = btn.dataset.email;
    document.getElementById("login-password").value = btn.dataset.pass;
    document.getElementById("login-form").requestSubmit();
  });
});

document.getElementById("logout-btn").addEventListener("click", () => {
  sendRuntime({ type: "AISOC_LOGOUT" }, () => {
    resultBox.classList.add("hidden");
    syncState();
  });
});

document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    tabBtn.classList.add("active");
    const target = tabBtn.dataset.tab;
    ["website", "files", "gmail"].forEach((name) => {
      document.getElementById(`tab-${name}`).classList.toggle("hidden", name !== target);
    });
  });
});

document.getElementById("scan-current-tab-btn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  sendRuntime({ type: "AISOC_STATE", tabId: tab?.id }, (state) => {
    const candidate =
      tab?.url && /^https?:/i.test(tab.url)
        ? tab.url
        : state?.tabLastUrl || document.getElementById("url-input").value.trim();
    if (!candidate) {
      scanStatus.textContent = "No http(s) URL on this tab. Enter a URL below or click Test Sample Phishing URL.";
      return;
    }
    document.getElementById("url-input").value = candidate;
    scanStatus.textContent = "Analyzing active website...";
    sendRuntime({ type: "AISOC_INSPECT_URL", url: candidate, tabId: tab?.id }, (resp) => {
      scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
      if (resp?.ok) renderResult(resp.result);
    });
  });
});

document.getElementById("test-sample-url-btn").addEventListener("click", () => {
  const sampleUrl = "http://secure-login-example.xyz/verify/account";
  document.getElementById("url-input").value = sampleUrl;
  scanStatus.textContent = "Analyzing sample phishing URL...";
  sendRuntime({ type: "AISOC_INSPECT_URL", url: sampleUrl }, (resp) => {
    scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
    if (resp?.ok) renderResult(resp.result);
  });
});

document.getElementById("scan-url-btn").addEventListener("click", () => {
  const url = document.getElementById("url-input").value.trim();
  if (!url) return;
  scanStatus.textContent = "Analyzing URL...";
  sendRuntime({ type: "AISOC_INSPECT_URL", url }, (resp) => {
    scanStatus.textContent = resp?.ok ? "Scan complete." : resp?.error || "Error";
    if (resp?.ok) renderResult(resp.result);
  });
});

document.getElementById("scan-file-btn").addEventListener("click", async () => {
  const fileEl = document.getElementById("file-input");
  const file = fileEl.files?.[0];
  if (!file) {
    scanStatus.textContent = "Select a file first.";
    return;
  }
  scanStatus.textContent = `Scanning ${file.name}...`;
  const data = await chrome.storage.local.get(["aisoc_token"]);
  if (data.aisoc_token) {
    const fd = new FormData();
    fd.append("file", file);
    try {
      const resp = await fetch(`${API_BASE}/api/extension/inspect-file`, {
        method: "POST",
        headers: { Authorization: `Bearer ${data.aisoc_token}` },
        body: fd,
      });
      const res = await resp.json();
      if (!resp.ok) throw new Error(res.detail || "Scan failed");
      await chrome.storage.local.set({ aisoc_last_scan: res });
      scanStatus.textContent = "Static file scan complete.";
      renderResult(res);
      return;
    } catch {
      // Fallback to local static file inspection below
    }
  }
  sendRuntime(
    {
      type: "AISOC_INSPECT_DOWNLOAD",
      payload: { filename: file.name, url: "", mime_type: file.type || "", file_size: file.size || 0 },
    },
    (resp) => {
      scanStatus.textContent = resp?.ok ? "Static file scan complete." : resp?.error || "Error";
      if (resp?.ok) renderResult(resp.result);
    }
  );
});

document.getElementById("scan-open-gmail-btn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url?.includes("mail.google.com")) {
    scanStatus.textContent = "Open mail.google.com in the active tab, or paste email content below.";
    return;
  }
  sendTab(tab.id, { type: "AISOC_EXTRACT_GMAIL" }, (extResp) => {
    if (!extResp?.ok || !extResp.email) {
      scanStatus.textContent = "Open an email thread in Gmail first.";
      return;
    }
    scanStatus.textContent = "Analyzing open Gmail thread...";
    sendRuntime({ type: "AISOC_INSPECT_GMAIL", payload: extResp.email, tabId: tab.id }, (resp) => {
      scanStatus.textContent = resp?.ok ? "Gmail analysis complete." : resp?.error || "Error";
      if (resp?.ok) renderResult(resp.result);
    });
  });
});

document.getElementById("scan-gmail-text-btn").addEventListener("click", () => {
  const sender = document.getElementById("gmail-sender").value.trim();
  const subject = document.getElementById("gmail-subject").value.trim();
  const body = document.getElementById("gmail-body").value.trim();
  if (!body && !subject) return;
  scanStatus.textContent = "Analyzing email message...";
  sendRuntime({ type: "AISOC_INSPECT_GMAIL", payload: { sender, subject, body } }, (resp) => {
    scanStatus.textContent = resp?.ok ? "Email scan complete." : resp?.error || "Error";
    if (resp?.ok) renderResult(resp.result);
  });
});

syncState();
