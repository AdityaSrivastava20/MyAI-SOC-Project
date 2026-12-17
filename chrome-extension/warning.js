(() => {
  const root = document.getElementById("aisoc-overlay-root");

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function isHighDanger(classification, score) {
    const c = (classification || "").toUpperCase();
    return ["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(c) || Number(score ?? 0) >= 60;
  }

  function badgeClass(classification, score) {
    return isHighDanger(classification, score) ? "aisoc-badge-danger" : "aisoc-badge-warn";
  }

  function goBackSafely() {
    if (window.history.length > 2) {
      window.history.go(-2);
    } else if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.replace("http://localhost:5173/");
    }
  }

  function proceedAnyway(targetUrl) {
    if (!targetUrl || !/^https?:/i.test(targetUrl)) return;
    chrome.runtime.sendMessage({ type: "AISOC_ALLOW_BYPASS", url: targetUrl }, () => {
      void chrome.runtime.lastError;
      window.location.replace(targetUrl);
    });
  }

  function render(data) {
    if (!data) {
      root.innerHTML = `
        <div class="aisoc-glass-card">
          <div class="aisoc-danger-headline">AI-SOC Protection Active</div>
          <div class="aisoc-advisory">No active warning payload found.</div>
          <div class="aisoc-actions">
            <button class="aisoc-btn aisoc-btn-primary" id="aisoc-back-btn">Go Back Safely</button>
          </div>
        </div>
      `;
      document.getElementById("aisoc-back-btn")?.addEventListener("click", goBackSafely);
      return;
    }

    const score = Number(data.risk_score_100 ?? 0);
    const high = isHighDanger(data.classification, score);
    const isEnterprise = data.detail_mode === "enterprise";
    const targetUrl = data.target || "";

    if (!isEnterprise) {
      const kindWord = data.target_type === "gmail" ? "Phishing Email" : data.target_type === "file" ? "Dangerous File" : "Dangerous Website";
      const headline = high ? `Warning: ${kindWord} Blocked!` : `Caution: Suspicious ${data.target_type || "Website"}`;
      root.innerHTML = `
        <div class="aisoc-glass-card ${high ? "" : "aisoc-warn-theme"}">
          <div class="aisoc-header">
            <div class="aisoc-brand-wrap">
              <div class="aisoc-shield-icon ${high ? "aisoc-shield-danger" : "aisoc-shield-warn"}">&#9888;</div>
              <div>
                <div class="aisoc-brand" style="color:${high ? "#fda4af" : "#fcd34d"};">AI-SOC Personal Shield</div>
                <div class="aisoc-subbrand">Normal User Safety Alert</div>
              </div>
            </div>
          </div>

          <div class="aisoc-danger-headline">${esc(headline)}</div>

          <div class="aisoc-row">
            <span class="aisoc-badge ${badgeClass(data.classification, score)}">${esc(data.classification)}</span>
            <span class="aisoc-score">Risk ${esc(score)} / 100</span>
          </div>

          <div class="aisoc-meter-track">
            <div class="aisoc-meter-fill ${high ? "aisoc-meter-danger" : "aisoc-meter-warn"}" style="width:${Math.min(100, Math.max(8, score))}%"></div>
          </div>

          <div class="aisoc-target">${esc(targetUrl)}</div>
          <div class="aisoc-advisory">${esc(data.advisory || data.summary || "This website may be dangerous. Do not enter passwords or personal details.")}</div>

          <div class="aisoc-actions">
            <button class="aisoc-btn aisoc-btn-danger" id="aisoc-back-btn">Go Back Safely</button>
            <button class="aisoc-btn aisoc-btn-secondary" id="aisoc-proceed-btn">Open Anyway (Risky)</button>
          </div>
        </div>
      `;
    } else {
      const reasonsHtml = (data.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("");
      const mitre = data.mitre_attck || {};
      const mitreHtml = mitre.technique_id
        ? `<div class="aisoc-section">
             <div class="aisoc-section-title">MITRE ATT&amp;CK Mapping</div>
             <div><strong>${esc(mitre.tactic_id)} ${esc(mitre.tactic)}</strong> &rarr; ${esc(mitre.technique_id)} ${esc(mitre.technique)} (${esc(mitre.sub_technique_id || "")})</div>
           </div>`
        : `<div class="aisoc-section"><div class="aisoc-section-title">MITRE ATT&amp;CK</div><div>No specific technique mapped.</div></div>`;

      const ti = data.threat_intel || {};
      const dom = ti.domain_info || (ti.domains && ti.domains[0]) || null;
      const whois = dom?.whois ? ` • Age ~${dom.whois.estimated_age_days}d` : "";
      const intelHtml = `
        <div class="aisoc-section">
          <div class="aisoc-section-title">Threat Intelligence &amp; IOCs</div>
          <div>Reputation: <strong>${esc(ti.highest_reputation || dom?.reputation || "suspicious")}</strong>${esc(whois)}</div>
          ${dom?.indicator ? `<div class="aisoc-mono">Domain: ${esc(dom.indicator)} (${esc(dom.threat_type || "phishing")})</div>` : ""}
        </div>
      `;

      root.innerHTML = `
        <div class="aisoc-glass-card aisoc-card-enterprise">
          <div class="aisoc-header">
            <div class="aisoc-brand-wrap">
              <div class="aisoc-shield-icon ${high ? "aisoc-shield-danger" : "aisoc-shield-warn"}">&#9888;</div>
              <div>
                <div class="aisoc-brand">AI-SOC Enterprise Threat Alert</div>
                <div class="aisoc-subbrand">Organization Security Operations • Detailed Telemetry</div>
              </div>
            </div>
          </div>

          <div class="aisoc-row">
            <span class="aisoc-badge ${badgeClass(data.classification, score)}">${esc(data.classification)} • ENTERPRISE SOC</span>
            <span class="aisoc-score">Risk ${esc(score)}/100 ${data.confidence_pct ? `(${esc(data.confidence_pct)}% conf)` : ""}</span>
          </div>

          <div class="aisoc-meter-track">
            <div class="aisoc-meter-fill ${high ? "aisoc-meter-danger" : "aisoc-meter-warn"}" style="width:${Math.min(100, Math.max(8, score))}%"></div>
          </div>

          <div class="aisoc-target"><strong>Target (${esc(data.target_type || "website")}):</strong> ${esc(targetUrl)}</div>
          ${data.advisory ? `<div class="aisoc-advisory">${esc(data.advisory)}</div>` : ""}
          ${reasonsHtml ? `<div class="aisoc-section"><div class="aisoc-section-title">AI Detection Signals</div><ul class="aisoc-list">${reasonsHtml}</ul></div>` : ""}

          <div class="aisoc-ent-grid">
            ${mitreHtml}
            ${intelHtml}
          </div>

          <div class="aisoc-actions">
            <button class="aisoc-btn aisoc-btn-danger" id="aisoc-escalate-btn">Escalate to SOC Incident</button>
            <a class="aisoc-btn aisoc-btn-primary" href="http://localhost:5173/enterprise/incidents" target="_blank" rel="noopener">Open SOC Console</a>
            <button class="aisoc-btn aisoc-btn-secondary" id="aisoc-back-btn">Go Back</button>
            <button class="aisoc-btn aisoc-btn-secondary" id="aisoc-proceed-btn">Open Anyway</button>
          </div>
          <div id="aisoc-escalate-status" class="aisoc-mono" style="margin-top:8px;"></div>
        </div>
      `;

      document.getElementById("aisoc-escalate-btn")?.addEventListener("click", () => {
        const statusEl = document.getElementById("aisoc-escalate-status");
        if (statusEl) statusEl.textContent = "Escalating to SOC Incident queue...";
        chrome.runtime.sendMessage(
          {
            type: "AISOC_ESCALATE",
            payload: {
              target_type: data.target_type || "website",
              target: targetUrl,
              severity: score >= 80 ? "CRITICAL" : "HIGH",
              summary: (data.reasons || []).slice(0, 2).join("; "),
            },
          },
          (resp) => {
            if (chrome.runtime.lastError || !statusEl) return;
            if (resp?.ok) {
              const incList = (resp.result?.correlated_incidents || []).join(", ") || "Queued";
              statusEl.textContent = `Escalated Alert #${resp.result?.alert_id} (${resp.result?.severity}) -> Incident: ${incList}`;
            } else {
              statusEl.textContent = `Escalation failed: ${resp?.error || "Sign in as Enterprise role in AI-SOC popup to escalate"}`;
            }
          }
        );
      });
    }

    document.getElementById("aisoc-back-btn")?.addEventListener("click", goBackSafely);
    document.getElementById("aisoc-proceed-btn")?.addEventListener("click", () => proceedAnyway(targetUrl));
  }

  chrome.storage.local.get(["aisoc_warning_scan", "aisoc_last_scan"], (res) => {
    render(res.aisoc_warning_scan || res.aisoc_last_scan || null);
  });
})();
