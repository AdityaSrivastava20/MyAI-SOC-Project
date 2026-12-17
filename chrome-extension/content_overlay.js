(() => {
  const FILE_EXT_RE = /\.(exe|dll|bat|cmd|ps1|vbs|js|jse|hta|scr|docm|xlsm|zip|rar|pdf|msi|iso|apk)(\?|$)/i;
  let safeAutoHideTimer = null;
  let allowBypassHref = "";

  function safeRuntimeSend(msg, cb) {
    if (!chrome.runtime?.id) {
      if (cb) cb(null);
      return;
    }
    try {
      chrome.runtime.sendMessage(msg, (resp) => {
        if (chrome.runtime.lastError) {
          if (cb) cb(null);
          return;
        }
        if (cb) cb(resp);
      });
    } catch {
      if (cb) cb(null);
    }
  }

  function isSafeClassification(classification, score) {
    const c = (classification || "").toUpperCase();
    return ["SAFE", "CLEAN", "LEGITIMATE", "NORMAL"].includes(c) && Number(score ?? 0) < 35;
  }

  function isHighDanger(classification, score) {
    const c = (classification || "").toUpperCase();
    return ["MALICIOUS", "PHISHING", "CRITICAL", "HIGH"].includes(c) || Number(score ?? 0) >= 60;
  }

  function badgeClass(classification, score) {
    if (isSafeClassification(classification, score)) return "aisoc-badge-safe";
    if (isHighDanger(classification, score)) return "aisoc-badge-danger";
    return "aisoc-badge-warn";
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function removeOverlay() {
    clearTimeout(safeAutoHideTimer);
    const old = document.getElementById("aisoc-overlay-root");
    if (old) old.remove();
  }

  function continueNavigation(href, targetAttr) {
    if (!href) return;
    allowBypassHref = href;
    if (targetAttr === "_blank") {
      const opened = window.open(href, "_blank", "noopener");
      if (!opened) window.location.assign(href);
    } else {
      window.location.assign(href);
    }
  }

  // SAFE -> Bottom-side transparent glass toast
  function renderSafeBottomToast(data) {
    removeOverlay();
    const isEnterprise = data.detail_mode === "enterprise";
    const root = document.createElement("div");
    root.id = "aisoc-overlay-root";
    root.className = "aisoc-pos-bottom";

    const targetLabel = data.target_type === "gmail" ? "Gmail Safe" : data.target_type === "file" ? "File Safe" : "Website Safe";
    const enterpriseMeta = isEnterprise
      ? `<div class="aisoc-mono" style="margin-top:4px;color:#7dd3fc;">Enterprise SOC • ${escapeHtml(data.confidence_pct ? `${data.confidence_pct}% conf` : "Verified")} • TI: ${escapeHtml(data.threat_intel?.highest_reputation || "benign")}</div>`
      : "";

    root.innerHTML = `
      <div class="aisoc-safe-toast ${isEnterprise ? "aisoc-safe-enterprise" : ""}">
        <div class="aisoc-header" style="margin-bottom:6px;">
          <div class="aisoc-brand-wrap">
            <div class="aisoc-shield-icon aisoc-shield-safe">&#10003;</div>
            <div>
              <div class="aisoc-brand" style="color:#6ee7b7;">AI-SOC • ${escapeHtml(targetLabel)}</div>
              <div class="aisoc-subbrand">${isEnterprise ? "Enterprise Guard Active" : "Personal Protection"}</div>
            </div>
          </div>
          <button class="aisoc-close" id="aisoc-close-btn" title="Dismiss">&times;</button>
        </div>
        <div class="aisoc-row" style="margin-bottom:6px;">
          <span class="aisoc-badge aisoc-badge-safe">${escapeHtml(data.classification || "SAFE")}</span>
          <span class="aisoc-score">Risk ${escapeHtml(data.risk_score_100 ?? 0)} / 100</span>
        </div>
        <div class="aisoc-mono" style="color:#d1fae5;margin-bottom:4px;">${escapeHtml(data.target || window.location.href)}</div>
        <div style="font-size:12px;color:#ecfdf5;">${escapeHtml(data.advisory || data.summary || "This website is safe to browse.")}</div>
        ${enterpriseMeta}
      </div>
    `;
    document.body.appendChild(root);
    document.getElementById("aisoc-close-btn")?.addEventListener("click", removeOverlay);

    safeAutoHideTimer = setTimeout(removeOverlay, 6500);
    root.addEventListener("mouseenter", () => clearTimeout(safeAutoHideTimer));
  }

  // DANGEROUS / SUSPICIOUS -> Center-screen transparent glass modal (Normal User)
  function renderNormalCenterDanger(data, blockedLinkCtx = null) {
    removeOverlay();
    const score = Number(data.risk_score_100 ?? 0);
    const high = isHighDanger(data.classification, score);
    const root = document.createElement("div");
    root.id = "aisoc-overlay-root";
    root.className = "aisoc-pos-center";

    const kindWord = data.target_type === "gmail" ? "Phishing Email" : data.target_type === "file" ? "Dangerous File" : "Dangerous Website";
    const headline = high ? `Warning: ${kindWord} Blocked!` : `Caution: Suspicious ${data.target_type || "Link"}`;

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
          <button class="aisoc-close" id="aisoc-close-btn" title="Close">&times;</button>
        </div>

        <div class="aisoc-danger-headline">${escapeHtml(headline)}</div>

        <div class="aisoc-row">
          <span class="aisoc-badge ${badgeClass(data.classification, score)}">${escapeHtml(data.classification)}</span>
          <span class="aisoc-score">Risk ${escapeHtml(score)} / 100</span>
        </div>

        <div class="aisoc-meter-track">
          <div class="aisoc-meter-fill ${high ? "aisoc-meter-danger" : "aisoc-meter-warn"}" style="width:${Math.min(100, Math.max(8, score))}%"></div>
        </div>

        <div class="aisoc-target">${escapeHtml(data.target || "")}</div>
        <div class="aisoc-advisory">${escapeHtml(data.advisory || data.summary || "This link may be dangerous. Avoid entering passwords or personal details.")}</div>

        <div class="aisoc-actions">
          <button class="aisoc-btn aisoc-btn-danger" id="aisoc-leave-btn">${blockedLinkCtx ? "Stay Safe (Keep Blocked)" : "Go Back Safely"}</button>
          <button class="aisoc-btn aisoc-btn-secondary" id="aisoc-proceed-btn">${blockedLinkCtx ? "Open Anyway (Risky)" : "Dismiss"}</button>
        </div>
      </div>
    `;

    document.body.appendChild(root);
    document.getElementById("aisoc-close-btn")?.addEventListener("click", removeOverlay);
    document.getElementById("aisoc-leave-btn")?.addEventListener("click", () => {
      if (!blockedLinkCtx && window.history.length > 1) {
        window.history.back();
      } else {
        removeOverlay();
      }
    });
    document.getElementById("aisoc-proceed-btn")?.addEventListener("click", () => {
      removeOverlay();
      if (blockedLinkCtx?.href) {
        continueNavigation(blockedLinkCtx.href, blockedLinkCtx.target);
      }
    });
    root.addEventListener("click", (e) => {
      if (e.target === root) removeOverlay();
    });
  }

  // DANGEROUS / SUSPICIOUS -> Center-screen transparent glass SOC modal (Enterprise / Organization)
  function renderEnterpriseCenterDanger(data, blockedLinkCtx = null) {
    removeOverlay();
    const score = Number(data.risk_score_100 ?? 0);
    const high = isHighDanger(data.classification, score);
    const root = document.createElement("div");
    root.id = "aisoc-overlay-root";
    root.className = "aisoc-pos-center";

    const reasonsHtml = (data.reasons || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    const mitre = data.mitre_attck || {};
    const mitreHtml = mitre.technique_id
      ? `<div class="aisoc-section">
           <div class="aisoc-section-title">MITRE ATT&amp;CK Mapping</div>
           <div><strong>${escapeHtml(mitre.tactic_id)} ${escapeHtml(mitre.tactic)}</strong> &rarr; ${escapeHtml(mitre.technique_id)} ${escapeHtml(mitre.technique)} (${escapeHtml(mitre.sub_technique_id || "")})</div>
         </div>`
      : "";

    let intelHtml = "";
    if (data.threat_intel) {
      const ti = data.threat_intel;
      const dom = ti.domain_info || (ti.domains && ti.domains[0]) || null;
      const whois = dom?.whois ? ` • Age ~${dom.whois.estimated_age_days}d` : "";
      intelHtml = `
        <div class="aisoc-section">
          <div class="aisoc-section-title">Threat Intelligence &amp; IOCs</div>
          <div>Reputation: <strong>${escapeHtml(ti.highest_reputation || dom?.reputation || "neutral")}</strong>${escapeHtml(whois)}</div>
          ${dom?.indicator ? `<div class="aisoc-mono">Domain: ${escapeHtml(dom.indicator)} (${escapeHtml(dom.threat_type || "none")})</div>` : ""}
          ${(data.extracted_urls || []).length ? `<div class="aisoc-mono">URLs (${data.extracted_urls.length}): ${escapeHtml(data.extracted_urls.slice(0, 3).join(", "))}</div>` : ""}
        </div>`;
    }

    let fileHtml = "";
    if (data.hashes || data.yara_matches) {
      const yaraCount = (data.yara_matches || []).length;
      fileHtml = `
        <div class="aisoc-section">
          <div class="aisoc-section-title">Static Malware Telemetry (${escapeHtml(data.execution_policy || "STATIC_ONLY")})</div>
          <div>Type: ${escapeHtml(data.detected_type || data.extension)} • Entropy: ${escapeHtml(data.entropy)} • YARA hits: ${yaraCount}</div>
          ${data.hashes?.sha256 ? `<div class="aisoc-mono">SHA256: ${escapeHtml(data.hashes.sha256)}</div>` : ""}
        </div>`;
    }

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
          <button class="aisoc-close" id="aisoc-close-btn" title="Close">&times;</button>
        </div>

        <div class="aisoc-row">
          <span class="aisoc-badge ${badgeClass(data.classification, score)}">${escapeHtml(data.classification)} • ENTERPRISE SOC</span>
          <span class="aisoc-score">Risk ${escapeHtml(score)}/100 ${data.confidence_pct ? `(${escapeHtml(data.confidence_pct)}% conf)` : ""}</span>
        </div>

        <div class="aisoc-meter-track">
          <div class="aisoc-meter-fill ${high ? "aisoc-meter-danger" : "aisoc-meter-warn"}" style="width:${Math.min(100, Math.max(8, score))}%"></div>
        </div>

        <div class="aisoc-target"><strong>Target (${escapeHtml(data.target_type || "website")}):</strong> ${escapeHtml(data.target || "")}</div>
        ${data.advisory ? `<div class="aisoc-advisory">${escapeHtml(data.advisory)}</div>` : ""}

        ${reasonsHtml ? `<div class="aisoc-section"><div class="aisoc-section-title">AI Detection Signals</div><ul class="aisoc-list">${reasonsHtml}</ul></div>` : ""}

        <div class="aisoc-ent-grid">
          ${mitreHtml || `<div class="aisoc-section"><div class="aisoc-section-title">MITRE ATT&amp;CK</div><div>No specific technique mapped.</div></div>`}
          ${intelHtml || fileHtml || `<div class="aisoc-section"><div class="aisoc-section-title">Tenant Context</div><div>Organization ID: ${escapeHtml(data.organization_id || "Enterprise")}</div></div>`}
        </div>
        ${intelHtml && fileHtml ? fileHtml : ""}

        <div class="aisoc-actions">
          <button class="aisoc-btn aisoc-btn-danger" id="aisoc-escalate-btn">Escalate to SOC Incident</button>
          <a class="aisoc-btn aisoc-btn-primary" href="http://localhost:5173/enterprise/incidents" target="_blank" rel="noopener">Open SOC Console</a>
          ${blockedLinkCtx ? `<button class="aisoc-btn aisoc-btn-secondary" id="aisoc-proceed-btn">Open Anyway</button>` : ""}
          <button class="aisoc-btn aisoc-btn-secondary" id="aisoc-dismiss-btn">Block &amp; Close</button>
        </div>
        <div id="aisoc-escalate-status" class="aisoc-mono" style="margin-top:8px;"></div>
      </div>
    `;

    document.body.appendChild(root);
    document.getElementById("aisoc-close-btn")?.addEventListener("click", removeOverlay);
    document.getElementById("aisoc-dismiss-btn")?.addEventListener("click", removeOverlay);
    document.getElementById("aisoc-proceed-btn")?.addEventListener("click", () => {
      removeOverlay();
      if (blockedLinkCtx?.href) {
        continueNavigation(blockedLinkCtx.href, blockedLinkCtx.target);
      }
    });
    root.addEventListener("click", (e) => {
      if (e.target === root) removeOverlay();
    });

    document.getElementById("aisoc-escalate-btn")?.addEventListener("click", () => {
      const statusEl = document.getElementById("aisoc-escalate-status");
      if (statusEl) statusEl.textContent = "Escalating to SOC Incident queue...";
      safeRuntimeSend(
        {
          type: "AISOC_ESCALATE",
          payload: {
            target_type: data.target_type || "website",
            target: data.target || window.location.href,
            severity: score >= 80 ? "CRITICAL" : "HIGH",
            summary: (data.reasons || []).slice(0, 2).join("; "),
          },
        },
        (resp) => {
          if (!statusEl) return;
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

  function showResultOverlay(data, blockedLinkCtx = null) {
    if (!data) return;
    if (isSafeClassification(data.classification, data.risk_score_100)) {
      renderSafeBottomToast(data);
    } else if (data.detail_mode === "enterprise") {
      renderEnterpriseCenterDanger(data, blockedLinkCtx);
    } else {
      renderNormalCenterDanger(data, blockedLinkCtx);
    }
  }

  try {
    if (chrome.runtime?.onMessage) {
      chrome.runtime.onMessage.addListener((msg) => {
        if (msg?.type === "AISOC_SHOW_RESULT") {
          showResultOverlay(msg.payload);
        }
      });
    }
  } catch {
    // ignore invalidated context
  }

  // Intercept ANY clicked link or file download in the browser BEFORE navigating!
  document.addEventListener(
    "click",
    (e) => {
      if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const anchor = e.target?.closest?.("a[href]");
      if (!anchor) return;
      if (anchor.closest("#aisoc-overlay-root")) return;

      const rawHref = anchor.getAttribute("href") || "";
      if (!rawHref || rawHref.startsWith("#") || /^(mailto|tel|javascript):/i.test(rawHref)) return;

      const href = anchor.href;
      if (!href || !/^https?:/i.test(href)) return;

      // Allow bypass if user explicitly clicked "Open Anyway"
      if (allowBypassHref === href) {
        allowBypassHref = "";
        return;
      }

      // Skip internal Gmail UI navigation (keep checking external links inside emails)
      if (window.location.hostname === "mail.google.com" && href.startsWith("https://mail.google.com/")) return;

      const isFile = FILE_EXT_RE.test(href) || anchor.hasAttribute("download");
      const isExternal = Boolean(anchor.hostname && anchor.hostname !== window.location.hostname);
      const hasSuspiciousPath = /(login|verify|secure|account|password|wallet|confirm|redirect=)/i.test(href);

      if (!isFile && !isExternal && !hasSuspiciousPath) return;

      // Hold navigation briefly to inspect; if dangerous, block & show Center Transparent Glass Modal!
      e.preventDefault();
      e.stopPropagation();

      let settled = false;
      const fallbackTimer = setTimeout(() => {
        if (!settled) {
          settled = true;
          continueNavigation(href, anchor.target);
        }
      }, 950);

      const filename = isFile ? href.split("?")[0].split("/").pop() || "downloaded_file" : "";
      safeRuntimeSend(
        {
          type: "AISOC_CHECK_LINK_BEFORE_NAV",
          url: href,
          isFile,
          filename,
        },
        (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(fallbackTimer);

          if (resp?.ok && resp.dangerous) {
            showResultOverlay(resp.result, { href, target: anchor.target });
          } else {
            continueNavigation(href, anchor.target);
          }
        }
      );
    },
    true
  );
})();
