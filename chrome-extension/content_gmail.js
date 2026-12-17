(() => {
  let lastScannedKey = "";
  let scanTimer = null;

  function safeRuntimeSend(msg, cb) {
    if (!chrome.runtime?.id) return;
    try {
      chrome.runtime.sendMessage(msg, (resp) => {
        if (chrome.runtime.lastError) return;
        if (cb) cb(resp);
      });
    } catch {
      // ignore invalidated context
    }
  }

  function extractOpenGmailMessage() {
    const subjectEl = document.querySelector("h2.hP");
    const senderEl = document.querySelector("span.gD[email], .gD");
    const bodyEls = document.querySelectorAll(".a3s.aiL, .a3s");

    const subject = subjectEl?.textContent?.trim() || "";
    const sender = senderEl?.getAttribute("email") || senderEl?.textContent?.trim() || "";
    const body = Array.from(bodyEls)
      .map((el) => el.innerText || el.textContent || "")
      .join("\n")
      .trim();

    if (!subject && !body) return null;
    return { sender, subject, body: body.slice(0, 4000) };
  }

  function triggerGmailInspection() {
    const emailData = extractOpenGmailMessage();
    if (!emailData) return;
    const key = `${emailData.sender}|${emailData.subject}|${emailData.body.slice(0, 120)}`;
    if (key === lastScannedKey) return;
    lastScannedKey = key;

    safeRuntimeSend({
      type: "AISOC_INSPECT_GMAIL",
      payload: emailData,
    });
  }

  // Trigger inspection when the user clicks on an email row or inside an opened thread in Gmail
  document.addEventListener("click", (e) => {
    const clickedEmail = e.target?.closest?.("tr.zA, .hP, .adn, .a3s, [role='listitem']");
    if (!clickedEmail) return;
    clearTimeout(scanTimer);
    scanTimer = setTimeout(triggerGmailInspection, 650);
  });

  // Also allow popup to request live Gmail DOM extraction
  if (chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg?.type === "AISOC_EXTRACT_GMAIL") {
        sendResponse({ ok: true, email: extractOpenGmailMessage() });
      }
    });
  }
})();
