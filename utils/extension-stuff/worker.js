// Simple proxy to call the local FastAPI from the service worker.
// This avoids mixed-content/network issues from content scripts on https pages.

const API_URL = "http://127.0.0.1:8000/predict";
const ENABLE_API = true;

function classifyText(text) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type: "classifyText", text }, (resp) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      if (!resp?.ok) return reject(new Error(resp?.error || "Unknown worker error"));
      resolve(resp); // { ok:true, data:{label,confidence,elapsed_ms}, elapsedMs }
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForBodyText(node, timeoutMs = 3500) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const t = (node.innerText || "").trim();
    if (t.length > 20) return t; // lower threshold; always analyze via API
    await sleep(150);
  }
  return (node.innerText || "").trim();
}

(() => {
  const GMAIL_BODY_SELECTOR = "div.a3s";
  const BANNER_CLASS = "phishing-warning-banner";

  function upsertBanner(container, text) {
    let banner = container.querySelector(`.${BANNER_CLASS}`);
    if (!banner) {
      banner = document.createElement("div");
      banner.className = BANNER_CLASS;
      container.prepend(banner);
    }
    banner.textContent = text;
    return banner;
  }

  async function handleBody(body) {
    if (!body || body.dataset.phishProcessed === "1") return;

    const container = body.closest("div.adn, div.h7, div.if") || body;
    const banner = upsertBanner(container, "AI INFO: Analyzing email content via API…");

    if (!ENABLE_API) {
      banner.textContent = "AI ERROR: API disabled. No analysis performed.";
      body.dataset.phishProcessed = "1";
      return;
    }

    try {
      const text = await waitForBodyText(body, 4000);
      if (!text) {
        banner.textContent = "AI INFO: No readable content found to analyze.";
        body.dataset.phishProcessed = "1";
        return;
      }

      const resp = await classifyText(text);
      const { data, elapsedMs } = resp;
      const rawLabel = String(data.label || "").toUpperCase();
      const conf = typeof data.confidence === "number" ? data.confidence : 0;
      const pct = Math.max(0, Math.min(100, Math.round(conf * 1000) / 10));
      const isPhish = rawLabel.includes("PHISH") || rawLabel === "LABEL_1";

      banner.textContent = isPhish
        ? `AI WARNING: Model verdict PHISHING (${pct}% confidence) [via API in ${elapsedMs} ms].`
        : `AI INFO: Likely safe (${pct}% confidence) [via API in ${elapsedMs} ms].`;
    } catch (e) {
      banner.textContent = `AI ERROR: Analysis failed (${e.message}).`;
    } finally {
      body.dataset.phishProcessed = "1";
    }
  }

  function processAllMessages() {
    document.querySelectorAll(GMAIL_BODY_SELECTOR).forEach((body) => {
      handleBody(body);
    });
  }

  function init() {
    processAllMessages();
    const observer = new MutationObserver(() => {
      clearTimeout(init._t);
      init._t = setTimeout(processAllMessages, 250);
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();