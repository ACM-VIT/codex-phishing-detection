// API-only Gmail analyzer (no worker, no link-count fallback)

const API_URL = "http://127.0.0.1:8000/predict";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitForBodyText(node, timeoutMs = 4000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const t = (node.innerText || "").trim();
    if (t.length > 20) return t;
    await sleep(150);
  }
  return (node.innerText || "").trim();
}

async function classifyText(text) {
  const t0 = performance.now();
  const resp = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text })
  });
  const elapsedMs = Math.round(performance.now() - t0);
  if (!resp.ok) throw new Error(`API error: ${resp.status}`);
  const data = await resp.json(); // { is_phishing, phishing_probability, ... }
  return { data, elapsedMs };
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

  function pct1(prob) {
    const p = Math.max(0, Math.min(1, Number(prob) || 0));
    // floor to avoid turning 0.999 into 100.0
    return Math.min(99.9, Math.floor(p * 1000) / 10);
  }

  async function handleBody(body) {
    if (!body || body.dataset.phishProcessed === "1") return;

    const container = body.closest("div.adn, div.h7, div.if") || body;
    const banner = upsertBanner(container, "AI INFO: Analyzing email content via API…");
    try {
      const text = await waitForBodyText(body, 4500);
      if (!text) {
        banner.textContent = "AI ERROR: No readable content to analyze.";
        body.dataset.phishProcessed = "1";
        return;
      }
      const { data, elapsedMs } = await classifyText(text);
      const isPhish = !!data.is_phishing;
      const p = pct1(data.phishing_probability);

      banner.textContent = isPhish
        ? `AI WARNING: Model verdict PHISHING (${p}% phishing probability) [via API in ${elapsedMs} ms].`
        : `AI INFO: Likely safe (${(100 - p).toFixed(1)}% non-phishing) [via API in ${elapsedMs} ms].`;
    } catch (e) {
      console.warn("API call failed:", e);
      banner.textContent = `AI ERROR: Analysis failed (${e.message}).`;
    } finally {
      body.dataset.phishProcessed = "1";
    }
  }

  function processAllMessages() {
    document.querySelectorAll(GMAIL_BODY_SELECTOR).forEach((body) => handleBody(body));
  }

  function init() {
    processAllMessages();
    const observer = new MutationObserver(() => {
      clearTimeout(init._t);
      init._t = setTimeout(processAllMessages, 250);
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();