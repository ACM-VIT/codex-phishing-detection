// API-only Gmail analyzer (no worker, no link-count fallback)

const API_URL = "http://127.0.0.1:8000/predict";
const THREAD_BANNER_ID = "phish-banner-thread";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitForBodyText(timeoutMs = 4500) {
  // Choose the message body with the most text (usually the expanded one)
  const bodies = Array.from(document.querySelectorAll("div.a3s"));
  let best = "";
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    for (const b of bodies) {
      const t = (b.innerText || "").trim();
      if (t.length > best.length) best = t;
    }
    if (best.length > 40) break;
    await sleep(120);
  }
  return best;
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
  const data = await resp.json(); // { is_phishing, phishing_probability, elapsed_ms, ... }
  return { data, elapsedMs };
}

function headerSubjectEl() {
  // Gmail subject in conversation view
  return document.querySelector("h2.hP");
}

function upsertSubjectBanner({ tone = "muted", title = "", meta = "" }) {
  const subj = headerSubjectEl();
  if (!subj) return null;

  let banner = document.getElementById(THREAD_BANNER_ID);
  if (!banner) {
    banner = document.createElement("div");
    banner.id = THREAD_BANNER_ID;
    banner.className = `phishing-warning-banner phishing-warning-banner--${tone}`;

    // inline SVG to avoid external assets
    const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    icon.setAttribute("class", "phishing-warning-banner__icon");
    icon.setAttribute("viewBox", "0 0 24 24");
    icon.innerHTML = `
      <path fill="currentColor"
        d="M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"/>
    `;

    const content = document.createElement("div");
    content.className = "phishing-warning-banner__content";

    const titleEl = document.createElement("div");
    titleEl.className = "phishing-warning-banner__title";
    titleEl.textContent = title || "Analyzing email content…";

    const metaEl = document.createElement("div");
    metaEl.className = "phishing-warning-banner__meta";
    metaEl.textContent = meta || "";

    content.appendChild(titleEl);
    if (meta) content.appendChild(metaEl);

    banner.appendChild(icon);
    banner.appendChild(content);

    // Place the banner right under the subject
    subj.insertAdjacentElement("afterend", banner);
  } else {
    // update tone
    banner.className = `phishing-warning-banner phishing-warning-banner--${tone}`;
    const titleEl = banner.querySelector(".phishing-warning-banner__title");
    const metaEl = banner.querySelector(".phishing-warning-banner__meta");
    if (titleEl) titleEl.textContent = title;
    if (metaEl) metaEl.textContent = meta;
    else if (meta) {
      const m = document.createElement("div");
      m.className = "phishing-warning-banner__meta";
      m.textContent = meta;
      banner.querySelector(".phishing-warning-banner__content")?.appendChild(m);
    }
  }

  return banner;
}

async function analyzeThreadOnce() {
  const subj = headerSubjectEl();
  if (!subj || subj.dataset.phishProcessed === "1") return;

  // Show analyzing banner below the subject
  upsertSubjectBanner({
    tone: "muted",
    title: "Analyzing with AI…",
    meta: "Fetching result from local model",
  });

  try {
    const text = await waitForBodyText(4500);
    if (!text) {
      upsertSubjectBanner({
        tone: "muted",
        title: "No readable content found to analyze.",
        meta: "",
      });
      subj.dataset.phishProcessed = "1";
      return;
    }

    const { data, elapsedMs } = await classifyText(text);
    const p = Math.max(0, Math.min(1, Number(data.phishing_probability) || 0));
    const pct = Math.min(99.9, Math.floor(p * 1000) / 10); // avoid 100.0
    const isPhish = !!data.is_phishing;

    if (isPhish) {
      upsertSubjectBanner({
        tone: "danger",
        title: `Be careful with this message · ${pct}% phishing probability`,
        meta: `Analyzed via API in ${elapsedMs} ms`,
      });
    } else {
      upsertSubjectBanner({
        tone: "ok",
        title: `Looks safe · ${(100 - pct).toFixed(1)}% non‑phishing`,
        meta: `Analyzed via API in ${elapsedMs} ms`,
      });
    }
  } catch (e) {
    upsertSubjectBanner({
      tone: "danger",
      title: "AI ERROR: Analysis failed",
      meta: String(e && e.message ? e.message : e),
    });
  } finally {
    subj.dataset.phishProcessed = "1";
  }
}

function init() {
  analyzeThreadOnce();

  const observer = new MutationObserver(() => {
    clearTimeout(init._t);
    // Debounce to allow Gmail to finish re-rendering when navigating emails
    init._t = setTimeout(() => {
      // Reset guard when the subject changes
      const subj = headerSubjectEl();
      if (subj && !subj.dataset.phishProcessed) {
        analyzeThreadOnce();
      } else if (subj && document.getElementById(THREAD_BANNER_ID) && subj.dataset.phishProcessed !== "1") {
        analyzeThreadOnce();
      }
    }, 250);
  });

  observer.observe(document.body, { childList: true, subtree: true });
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
else init();