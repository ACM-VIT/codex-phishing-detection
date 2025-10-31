// API-only Gmail analyzer (no worker, no link-count fallback)

const API_URL = "http://localhost:8000/predict";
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

function getSenderInfo() {
  // Gmail usually renders sender as span.gD[email]
  const el = document.querySelector("span.gD[email]") || document.querySelector("span[email]") || document.querySelector("span.gD");
  const name = (el?.getAttribute("name") || el?.textContent || "").trim();
  const emailAttr = el?.getAttribute("email") || "";
  let email = emailAttr.trim();
  if (!email && el && el.textContent && el.textContent.includes("@")) {
    const m = el.textContent.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    if (m) email = m[0];
  }
  return { senderName: name || null, senderEmail: email || null };
}

function localHeuristicClassify(text) {
  const t = (text || '').toLowerCase();
  if (t.includes('http://') || t.includes('https://') || t.includes('click')) {
    return { label: 'LABEL_3', confidence: 0.95 };
  }
  if (t.includes('offer') || t.includes('free') || t.includes('buy')) {
    return { label: 'LABEL_2', confidence: 0.85 };
  }
  if (t.includes('unsubscribe') || t.includes('suspicious') || t.includes('verify')) {
    return { label: 'LABEL_1', confidence: 0.75 };
  }
  return { label: 'LABEL_0', confidence: 0.9 };
}

async function classifyText(text) {
  const t0 = performance.now();
    const { senderName, senderEmail } = getSenderInfo();
    const resp = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, sender_name: senderName, sender_email: senderEmail })
  });
  const elapsedMs = Math.round(performance.now() - t0);
  if (!resp.ok) throw new Error(`API error: ${resp.status}`);
  const data = await resp.json(); 
  return { data, elapsedMs };
}

function headerSubjectEl() {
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

    function normalizeLabelId(lbl) {
      if (typeof lbl === "number" && isFinite(lbl)) return lbl;
      if (typeof lbl === "string") {
        const m = lbl.match(/(\d+)/);
        if (m) return Number(m[1]);
        const s = lbl.toLowerCase();
        if (s.includes("malicious")) return 3;
        if (s.includes("scam") || s.includes("fraud")) return 2;
        if (s.includes("suspicious") || s.includes("unwanted")) return 1;
        if (s.includes("safe") || s.includes("ham") || s.includes("not phish")) return 0;
      }
      return 1;
    }

    const id = normalizeLabelId(data?.label);
    const conf = Math.max(0, Math.min(1, Number(data?.confidence ?? data?.score ?? 0.5)));

    let tone = "warn"; // default to yellow
    let title = "Suspicious content";
    let metaLines = [];
    if (id === 0) {
      tone = "ok";
      title = "Likely safe";
    } else if (id === 1) {
      // If low confidence on 'suspicious', treat as safe to reduce false alarms
      if (conf <= 0.4) { tone = "ok"; title = "Likely safe"; }
      else { tone = "warn"; title = "May contain spam or unwanted content"; }
    } else if (id === 2) {
      // Only mark red when fairly confident; otherwise warn
      if (conf >= 0.9) { tone = "danger"; title = "Scam/Fraud risk"; }
      else { tone = "warn"; title = "Risk of scam, please read email contents carefully"; }
    } else if (id === 3) {
      if (conf >= 0.9) { tone = "danger"; title = "Risk of malicious URL, do not click on any links until absolutely sure of its safety"; }
      else { tone = "warn"; title = "Malicious URL risk"; }
    }

      // If backend flagged sender analysis as suspicious, escalate tone and add reasons
      const sender = data?.sender_analysis || {};
      if (sender?.suspicious) {
        const reasons = Array.isArray(sender.reasons) ? sender.reasons : [];
        const emailLc = (sender.email || "").toLowerCase();
        const forceDanger =
          emailLc === "rnicrosoft.officialserver@gmail.com" ||
          reasons.some(r => /denylist/i.test(r)) ||
          (typeof sender.score === "number" && sender.score >= 0.95);

        if (forceDanger) {
          tone = "danger";
          title = "Dangerous sender identified";
        } else {
          // If content looked safe but sender is suspicious, set to warn
          if (tone === "ok") tone = "warn";
          // If strong reasons like lookalike characters, consider danger when already severe
          if (reasons.some(r => /lookalike|1-char typo/i.test(r))) {
            tone = tone === "danger" ? "danger" : "warn";
          }
        }

        if (reasons.length) metaLines.push(`Sender check: ${reasons.join('; ')}`);
      }

      metaLines.push(`Analyzed via API in ${elapsedMs} ms`);

      upsertSubjectBanner({
        tone,
        title,
        meta: metaLines.join(" \u2022 "),
      });
  } catch (e) {
    // Fallback: classify locally to preserve 3-color experience even if API fails
    console.warn('[PhishDetect] API failed, using local heuristic. Error:', e);
    const text = await waitForBodyText(2000);
    const { label, confidence } = localHeuristicClassify(text);

    function normalizeLabelId(lbl) {
      if (typeof lbl === 'number' && isFinite(lbl)) return lbl;
      if (typeof lbl === 'string') {
        const m = lbl.match(/(\d+)/);
        if (m) return Number(m[1]);
      }
      return 1;
    }
    const id = normalizeLabelId(label);
    const conf = Math.max(0, Math.min(1, Number(confidence ?? 0.5)));

    let tone = 'warn';
    let title = 'Suspicious content';
    if (id === 0) { tone = 'ok'; title = 'Likely safe'; }
    else if (id === 1) { tone = conf <= 0.4 ? 'ok' : 'warn'; title = conf <= 0.4 ? 'Likely safe' : 'May contain spam or unwanted content'; }
    else if (id === 2) { tone = conf >= 0.9 ? 'danger' : 'warn'; title = conf >= 0.9 ? 'Scam/Fraud risk' : 'Risk of scam, please read email contents carefully'; }
    else if (id === 3) { tone = conf >= 0.9 ? 'danger' : 'warn'; title = conf >= 0.9 ? 'Risk of malicious URL, do not click on any links until absolutely sure of its safety' : 'Malicious URL risk'; }

    upsertSubjectBanner({
      tone,
      title,
      meta: 'Analyzed locally (API unavailable)'
    });
  } finally {
    subj.dataset.phishProcessed = "1";
  }
}

function init() {
  analyzeThreadOnce();

  const observer = new MutationObserver(() => {
    clearTimeout(init._t);
    init._t = setTimeout(() => {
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