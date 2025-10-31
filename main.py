#label 0- not phishinng/safe
#label 1- unwanted/suspicious content
#label 2- scam/fraudulent offer
#label 3- malicious URL link
import os
import re
from typing import Optional, List, Dict
from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
# Transformers imports are done lazily below to avoid heavy import when running in DEV_MODE
from fastapi.middleware.cors import CORSMiddleware
from time import perf_counter

app = FastAPI(title="PhishDetect (RoBERTa)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

MODEL_ID = "cybersectony/phishing-email-detection-distilbert_v2.4.1"

DEV_MODE = os.getenv("PHISH_DEV", "0") in ("1", "true", "True")
if DEV_MODE:
    print("[startup] DEV_MODE enabled — using lightweight stub model for fast iteration")
    model = None
    id2label = {0: "LABEL_0", 1: "LABEL_1", 2: "LABEL_2", 3: "LABEL_3"}
else:
    print("Loading phishing detection model...")
    try:
        from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification

        _tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True)
        _model = AutoModelForSequenceClassification.from_pretrained(MODEL_ID, local_files_only=True)
        model = pipeline("text-classification", model=_model, tokenizer=_tokenizer)
    except Exception:

        from transformers import pipeline

        model = pipeline("text-classification", model=MODEL_ID)


if not DEV_MODE:
    try:
        id2label = getattr(model.model.config, "id2label", {}) or {}
    except Exception:
        id2label = {}
    labels = [id2label.get(i, f"LABEL_{i}") for i in range(len(id2label))] or ["LABEL_0", "LABEL_1"]
else:
    labels = [id2label.get(i, f"LABEL_{i}") for i in range(4)]

def detect_phish_label(labels_list):
    
    for lbl in labels_list:
        if "phish" in lbl.lower():
            return lbl
    return "LABEL_1"

PHISH_LABEL = detect_phish_label(labels)
HAM_LABEL = next((l for l in labels if l != PHISH_LABEL), "LABEL_0")
PHISH_THRESHOLD = 0.90 

print(f"[startup] labels={labels} → PHISH_LABEL={PHISH_LABEL}, HAM_LABEL={HAM_LABEL}")

class EmailInput(BaseModel):
    text: str
    sender_email: Optional[str] = None
    sender_name: Optional[str] = None

BRAND_DOMAINS: Dict[str, List[str]] = {
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "googlemail.com"],
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com"],
    "meta": ["facebook.com", "instagram.com"],
    "adobe": ["adobe.com"],
    "github": ["github.com"],
    "netflix": ["netflix.com"],
    "dropbox": ["dropbox.com"],
    "linkedin": ["linkedin.com"],
    "x": ["twitter.com", "x.com"],
}

SUSPICIOUS_LOCALPART = {
    "admin", "administrator", "root", "support", "security", "helpdesk", "billing",
    "noreply", "no-reply", "update", "verify", "service", "account", "it", "hr"
}

FREEMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "yahoo.co.uk", "proton.me", "icloud.com"
}

# Explicit denylist of malicious sender addresses
KNOWN_BAD_SENDERS = {
    "rnicrosoft.officialserver@gmail.com",
}

DIGIT_CONFUSABLES = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
})

PAIR_CONFUSABLES = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
]

def _extract_domain(addr: Optional[str]) -> str:
    if not addr:
        return ""
    a = addr.strip().lower()
    # Remove display name or angle brackets if present
    if "<" in a and ">" in a:
        try:
            a = a[a.index("<")+1:a.index(">")]
        except ValueError:
            pass
    # Basic email pattern
    m = re.search(r"([a-z0-9_.+\-]+)@([a-z0-9\-\.]+)", a)
    if not m:
        return ""
    domain = m.group(2)
    # Trim trailing dot
    if domain.endswith('.'):
        domain = domain[:-1]
    return domain

def _local_part(addr: Optional[str]) -> str:
    if not addr:
        return ""
    a = addr.strip().lower()
    m = re.search(r"^([a-z0-9_.+\-]+)@", a)
    return m.group(1) if m else ""

def _normalize_confusables(s: str) -> str:
    if not s:
        return s
    x = s.translate(DIGIT_CONFUSABLES)
    for pair, rep in PAIR_CONFUSABLES:
        x = x.replace(pair, rep)
    return x

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    # DP
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(
                prev[j] + 1,      # deletion
                cur[j-1] + 1,     # insertion
                prev[j-1] + cost  # substitution
            ))
        prev = cur
    return prev[-1]

def analyze_sender(sender_email: Optional[str], sender_name: Optional[str]) -> dict:
    """Analyze sender email/name for typosquatting, homoglyphs, and impersonation."""
    reasons: List[str] = []
    domain = _extract_domain(sender_email)
    local = _local_part(sender_email)
    name = (sender_name or "").strip()

    # Hardcoded malicious senders take precedence
    if sender_email and sender_email.strip().lower() in KNOWN_BAD_SENDERS:
        return {
            "email": sender_email,
            "name": sender_name,
            "domain": domain,
            "reasons": ["Sender is on denylist of known malicious addresses"],
            "score": 1.0,
            "suspicious": True,
        }

    # Short-circuit if no domain
    if not domain:
        return {
            "email": sender_email,
            "name": sender_name,
            "domain": domain,
            "reasons": [],
            "score": 0.0,
            "suspicious": False,
        }

    norm_domain = _normalize_confusables(domain)
    norm_local = _normalize_confusables(local)

    # Check against known brand domains
    brand_hit = None
    is_exact_official = False
    for brand, officials in BRAND_DOMAINS.items():
        for off in officials:
            if domain == off:
                brand_hit = brand
                is_exact_official = True
                break
        if brand_hit and is_exact_official:
            break

    # Detect homoglyph or near-match to official domains (typosquatting)
    best_edit = 99
    best_match = None
    for brand, officials in BRAND_DOMAINS.items():
        for off in officials:
            d1 = _levenshtein(domain, off)
            d2 = _levenshtein(norm_domain, off)
            d = min(d1, d2)
            if d < best_edit:
                best_edit = d
                best_match = off
    if best_edit == 1:
        reasons.append(f"Domain looks like '{best_match}' (1-char typo)")
    elif best_edit == 2 and len(domain) >= 8:
        reasons.append(f"Domain similar to '{best_match}' (possible typosquatting)")

    # Homoglyph specific: if normalization changes value to an official one
    for brand, officials in BRAND_DOMAINS.items():
        for off in officials:
            if norm_domain == off and domain != off:
                reasons.append(f"Domain uses lookalike characters for '{off}'")

    # Brand keyword inside domain but not official
    for brand, officials in BRAND_DOMAINS.items():
        if brand in domain and all(domain != off for off in officials):
            reasons.append(f"Domain contains brand '{brand}' but is not an official domain")

    # Suspicious local-part using authority words from non-official domain
    if local in SUSPICIOUS_LOCALPART and not is_exact_official:
        reasons.append(f"Local-part '{local}' implies authority but domain is unverified")

    # Freemail + brand impersonation in local-part
    if domain in FREEMAIL_PROVIDERS:
        for brand in BRAND_DOMAINS.keys():
            if brand in norm_local:
                reasons.append(f"Local-part contains brand '{brand}' on a freemail provider")
                break
        # Authority buzzwords in local-part
        if re.search(r"(official|secure|notice|alert|update|server)", norm_local):
            reasons.append("Local-part suggests official/authority capacity on a freemail provider")

    # Display name claims a brand but domain not official
    lower_name = name.lower()
    for brand, officials in BRAND_DOMAINS.items():
        if brand in lower_name and all(domain != off for off in officials):
            reasons.append(f"Display name mentions '{brand}' but domain doesn't match official domains")

    # Compute a simple risk score
    score = 0.0
    for r in reasons:
        if "lookalike" in r or "1-char typo" in r:
            score += 0.6
        elif "typosquatting" in r:
            score += 0.4
        elif "contains brand" in r or "mentions" in r:
            score += 0.4
        elif "Local-part" in r:
            score += 0.2
        else:
            score += 0.2
    score = min(1.0, score)

    suspicious = score >= 0.5 or any(reasons)
    return {
        "email": sender_email,
        "name": sender_name,
        "domain": domain,
        "reasons": reasons,
        "score": round(score, 3),
        "suspicious": suspicious,
    }

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")

@app.get("/health", include_in_schema=False)
def health():
    return JSONResponse({"status": "ok"})


@app.get("/live", include_in_schema=False)
def live():
    return JSONResponse({"status": "ok"})

@app.get("/ready", include_in_schema=False)
def ready():
    return JSONResponse({"status": "ok"})

@app.post("/predict")
def predict(email: EmailInput):
    
    if DEV_MODE:
        t0 = perf_counter()
        txt = (email.text or "").lower()
        
        if "http://" in txt or "https://" in txt or "click" in txt:
            label_id = 3
            confidence = 0.95
        elif "offer" in txt or "free" in txt or "buy" in txt:
            label_id = 2
            confidence = 0.85
        elif "unsubscribe" in txt or "suspicious" in txt or "verify" in txt:
            label_id = 1
            confidence = 0.75
        else:
            label_id = 0
            confidence = 0.9

        label = f"LABEL_{label_id}"
        phish_prob = confidence if label == PHISH_LABEL else (1.0 - confidence if PHISH_LABEL != label else confidence)
        ham_prob = 1.0 - phish_prob
        sender = analyze_sender(email.sender_email, email.sender_name)
        overall_is_phish = (phish_prob >= PHISH_THRESHOLD) or bool(sender.get("suspicious"))
        elapsed_ms = int((perf_counter() - t0) * 1000)
        return {
            "label": label,
            "confidence": confidence,
            "phishing_probability": phish_prob,
            "ham_probability": ham_prob,
            "phish_label": PHISH_LABEL,
            "ham_label": HAM_LABEL,
            "is_phishing": overall_is_phish,
            "sender_analysis": sender,
            "elapsed_ms": elapsed_ms,
        }

    try:
        start = perf_counter()
        scores = model(email.text, return_all_scores=True)[0]  
        by_label = {s["label"]: float(s["score"]) for s in scores}
        phish_prob = by_label.get(PHISH_LABEL, 0.0)
        ham_prob = by_label.get(HAM_LABEL, 1.0 - phish_prob)


        top = max(scores, key=lambda s: s["score"])
        sender = analyze_sender(email.sender_email, email.sender_name)
        overall_is_phish = (phish_prob >= PHISH_THRESHOLD) or bool(sender.get("suspicious"))
        elapsed_ms = int((perf_counter() - start) * 1000)

        return {
            "label": top["label"],
            "confidence": float(top["score"]), 
            "phishing_probability": phish_prob,
            "ham_probability": ham_prob,
            "phish_label": PHISH_LABEL,
            "ham_label": HAM_LABEL,
            "is_phishing": overall_is_phish,
            "sender_analysis": sender,
            "elapsed_ms": elapsed_ms,
        }
    except Exception as e:
        print(f"[predict] ERROR: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
