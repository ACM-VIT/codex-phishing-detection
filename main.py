# OKAY YAYY MODEL WORKS NOW
#label 0- not phishinng/safe
#label 1- unwanted/suspicious content
#label 2- scam/fraudulent offer
#label 3- malicious URL link
import os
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

# Allow a fast dev mode to avoid loading heavy HF model during iteration.
DEV_MODE = os.getenv("PHISH_DEV", "0") in ("1", "true", "True")
if DEV_MODE:
    print("[startup] DEV_MODE enabled — using lightweight stub model for fast iteration")
    model = None
    id2label = {0: "LABEL_0", 1: "LABEL_1", 2: "LABEL_2", 3: "LABEL_3"}
else:
    # Load model eagerly so the API is ready for the extension
    print("Loading phishing detection model...")
    try:
        # Import transformers lazily to avoid heavy import when DEV_MODE is enabled
        from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification

        # Prefer cached components to avoid network during startup
        _tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True)
        _model = AutoModelForSequenceClassification.from_pretrained(MODEL_ID, local_files_only=True)
        model = pipeline("text-classification", model=_model, tokenizer=_tokenizer)
    except Exception:
        # Fallback to default behavior if cache isn't available
        from transformers import pipeline

        model = pipeline("text-classification", model=MODEL_ID)

# Derive label names from the model config
if not DEV_MODE:
    try:
        id2label = getattr(model.model.config, "id2label", {}) or {}
    except Exception:
        id2label = {}
    labels = [id2label.get(i, f"LABEL_{i}") for i in range(len(id2label))] or ["LABEL_0", "LABEL_1"]
else:
    labels = [id2label.get(i, f"LABEL_{i}") for i in range(4)]

def detect_phish_label(labels_list):
    # Pick the label that contains "phish" if present; default to LABEL_1
    for lbl in labels_list:
        if "phish" in lbl.lower():
            return lbl
    return "LABEL_1"

PHISH_LABEL = detect_phish_label(labels)
HAM_LABEL = next((l for l in labels if l != PHISH_LABEL), "LABEL_0")
PHISH_THRESHOLD = 0.90  # adjust if too sensitive

print(f"[startup] labels={labels} → PHISH_LABEL={PHISH_LABEL}, HAM_LABEL={HAM_LABEL}")

class EmailInput(BaseModel):
    text: str

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")

@app.get("/health", include_in_schema=False)
def health():
    return JSONResponse({"status": "ok"})

# Keep simple liveness/readiness for local checks (optional for extension)
@app.get("/live", include_in_schema=False)
def live():
    return JSONResponse({"status": "ok"})

@app.get("/ready", include_in_schema=False)
def ready():
    return JSONResponse({"status": "ok"})

@app.post("/predict")
def predict(email: EmailInput):
    # Dev-mode: lightweight heuristic response for fast frontend integration
    if DEV_MODE:
        t0 = perf_counter()
        txt = (email.text or "").lower()
        # simple heuristics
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
        elapsed_ms = int((perf_counter() - t0) * 1000)
        return {
            "label": label,
            "confidence": confidence,
            "phishing_probability": phish_prob,
            "ham_probability": ham_prob,
            "phish_label": PHISH_LABEL,
            "ham_label": HAM_LABEL,
            "is_phishing": phish_prob >= PHISH_THRESHOLD,
            "elapsed_ms": elapsed_ms,
        }

    try:
        start = perf_counter()
        # Get all scores to compute phishing probability explicitly
        scores = model(email.text, return_all_scores=True)[0]  # list[{label, score}, ...]
        by_label = {s["label"]: float(s["score"]) for s in scores}
        phish_prob = by_label.get(PHISH_LABEL, 0.0)
        ham_prob = by_label.get(HAM_LABEL, 1.0 - phish_prob)

        # Also keep top class for debugging/back-compat
        top = max(scores, key=lambda s: s["score"])
        elapsed_ms = int((perf_counter() - start) * 1000)

        return {
            "label": top["label"],
            "confidence": float(top["score"]),  # top-class probability
            "phishing_probability": phish_prob,
            "ham_probability": ham_prob,
            "phish_label": PHISH_LABEL,
            "ham_label": HAM_LABEL,
            "is_phishing": phish_prob >= PHISH_THRESHOLD,
            "elapsed_ms": elapsed_ms,
        }
    except Exception as e:
        print(f"[predict] ERROR: {e}")
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
